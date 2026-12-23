// Command egress-proxy is a small allowlist-only HTTP(S) forward proxy for
// sandbox containers. It is built statically and started by the Docker engine.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	maxConnectTunnels = 64
	proxyTimeout      = 60 * time.Second
)

type policy struct {
	hosts     map[string]bool
	wildcards []string
	ports     map[int]bool
}

func validHostname(host string) bool {
	if host == "" || len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !labelRune(r) {
				return false
			}
		}
	}
	return true
}

func labelRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-'
}

func parsePolicy() (policy, error) {
	p := policy{hosts: map[string]bool{}, ports: map[int]bool{}}
	rawHosts := os.Getenv("EGRESS_ALLOW_HOSTS")
	var hosts []string
	if err := json.Unmarshal([]byte(rawHosts), &hosts); err != nil {
		if rawHosts != "" {
			return p, fmt.Errorf("EGRESS_ALLOW_HOSTS must be JSON array: %w", err)
		}
	}
	for _, raw := range hosts {
		host := strings.ToLower(strings.TrimSpace(raw))
		if host == "" || strings.ContainsAny(host, "/\\: \t\r\n\x00") {
			return p, fmt.Errorf("invalid allowlist host %q", raw)
		}
		if strings.Contains(host, "*") {
			if !strings.HasPrefix(host, "*.") || strings.Count(host, "*") != 1 {
				return p, fmt.Errorf("invalid allowlist wildcard %q", raw)
			}
			suffix := strings.TrimPrefix(host, "*.")
			if !validHostname(suffix) || !strings.Contains(suffix, ".") {
				return p, fmt.Errorf("invalid allowlist wildcard %q", raw)
			}
			p.wildcards = append(p.wildcards, suffix)
			continue
		}
		if !validHostname(host) {
			return p, fmt.Errorf("invalid allowlist host %q", raw)
		}
		p.hosts[host] = true
	}
	if len(p.hosts) == 0 && len(p.wildcards) == 0 {
		return p, errors.New("EGRESS_ALLOW_HOSTS is empty")
	}
	ports := os.Getenv("EGRESS_ALLOW_PORTS")
	if strings.TrimSpace(ports) == "" {
		ports = "80,443"
	}
	for item := range strings.SplitSeq(ports, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(item))
		if err != nil || n < 1 || n > 65535 {
			return p, fmt.Errorf("invalid EGRESS_ALLOW_PORTS entry %q", item)
		}
		p.ports[n] = true
	}
	return p, nil
}

func (p policy) hostAllowed(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if p.hosts[host] {
		return true
	}
	for _, suffix := range p.wildcards {
		if len(host) > len(suffix)+1 && strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

func (p policy) portAllowed(port int) bool { return p.ports[port] }

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

func publicIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

func dialAllowed(ctx context.Context, host, portText string) (net.Conn, error) {
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portText)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("resolve %s: no addresses", host)
	}
	for _, ip := range ips {
		if !publicIP(ip) {
			return nil, fmt.Errorf("target %s resolves to a non-public address", host)
		}
	}
	dialer := net.Dialer{Timeout: 10 * time.Second}
	var lastErr error
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.Unmap().String(), portText))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// parseAuthority parses a strict host[:port]. Ports must be plain decimal
// digits (no signs or leading zeroes). Hostnames are lowercased and validated.
//
//nolint:gocritic // positional parser results match the simple call sites
func parseAuthority(raw string, defaultPort int, requirePort bool) (string, int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, "/?#@\\ \t\r\n\x00") {
		return "", 0, errors.New("invalid target authority")
	}
	hostPart := raw
	port := defaultPort
	if idx := strings.LastIndex(raw, ":"); idx >= 0 {
		if strings.Count(raw, ":") != 1 {
			return "", 0, errors.New("IPv6 literals are not supported in the allowlist")
		}
		hostPart = raw[:idx]
		portText := raw[idx+1:]
		if portText == "" || strings.HasPrefix(portText, "+") || (len(portText) > 1 && portText[0] == '0') {
			return "", 0, errors.New("invalid target port")
		}
		for _, r := range portText {
			if r < '0' || r > '9' {
				return "", 0, errors.New("invalid target port")
			}
		}
		parsed, err := strconv.Atoi(portText)
		if err != nil || parsed < 1 || parsed > 65535 {
			return "", 0, errors.New("invalid target port")
		}
		port = parsed
	} else if requirePort {
		return "", 0, errors.New("target port is required")
	}
	host := strings.ToLower(strings.TrimSuffix(hostPart, "."))
	if !validHostname(host) {
		return "", 0, errors.New("invalid target hostname")
	}
	if defaultPort != 0 && port == 0 {
		port = defaultPort
	}
	return host, port, nil
}

func sameTarget(h1 string, p1 int, h2 string, p2 int) bool {
	return strings.EqualFold(strings.TrimSuffix(h1, "."), strings.TrimSuffix(h2, ".")) && p1 == p2
}

// connectTarget uses the request-target authority (not the Host header) as the
// canonical CONNECT destination and rejects any disagreement with URL.Host or
// Host.
//
//nolint:gocritic // positional parser results match the simple call sites
func connectTarget(req *http.Request) (string, int, error) {
	raw := strings.TrimSpace(req.RequestURI)
	if raw == "" && req.URL != nil {
		raw = req.URL.Host
	}
	host, port, err := parseAuthority(raw, 0, true)
	if err != nil {
		return "", 0, err
	}
	if req.URL != nil && req.URL.Host != "" {
		h, p, urlErr := parseAuthority(req.URL.Host, 443, false)
		if urlErr != nil || !sameTarget(host, port, h, p) {
			return "", 0, errors.New("CONNECT target mismatch")
		}
	}
	if req.Host != "" {
		h, p, hostErr := parseAuthority(req.Host, 443, false)
		if hostErr != nil || !sameTarget(host, port, h, p) {
			return "", 0, errors.New("CONNECT host header mismatch")
		}
	}
	return host, port, nil
}

//nolint:gocritic // positional parser results match the simple call sites
func httpTarget(req *http.Request) (string, int, error) {
	if req.URL == nil || !req.URL.IsAbs() {
		return "", 0, errors.New("absolute proxy URL is required")
	}
	scheme := strings.ToLower(req.URL.Scheme)
	var defaultPort int
	switch scheme {
	case "http":
		defaultPort = 80
	case "https":
		defaultPort = 443
	default:
		return "", 0, errors.New("only http and https proxy URLs are supported")
	}
	host, port, err := parseAuthority(req.URL.Host, defaultPort, false)
	if err != nil {
		return "", 0, err
	}
	if req.Host != "" {
		h, p, hostErr := parseAuthority(req.Host, defaultPort, false)
		if hostErr != nil || !sameTarget(host, port, h, p) {
			return "", 0, errors.New("host header does not match the proxy URL")
		}
	}
	return host, port, nil
}

var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

func removeHopHeaders(header http.Header) {
	for _, value := range header.Values("Connection") {
		for name := range strings.SplitSeq(value, ",") {
			if name = strings.TrimSpace(name); name != "" {
				header.Del(name)
			}
		}
	}
	for _, name := range hopHeaders {
		header.Del(name)
	}
}

type proxyServer struct {
	policy       policy
	transport    *http.Transport
	connectSlots chan struct{}
	dial         func(context.Context, string, string) (net.Conn, error)
}

func newProxyServer(pol policy) *proxyServer {
	server := &proxyServer{
		policy: pol, connectSlots: make(chan struct{}, maxConnectTunnels),
	}
	server.dial = dialAllowed
	server.transport = &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return server.dial(ctx, host, port)
		},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   4,
		MaxConnsPerHost:       8,
	}
	return server
}

func (s *proxyServer) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method == http.MethodConnect {
		s.handleConnect(w, req)
		return
	}
	s.handleHTTP(w, req)
}

func (s *proxyServer) handleConnect(w http.ResponseWriter, req *http.Request) {
	host, port, err := connectTarget(req)
	if err != nil {
		http.Error(w, "invalid CONNECT target: "+err.Error(), http.StatusBadRequest)
		return
	}
	if !s.policy.hostAllowed(host) || !s.policy.portAllowed(port) {
		http.Error(w, "egress denied: endpoint is not in the sandbox allowlist", http.StatusForbidden)
		slog.Info("egress denied", "method", "CONNECT", "host", strconv.Quote(host), "port", port)
		return
	}
	select {
	case s.connectSlots <- struct{}{}:
	default:
		http.Error(w, "egress busy: too many concurrent tunnels", http.StatusServiceUnavailable)
		return
	}
	slotHeld := true
	defer func() {
		if slotHeld {
			<-s.connectSlots
		}
	}()
	upstream, err := s.dial(req.Context(), host, strconv.Itoa(port))
	if err != nil {
		http.Error(w, "egress blocked: "+err.Error(), http.StatusBadGateway)
		slog.Info("egress blocked", "method", "CONNECT", "host", strconv.Quote(host), "error", err)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(w, "proxy hijack unsupported", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = upstream.Close()
		_ = client.Close()
		return
	}
	if err := buffered.Flush(); err != nil {
		_ = upstream.Close()
		_ = client.Close()
		return
	}
	go func() {
		defer func() { <-s.connectSlots }()
		tunnel(client, buffered.Reader, upstream)
	}()
	slotHeld = false
	slog.Info("egress allowed", "method", "CONNECT", "host", strconv.Quote(host), "port", port)
}

func tunnel(client net.Conn, clientReader io.Reader, upstream net.Conn) {
	defer client.Close()
	defer upstream.Close()
	clientToUpstream := make(chan struct{})
	go func() {
		if _, err := io.Copy(upstream, clientReader); err != nil && !errors.Is(err, net.ErrClosed) {
			slog.Debug("egress tunnel read ended", "error", err)
		}
		if tcp, ok := upstream.(*net.TCPConn); ok {
			if err := tcp.CloseWrite(); err != nil && !errors.Is(err, net.ErrClosed) {
				slog.Debug("egress tunnel upstream half-close ended", "error", err)
			}
		}
		close(clientToUpstream)
	}()
	if _, err := io.Copy(client, upstream); err != nil && !errors.Is(err, net.ErrClosed) {
		slog.Debug("egress tunnel write ended", "error", err)
	}
	if tcp, ok := client.(*net.TCPConn); ok {
		if err := tcp.CloseWrite(); err != nil && !errors.Is(err, net.ErrClosed) {
			slog.Debug("egress tunnel client half-close ended", "error", err)
		}
	}
	_ = client.Close()
	_ = upstream.Close()
	<-clientToUpstream
}

func (s *proxyServer) handleHTTP(w http.ResponseWriter, req *http.Request) {
	host, port, err := httpTarget(req)
	if err != nil {
		http.Error(w, "invalid proxy request: "+err.Error(), http.StatusBadRequest)
		return
	}
	if !s.policy.hostAllowed(host) || !s.policy.portAllowed(port) {
		http.Error(w, "egress denied: endpoint is not in the sandbox allowlist", http.StatusForbidden)
		slog.Info("egress denied", "method", req.Method, "host", strconv.Quote(host), "port", port)
		return
	}
	// A client may half-close its write side after sending an HTTP request.
	// Go then cancels req.Context(), so use a bounded detached context rather
	// than aborting a response that the client is still waiting to read.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(req.Context()), proxyTimeout)
	defer cancel()
	out := req.Clone(ctx)
	out.RequestURI = ""
	out.Host = req.URL.Host
	removeHopHeaders(out.Header)
	resp, err := s.transport.RoundTrip(out)
	if err != nil {
		http.Error(w, "egress blocked: "+err.Error(), http.StatusBadGateway)
		slog.Info("egress blocked", "method", req.Method, "host", strconv.Quote(host), "error", err)
		return
	}
	defer resp.Body.Close()
	removeHopHeaders(resp.Header)
	for key, values := range resp.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, resp.Body); err != nil {
		slog.Debug("egress response copy ended", "error", err)
	}
	slog.Info("egress allowed", "method", req.Method, "host", strconv.Quote(host), "port", port)
}

func listenAddress() string {
	listen := os.Getenv("EGRESS_LISTEN")
	if listen == "" {
		listen = "0.0.0.0:3128"
	}
	return listen
}

func runHealthcheck() int {
	host, port, err := net.SplitHostPort(listenAddress())
	if err != nil {
		return 1
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	dialer := &net.Dialer{Timeout: time.Second}
	conn, err := dialer.DialContext(context.Background(), "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return 1
	}
	_ = conn.Close()
	return 0
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "-healthcheck" {
		os.Exit(runHealthcheck())
	}
	pol, err := parsePolicy()
	if err != nil {
		slog.Error("egress policy error", "error", err)
		os.Exit(1)
	}
	listen := listenAddress()
	server := &http.Server{
		Addr: listen, Handler: newProxyServer(pol),
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second,
	}
	slog.Info("egress allowlist proxy listening", "address", listen)
	if err := server.ListenAndServe(); err != nil {
		slog.Error("egress proxy stopped", "error", err)
		os.Exit(1)
	}
}
