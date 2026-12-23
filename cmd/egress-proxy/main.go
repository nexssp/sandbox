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

type policy struct {
	hosts map[string]bool
	ports map[int]bool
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
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h != "" && !strings.ContainsAny(h, "/\\ \t") {
			p.hosts[h] = true
		}
	}
	if len(p.hosts) == 0 {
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
	for allowed := range p.hosts {
		if strings.HasPrefix(allowed, "*.") && strings.HasSuffix(host, allowed[1:]) {
			return true
		}
	}
	return false
}

func (p policy) portAllowed(port int) bool { return p.ports[port] }

func publicIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	// CGNAT, documentation, benchmarking and protocol-assignment ranges.
	blocked := []string{
		"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32",
		"fc00::/7", "fe80::/10", "ff00::/8", "2001:db8::/32",
	}
	for _, cidr := range blocked {
		prefix := netip.MustParsePrefix(cidr)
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

func targetOf(req *http.Request) (hostname, port string, err error) {
	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}
	if host == "" {
		return "", "", errors.New("missing target host")
	}
	hostname = host
	port = "80"
	if req.URL != nil && req.URL.Scheme == "https" {
		port = "443"
	}
	if h, p, splitErr := net.SplitHostPort(host); splitErr == nil {
		hostname, port = h, p
	}
	return strings.Trim(hostname, "[]"), port, nil
}

//nolint:gocyclo // one handler covers CONNECT and plain HTTP proxy paths
func main() {
	pol, err := parsePolicy()
	if err != nil {
		slog.Error("egress policy error", "error", err)
		os.Exit(1)
	}
	listen := os.Getenv("EGRESS_LISTEN")
	if listen == "" {
		listen = "0.0.0.0:3128"
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodConnect {
			host, port, err := targetOf(req)
			portNum, portErr := strconv.Atoi(port)
			if err != nil || portErr != nil || !pol.hostAllowed(host) || !pol.portAllowed(portNum) {
				http.Error(w, "egress denied: endpoint is not in the sandbox allowlist", http.StatusForbidden)
				slog.Info("egress denied", "method", "CONNECT", "host", strconv.Quote(req.Host))
				return
			}
			upstream, err := dialAllowed(req.Context(), host, port)
			if err != nil {
				http.Error(w, "egress blocked: "+err.Error(), http.StatusBadGateway)
				slog.Info("egress blocked", "method", "CONNECT", "host", strconv.Quote(req.Host), "error", err)
				return
			}
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				_ = upstream.Close()
				http.Error(w, "proxy hijack unsupported", http.StatusInternalServerError)
				return
			}
			client, _, err := hijacker.Hijack()
			if err != nil {
				_ = upstream.Close()
				return
			}
			if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
				_ = upstream.Close()
				_ = client.Close()
				return
			}
			go func() {
				defer client.Close()
				defer upstream.Close()
				done := make(chan struct{}, 2)
				go func() {
					if _, err := io.Copy(upstream, client); err != nil && !errors.Is(err, net.ErrClosed) {
						slog.Debug("egress stream ended", "error", err)
					}
					done <- struct{}{}
				}()
				go func() {
					if _, err := io.Copy(client, upstream); err != nil && !errors.Is(err, net.ErrClosed) {
						slog.Debug("egress stream ended", "error", err)
					}
					done <- struct{}{}
				}()
				<-done
			}()
			slog.Info("egress allowed", "method", "CONNECT", "host", strconv.Quote(req.Host))
			return
		}
		host, port, err := targetOf(req)
		portNum, portErr := strconv.Atoi(port)
		if err != nil || portErr != nil || !pol.hostAllowed(host) || !pol.portAllowed(portNum) {
			http.Error(w, "egress denied: endpoint is not in the sandbox allowlist", http.StatusForbidden)
			slog.Info("egress denied", "method", req.Method, "host", strconv.Quote(req.Host))
			return
		}
		proxyCtx, cancel := context.WithTimeout(context.WithoutCancel(req.Context()), 60*time.Second)
		defer cancel()
		out := req.Clone(proxyCtx)
		out.RequestURI = ""
		out.Header.Del("Proxy-Connection")
		out.Header.Del("Proxy-Authorization")
		transport := &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				h, p, splitErr := net.SplitHostPort(addr)
				if splitErr != nil {
					return nil, splitErr
				}
				return dialAllowed(ctx, h, p)
			},
			TLSHandshakeTimeout: 10 * time.Second,
		}
		resp, err := transport.RoundTrip(out)
		if err != nil {
			http.Error(w, "egress blocked: "+err.Error(), http.StatusBadGateway)
			slog.Info("egress blocked", "method", req.Method, "host", strconv.Quote(req.Host), "error", err)
			return
		}
		defer resp.Body.Close()
		for key, values := range resp.Header {
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
		w.WriteHeader(resp.StatusCode)
		if _, err := io.Copy(w, resp.Body); err != nil {
			slog.Debug("egress response copy ended", "error", err)
		}
		slog.Info("egress allowed", "method", req.Method, "host", strconv.Quote(req.Host))
	})
	server := &http.Server{Addr: listen, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	slog.Info("egress allowlist proxy listening", "address", listen)
	if err := server.ListenAndServe(); err != nil {
		slog.Error("egress proxy stopped", "error", err)
		os.Exit(1)
	}
}
