package main

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func testPolicy(hosts ...string) policy {
	p := policy{hosts: map[string]bool{}, ports: map[int]bool{80: true, 443: true}}
	for _, host := range hosts {
		if suffix, ok := strings.CutPrefix(host, "*."); ok {
			p.wildcards = append(p.wildcards, suffix)
		} else {
			p.hosts[host] = true
		}
	}
	return p
}

func TestHostAllowlistExactAndWildcard(t *testing.T) {
	t.Parallel()
	p := testPolicy("proxy.golang.org", "*.example.com", "example.com")
	for _, host := range []string{"proxy.golang.org", "api.example.com", "EXAMPLE.COM."} {
		if !p.hostAllowed(host) {
			t.Fatalf("host %q should be allowed", host)
		}
	}
	for _, host := range []string{"github.com", "badexample.com", ".example.com", "notexample.com"} {
		if p.hostAllowed(host) {
			t.Fatalf("host %q should be denied", host)
		}
	}
}

func TestPublicIPRejectsLocalAndReserved(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{
		"0.0.0.1", "127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1",
		"224.0.0.1", "::1", "fc00::1", "fe80::1", "64:ff9b::a00:1", "64:ff9b:1::a00:1",
	} {
		if publicIP(netip.MustParseAddr(raw)) {
			t.Fatalf("IP %s must not be public", raw)
		}
	}
	for _, raw := range []string{"93.184.216.34", "1.1.1.1", "2606:4700:4700::1111"} {
		if !publicIP(netip.MustParseAddr(raw)) {
			t.Fatalf("IP %s should be public", raw)
		}
	}
}

func TestRemoveHopHeadersUsesConnectionBeforeDeletingIt(t *testing.T) {
	t.Parallel()
	header := http.Header{"Connection": {"X-Custom-Hop"}, "X-Custom-Hop": {"secret"}, "Keep-Alive": {"timeout=5"}, "X-Keep": {"yes"}}
	removeHopHeaders(header)
	if header.Get("X-Custom-Hop") != "" || header.Get("Connection") != "" || header.Get("Keep-Alive") != "" {
		t.Fatalf("hop headers remain: %v", header)
	}
	if header.Get("X-Keep") != "yes" {
		t.Fatalf("end-to-end header was removed: %v", header)
	}
}

func TestHTTPTargetRejectsHostHeaderMismatchAndBadPorts(t *testing.T) {
	t.Parallel()
	good, err := url.Parse("http://allowed.example/path")
	if err != nil {
		t.Fatal(err)
	}
	req := &http.Request{Method: http.MethodGet, URL: good, Host: "allowed.example"}
	if host, port, targetErr := httpTarget(req); targetErr != nil || host != "allowed.example" || port != 80 {
		t.Fatalf("good target = %q %d %v", host, port, targetErr)
	}
	evil, _ := url.Parse("http://evil.example:22/")
	req.URL, req.Host = evil, "allowed.example"
	if _, _, targetErr := httpTarget(req); targetErr == nil {
		t.Fatal("Host header mismatch was accepted")
	}
	for _, bad := range []string{
		"ftp://allowed.example/", "/relative",
	} {
		parsed, parseErr := url.Parse(bad)
		if parseErr != nil {
			t.Fatalf("parse %q: %v", bad, parseErr)
		}
		if _, _, targetErr := httpTarget(&http.Request{Method: http.MethodGet, URL: parsed, Host: parsed.Host}); targetErr == nil {
			t.Fatalf("bad target %q was accepted", bad)
		}
	}
	for _, authority := range []string{
		"allowed.example:+443", "allowed.example:0443", "allowed.example:22x",
		"allowed.example:0", "allowed.example:65536",
	} {
		if _, _, targetErr := parseAuthority(authority, 0, true); targetErr == nil {
			t.Fatalf("bad authority %q was accepted", authority)
		}
	}
}

func TestConnectTargetRejectsAnyAuthorityMismatch(t *testing.T) {
	t.Parallel()
	cases := []*http.Request{
		{Method: http.MethodConnect, RequestURI: "allowed.example:443", Host: "evil.example:443", URL: &url.URL{Host: "allowed.example:443"}},
		{Method: http.MethodConnect, RequestURI: "allowed.example:443", Host: "allowed.example:443", URL: &url.URL{Host: "evil.example:443"}},
		{Method: http.MethodConnect, RequestURI: "allowed.example", Host: "allowed.example", URL: &url.URL{Host: "allowed.example"}},
	}
	for _, req := range cases {
		if _, _, err := connectTarget(req); err == nil {
			t.Fatalf("mismatched CONNECT accepted: request=%q host=%q url=%q", req.RequestURI, req.Host, req.URL.Host)
		}
	}
	req := &http.Request{Method: http.MethodConnect, RequestURI: "allowed.example:443", Host: "allowed.example:443", URL: &url.URL{Host: "allowed.example:443"}}
	if host, port, err := connectTarget(req); err != nil || host != "allowed.example" || port != 443 {
		t.Fatalf("valid CONNECT = %q %d %v", host, port, err)
	}
}

func TestProxyRejectsMismatchedPlainRequestBeforeDialing(t *testing.T) {
	t.Parallel()
	server := newProxyServer(testPolicy("allowed.example"))
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://evil.example/", http.NoBody)
	req.Host = "allowed.example"
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://allowed.example:22/", http.NoBody)
	rec = httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disallowed port status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestConnectTunnelPreservesClientHalfClose(t *testing.T) {
	t.Parallel()
	var listenConfig net.ListenConfig
	target, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		conn, acceptErr := target.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		request, _ := io.ReadAll(conn)
		if string(request) == "ping" {
			_, _ = conn.Write([]byte("pong"))
		}
	}()
	server := newProxyServer(testPolicy("allowed.example"))
	server.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", target.Addr().String())
	}
	proxy := httptest.NewServer(server)
	defer proxy.Close()
	addr := strings.TrimPrefix(proxy.URL, "http://")
	var dialer net.Dialer
	conn, err := dialer.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, "CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n")
	buffer := make([]byte, len("HTTP/1.1 200 Connection Established\r\n\r\n"))
	if _, err := io.ReadFull(conn, buffer); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "ping")
	if tcp, ok := conn.(*net.TCPConn); ok {
		if err := tcp.CloseWrite(); err != nil {
			t.Fatal(err)
		}
	}
	response, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if string(response) != "pong" {
		t.Fatalf("response = %q, want pong", response)
	}
}

func TestParsePolicyRejectsBadHosts(t *testing.T) {
	for _, raw := range []string{`["*."]`, `["*.com"]`, `["example.com:443"]`, `["example.com\r\nX: y"]`, `[]`} {
		t.Setenv("EGRESS_ALLOW_HOSTS", raw)
		t.Setenv("EGRESS_ALLOW_PORTS", "443")
		if _, err := parsePolicy(); err == nil {
			t.Fatalf("policy %s was accepted", raw)
		}
	}
	t.Setenv("EGRESS_ALLOW_HOSTS", `["*.example.com","proxy.golang.org"]`)
	t.Setenv("EGRESS_ALLOW_PORTS", "443")
	if p, err := parsePolicy(); err != nil || !p.hostAllowed("api.example.com") || !p.hostAllowed("proxy.golang.org") {
		t.Fatalf("valid policy failed: %v", err)
	}
}

func TestPlainHTTPRequestAfterClientHalfClose(t *testing.T) {
	t.Parallel()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	server := newProxyServer(testPolicy("allowed.example"))
	var dialer net.Dialer
	server.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", strings.TrimPrefix(upstream.URL, "http://"))
	}
	proxy := httptest.NewServer(server)
	defer proxy.Close()
	conn, err := dialer.DialContext(t.Context(), "tcp", strings.TrimPrefix(proxy.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, "GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n")
	if tcp, ok := conn.(*net.TCPConn); ok {
		if err := tcp.CloseWrite(); err != nil {
			t.Fatal(err)
		}
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("status=%d body=%q err=%v", response.StatusCode, body, err)
	}
}

func TestConnectSlotsStayHeldForOpenTunnel(t *testing.T) {
	t.Parallel()
	var listenConfig net.ListenConfig
	target, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			conn, acceptErr := target.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	server := newProxyServer(testPolicy("allowed.example"))
	server.connectSlots = make(chan struct{}, 1)
	var dialer net.Dialer
	server.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", target.Addr().String())
	}
	proxy := httptest.NewServer(server)
	defer proxy.Close()
	proxyAddr := strings.TrimPrefix(proxy.URL, "http://")
	first, err := dialer.DialContext(t.Context(), "tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	_, _ = io.WriteString(first, "CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n")
	header := make([]byte, len("HTTP/1.1 200 Connection Established\r\n\r\n"))
	if _, err := io.ReadFull(first, header); err != nil {
		t.Fatal(err)
	}
	second, err := dialer.DialContext(t.Context(), "tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	_, _ = io.WriteString(second, "CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n")
	status := make([]byte, len("HTTP/1.1 503 Service Unavailable\r\n"))
	if _, err := io.ReadFull(second, status); err != nil {
		t.Fatal(err)
	}
	if string(status) != "HTTP/1.1 503 Service Unavailable\r\n" {
		t.Fatalf("second CONNECT status = %q, want 503", status)
	}
}
