package docker

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func TestServiceProxyForwardsHTTPAndCloses(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "service response")
	}))
	defer server.Close()

	proxy, err := newServiceProxy(t.Context(), server.Listener.Addr().String())
	if err != nil {
		t.Fatalf("newServiceProxy: %v", err)
	}
	t.Cleanup(proxy.Close)

	listenerHost, listenerPort, err := net.SplitHostPort(proxy.listener.Addr().String())
	if err != nil || listenerHost != "127.0.0.1" {
		t.Fatalf("proxy listener = %q, %v; want loopback", proxy.listener.Addr(), err)
	}
	port, err := strconv.Atoi(listenerPort)
	if err != nil || port != proxy.hostPort {
		t.Fatalf("proxy host port = %d, listener port %q, error %v", proxy.hostPort, listenerPort, err)
	}

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+net.JoinHostPort(listenerHost, listenerPort), http.NoBody)
	if err != nil {
		t.Fatalf("create proxy request: %v", err)
	}
	response, err := (&http.Client{Timeout: time.Second}).Do(request)
	if err != nil {
		t.Fatalf("request through service proxy: %v", err)
	}
	body, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil {
		t.Fatalf("read proxy response: read %v, close %v", readErr, closeErr)
	}
	if response.StatusCode != http.StatusOK || string(body) != "service response" {
		t.Fatalf("proxy response = %d %q", response.StatusCode, body)
	}

	proxy.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	connection, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(listenerHost, listenerPort))
	if err == nil {
		_ = connection.Close()
		t.Fatal("proxy accepted a connection after Close")
	}
}

func TestServiceProxyCloseTerminatesActiveConnections(t *testing.T) {
	upstream, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for upstream test server: %v", err)
	}
	defer upstream.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		connection, acceptErr := upstream.Accept()
		if acceptErr == nil {
			accepted <- connection
		}
	}()

	proxy, err := newServiceProxy(t.Context(), upstream.Addr().String())
	if err != nil {
		t.Fatalf("newServiceProxy: %v", err)
	}
	dialer := net.Dialer{Timeout: time.Second}
	client, err := dialer.DialContext(t.Context(), "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(proxy.hostPort)))
	if err != nil {
		proxy.Close()
		t.Fatalf("connect to proxy: %v", err)
	}
	defer client.Close()

	var serverConnection net.Conn
	select {
	case serverConnection = <-accepted:
	case <-time.After(time.Second):
		proxy.Close()
		t.Fatal("proxy did not connect to upstream")
	}
	defer serverConnection.Close()

	proxy.Close()
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("set client read deadline: %v", err)
	}
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("client connection remained open after proxy Close")
	}
}
