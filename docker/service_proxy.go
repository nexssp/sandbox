package docker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	serviceProxyDialTimeout    = 5 * time.Second
	serviceProxyMaxConnections = 64
)

type serviceProxy struct {
	listener    net.Listener
	target      string
	hostPort    int
	ctx         context.Context
	cancel      context.CancelFunc
	connections chan struct{}
	mu          sync.Mutex
	active      map[net.Conn]struct{}
	acceptDone  chan struct{}
	workers     sync.WaitGroup
	closeOnce   sync.Once
}

// newServiceProxy exposes a service through a loopback-only host listener.
// target must be an IP address obtained from Docker inspection.
// Long-lived connections count toward a fixed per-service cap; new connections
// are closed and logged at debug level when all slots are occupied.
func newServiceProxy(ctx context.Context, target string) (*serviceProxy, error) {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("invalid service proxy target %q: %w", target, err)
	}
	if net.ParseIP(host) == nil {
		return nil, fmt.Errorf("service proxy target host %q is not an IP address", host)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("service proxy target port %q is invalid", portText)
	}

	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen on loopback: %w", err)
	}
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		_ = listener.Close()
		return nil, errors.New("loopback listener returned a non-TCP address")
	}

	proxyCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	proxy := &serviceProxy{
		listener:    listener,
		target:      target,
		hostPort:    address.Port,
		ctx:         proxyCtx,
		cancel:      cancel,
		connections: make(chan struct{}, serviceProxyMaxConnections),
		active:      make(map[net.Conn]struct{}),
		acceptDone:  make(chan struct{}),
	}
	go proxy.serve()
	return proxy, nil
}

func (p *serviceProxy) serve() {
	defer close(p.acceptDone)
	for {
		client, err := p.listener.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				slog.Debug("docker: service proxy accept failed", "error", err)
			}
			return
		}
		select {
		case p.connections <- struct{}{}:
			p.workers.Go(func() {
				defer func() { <-p.connections }()
				p.forward(client)
			})
		default:
			slog.Debug("docker: service proxy connection limit reached", "limit", serviceProxyMaxConnections)
			_ = client.Close()
		}
	}
}

func (p *serviceProxy) forward(client net.Conn) {
	if !p.track(client) {
		_ = client.Close()
		return
	}
	defer p.untrack(client)
	defer client.Close()

	dialer := net.Dialer{Timeout: serviceProxyDialTimeout}
	upstream, err := dialer.DialContext(p.ctx, "tcp", p.target)
	if err != nil {
		slog.Debug("docker: service proxy upstream dial failed", "target", p.target, "error", err)
		return
	}
	if !p.track(upstream) {
		_ = upstream.Close()
		return
	}
	defer p.untrack(upstream)
	defer upstream.Close()

	clientToUpstreamDone := make(chan struct{})
	go func() {
		if _, copyErr := io.Copy(upstream, client); copyErr != nil && !errors.Is(copyErr, net.ErrClosed) {
			slog.Debug("docker: service proxy client copy failed", "error", copyErr)
		}
		if tcp, ok := upstream.(*net.TCPConn); ok {
			if closeWriteErr := tcp.CloseWrite(); closeWriteErr != nil && !errors.Is(closeWriteErr, net.ErrClosed) {
				slog.Debug("docker: service proxy upstream half-close failed", "error", closeWriteErr)
			}
		}
		close(clientToUpstreamDone)
	}()
	if _, upstreamCopyErr := io.Copy(client, upstream); upstreamCopyErr != nil && !errors.Is(upstreamCopyErr, net.ErrClosed) {
		slog.Debug("docker: service proxy upstream copy failed", "error", upstreamCopyErr)
	}
	_ = client.Close()
	_ = upstream.Close()
	<-clientToUpstreamDone
}

func (p *serviceProxy) track(connection net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() != nil {
		return false
	}
	p.active[connection] = struct{}{}
	return true
}

func (p *serviceProxy) untrack(connection net.Conn) {
	p.mu.Lock()
	delete(p.active, connection)
	p.mu.Unlock()
}

func (p *serviceProxy) Close() {
	if p == nil {
		return
	}
	p.closeOnce.Do(func() {
		p.cancel()
		if err := p.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			slog.Debug("docker: close service proxy listener failed", "error", err)
		}
		<-p.acceptDone
		p.mu.Lock()
		for connection := range p.active {
			_ = connection.Close()
		}
		p.mu.Unlock()
		p.workers.Wait()
	})
}
