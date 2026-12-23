package main

import (
	"net/netip"
	"testing"
)

func TestHostAllowlistExactAndWildcard(t *testing.T) {
	t.Parallel()
	p := policy{hosts: map[string]bool{"proxy.golang.org": true, "*.example.com": true, "example.com": true}}
	for _, host := range []string{"proxy.golang.org", "api.example.com", "EXAMPLE.COM."} {
		if !p.hostAllowed(host) {
			t.Fatalf("host %q should be allowed", host)
		}
	}
	for _, host := range []string{"github.com", "badexample.com", "notexample.com"} {
		if p.hostAllowed(host) {
			t.Fatalf("host %q should be denied", host)
		}
	}
}

func TestPublicIPRejectsLocalAndReserved(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "::1", "fc00::1", "fe80::1"} {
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
