package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"strconv"
	"strings"
)

type dockerEgress struct {
	networkName string
	proxyName   string
}

func (d *SandboxEngine) ensureEgress(ctx context.Context) (*dockerEgress, error) {
	d.egressMu.Lock()
	defer d.egressMu.Unlock()
	if d.egress != nil {
		return d.egress, nil
	}
	if len(d.egressAllowHosts) == 0 {
		return nil, errors.New("docker: allowlist egress has no allowed hosts")
	}
	if strings.TrimSpace(d.egressProxyImage) == "" {
		return nil, errors.New("docker: allowlist egress requires an egress proxy image")
	}
	networkName := d.containerName + "-egress"
	proxyName := networkName + "-proxy"
	porcelain := &dockerEgress{networkName: networkName, proxyName: proxyName}
	cleanup := func() {
		if err := exec.CommandContext(ctx, "docker", "rm", "-f", proxyName).Run(); err != nil {
			slog.Debug("docker egress cleanup proxy failed", "error", err)
		}
		if err := exec.CommandContext(ctx, "docker", "network", "rm", networkName).Run(); err != nil {
			slog.Debug("docker egress cleanup network failed", "error", err)
		}
	}
	if out, err := exec.CommandContext(ctx, "docker", "network", "create", "--internal", "--label", "nexss.sandbox.egress=1", networkName).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("docker egress network create: %w: %s", err, strings.TrimSpace(string(out)))
	}
	hostsJSON, marshalErr := json.Marshal(d.egressAllowHosts)
	if marshalErr != nil {
		cleanup()
		return nil, fmt.Errorf("encode egress allowlist: %w", marshalErr)
	}
	ports := d.egressAllowPorts
	if len(ports) == 0 {
		ports = []int{80, 443}
	}
	portText := make([]string, 0, len(ports))
	for _, port := range ports {
		portText = append(portText, strconv.Itoa(port))
	}
	runArgs := []string{
		"run", "-d", "--name", proxyName,
		"--network", networkName, "--network-alias", "egress",
		"--read-only", "--security-opt", "no-new-privileges", "--cap-drop", "ALL",
		"--user", "65534:65534",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
		"-e", "EGRESS_ALLOW_HOSTS=" + string(hostsJSON),
		"-e", "EGRESS_ALLOW_PORTS=" + strings.Join(portText, ","),
		"--entrypoint", "/egress-proxy",
		d.egressProxyImage,
	}
	if out, err := exec.CommandContext(ctx, "docker", runArgs...).CombinedOutput(); err != nil {
		cleanup()
		return nil, fmt.Errorf("docker egress proxy run: %w: %s", err, strings.TrimSpace(string(out)))
	}
	// The proxy needs outbound access to reach allowlisted destinations, while
	// sandbox containers remain attached only to the internal network.
	if out, err := exec.CommandContext(ctx, "docker", "network", "connect", "bridge", proxyName).CombinedOutput(); err != nil {
		cleanup()
		return nil, fmt.Errorf("docker egress proxy connect bridge: %w: %s", err, strings.TrimSpace(string(out)))
	}
	d.egress = porcelain
	return porcelain, nil
}

func (d *SandboxEngine) closeEgress(ctx context.Context) error {
	d.egressMu.Lock()
	egress := d.egress
	d.egress = nil
	d.egressMu.Unlock()
	if egress == nil {
		return nil
	}
	var cleanupErr error
	if err := exec.CommandContext(ctx, "docker", "rm", "-f", egress.proxyName).Run(); err != nil { //nolint:gosec // name is generated internally
		cleanupErr = errors.Join(cleanupErr, fmt.Errorf("remove egress proxy %q: %w", egress.proxyName, err))
	}
	if err := exec.CommandContext(ctx, "docker", "network", "rm", egress.networkName).Run(); err != nil { //nolint:gosec // name is generated internally
		cleanupErr = errors.Join(cleanupErr, fmt.Errorf("remove egress network %q: %w", egress.networkName, err))
	}
	return cleanupErr
}
