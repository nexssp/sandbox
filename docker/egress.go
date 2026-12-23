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
	"time"

	"github.com/nexssp/sandbox"
	"github.com/nexssp/sandbox/internal/runtimecleanup"
)

type dockerEgress struct {
	networkName string
	proxyName   string
	lease       *runtimecleanup.Lease
}

func egressLabelRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-'
}

func validateEgressOptions(hosts []string, ports []int) error {
	if len(hosts) == 0 {
		return errors.New("allowlist egress requires at least one allowed host")
	}
	for _, raw := range hosts {
		host := strings.ToLower(strings.TrimSpace(raw))
		suffix, wildcard := strings.CutPrefix(host, "*.")
		if !wildcard {
			if strings.ContainsAny(host, "*:") {
				return fmt.Errorf("invalid allowlist host %q", raw)
			}
			suffix = host
		} else if !strings.Contains(suffix, ".") {
			return fmt.Errorf("invalid allowlist wildcard %q", raw)
		}
		if suffix == "" || len(suffix) > 253 || strings.HasPrefix(suffix, ".") || strings.HasSuffix(suffix, ".") {
			return fmt.Errorf("invalid allowlist host %q", raw)
		}
		for label := range strings.SplitSeq(suffix, ".") {
			if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return fmt.Errorf("invalid allowlist host %q", raw)
			}
			for _, r := range label {
				if !egressLabelRune(r) {
					return fmt.Errorf("invalid allowlist host %q", raw)
				}
			}
		}
	}
	for _, port := range ports {
		if port < 1 || port > 65535 {
			return fmt.Errorf("invalid allowlist port %d", port)
		}
	}
	return nil
}

func (d *SandboxEngine) egressCleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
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
	if err := sandbox.ValidateImageReference(d.egressProxyImage); err != nil {
		return nil, fmt.Errorf("docker: invalid egress proxy image: %w", err)
	}
	networkName := d.containerName + "-egress"
	proxyName := networkName + "-proxy"
	porcelain := &dockerEgress{networkName: networkName, proxyName: proxyName}
	networkLabels, err := runtimecleanup.LabelArgs(d.workspaceDir, networkName)
	if err != nil {
		return nil, fmt.Errorf("prepare egress network labels: %w", err)
	}
	proxyLabels, err := runtimecleanup.LabelArgs(d.workspaceDir, proxyName)
	if err != nil {
		return nil, fmt.Errorf("prepare egress proxy labels: %w", err)
	}
	lease, err := runtimecleanup.Acquire(proxyName)
	if err != nil {
		return nil, fmt.Errorf("acquire egress proxy lease: %w", err)
	}
	porcelain.lease = lease
	releaseLease := func() {
		if porcelain.lease != nil {
			if leaseErr := porcelain.lease.Close(); leaseErr != nil {
				slog.Debug("docker egress lease release failed", "error", leaseErr)
			}
			porcelain.lease = nil
		}
	}
	cleanup := func() {
		cleanupCtx, cancel := d.egressCleanupContext(ctx)
		defer cancel()
		if err := exec.CommandContext(cleanupCtx, "docker", "rm", "-f", proxyName).Run(); err != nil {
			slog.Debug("docker egress cleanup proxy failed", "error", err)
		}
		if err := exec.CommandContext(cleanupCtx, "docker", "network", "rm", networkName).Run(); err != nil {
			slog.Debug("docker egress cleanup network failed", "error", err)
		}
		releaseLease()
	}
	networkArgs := append([]string{"network", "create", "--internal"}, networkLabels...)
	networkArgs = append(networkArgs, "--label", "nexss.sandbox.egress=1", networkName)
	if out, err := exec.CommandContext(ctx, "docker", networkArgs...).CombinedOutput(); err != nil {
		releaseLease()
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
		"--memory", "96m", "--memory-swap", "96m", "--cpus", "0.25",
		"--pids-limit", "32", "--ulimit", "nofile=256:256",
		"--log-driver", "json-file", "--log-opt", "max-size=1m", "--log-opt", "max-file=1",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
		"-e", "EGRESS_ALLOW_HOSTS=" + string(hostsJSON),
		"-e", "EGRESS_ALLOW_PORTS=" + strings.Join(portText, ","),
		"--entrypoint", "/egress-proxy",
	}
	runArgs = append(runArgs, proxyLabels...)
	runArgs = append(runArgs, "--label", "nexss.sandbox.egress=1", d.egressProxyImage)
	if out, err := exec.CommandContext(ctx, "docker", runArgs...).CombinedOutput(); err != nil {
		cleanup()
		return nil, fmt.Errorf("docker egress proxy run: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.CommandContext(ctx, "docker", "network", "connect", "bridge", proxyName).CombinedOutput(); err != nil {
		cleanup()
		return nil, fmt.Errorf("docker egress proxy connect bridge: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if err := waitForEgressReady(ctx, proxyName); err != nil {
		cleanup()
		return nil, err
	}
	d.egress = porcelain
	return porcelain, nil
}

func waitForEgressReady(ctx context.Context, proxyName string) error {
	deadline := time.Now().Add(5 * time.Second)
	for {
		checkCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		err := exec.CommandContext(checkCtx, "docker", "exec", proxyName, "/egress-proxy", "-healthcheck").Run()
		cancel()
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("docker egress proxy %q did not become ready: %w", proxyName, err)
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (d *SandboxEngine) closeEgress(ctx context.Context) error {
	d.egressMu.Lock()
	egress := d.egress
	d.egress = nil
	d.egressMu.Unlock()
	if egress == nil {
		return nil
	}
	cleanupCtx, cancel := d.egressCleanupContext(ctx)
	defer cancel()
	var cleanupErr error
	if err := exec.CommandContext(cleanupCtx, "docker", "rm", "-f", egress.proxyName).Run(); err != nil { //nolint:gosec // name is generated internally
		cleanupErr = errors.Join(cleanupErr, fmt.Errorf("remove egress proxy %q: %w", egress.proxyName, err))
	}
	if err := exec.CommandContext(cleanupCtx, "docker", "network", "rm", egress.networkName).Run(); err != nil { //nolint:gosec // name is generated internally
		cleanupErr = errors.Join(cleanupErr, fmt.Errorf("remove egress network %q: %w", egress.networkName, err))
	}
	if egress.lease != nil {
		cleanupErr = errors.Join(cleanupErr, egress.lease.Close())
	}
	return cleanupErr
}

// pruneOrphanEgressNetworks removes labeled egress networks that have no
// attached containers. Stale proxy containers are handled by
// runtimecleanup.PruneStale before this function runs, so a crash cannot
// permanently consume Docker address pools.
func pruneOrphanEgressNetworks(ctx context.Context, workspaceDir string, maxAge time.Duration) error {
	local, err := runtimecleanup.IsLocalRuntime(ctx, "docker")
	if err != nil {
		return fmt.Errorf("determine whether docker daemon is local: %w", err)
	}
	if !local {
		return nil
	}
	labels, err := runtimecleanup.Labels(workspaceDir, "network-prune")
	if err != nil {
		return fmt.Errorf("prepare egress network cleanup labels: %w", err)
	}
	args := []string{"network", "ls", "--filter", "label=nexss.sandbox.egress=1"}
	for key, value := range labels {
		if key == "io.nexss.sandbox.lease" {
			continue
		}
		args = append(args, "--filter", "label="+key+"="+value)
	}
	args = append(args, "--format", "{{.Name}}")
	out, err := exec.CommandContext(ctx, "docker", args...).Output()
	if err != nil {
		return fmt.Errorf("list egress networks: %w", err)
	}
	var cleanupErr error
	for name := range strings.FieldsSeq(strings.TrimSpace(string(out))) {
		if !strings.HasPrefix(name, "nexss-sandbox-") || !strings.HasSuffix(name, "-egress") {
			continue
		}
		infoOut, inspectErr := exec.CommandContext(ctx, "docker", "network", "inspect", "--format", "{{.Created}}|{{len .Containers}}", name).Output()
		if inspectErr != nil {
			continue
		}
		parts := strings.SplitN(strings.TrimSpace(string(infoOut)), "|", 2)
		if len(parts) != 2 || parts[1] != "0" {
			continue
		}
		created, parseErr := time.Parse(time.RFC3339Nano, parts[0])
		if parseErr != nil || time.Since(created) < maxAge {
			continue
		}
		if removeErr := exec.CommandContext(ctx, "docker", "network", "rm", name).Run(); removeErr != nil {
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("remove orphan egress network %q: %w", name, removeErr))
		}
	}
	return cleanupErr
}
