package manager

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestDockerEgressAllowlistIntegration(t *testing.T) {
	if os.Getenv("SANDBOX_EGRESS_INTEGRATION") != "1" {
		t.Skip("set SANDBOX_EGRESS_INTEGRATION=1 to run Docker egress integration test")
	}
	proxyImage := os.Getenv("NEXSS_EGRESS_PROXY_IMAGE")
	if proxyImage == "" {
		t.Skip("set NEXSS_EGRESS_PROXY_IMAGE to an image built with task build:egress-proxy")
	}
	mgr := New()
	defer mgr.Close()
	cfg := Config{
		Engine: "docker", Image: "alpine:3.20", Workspace: t.TempDir(),
		StateRoot: t.TempDir(), MaxSessions: 2, NetworkMode: "allowlist",
		AllowHosts: []string{"example.com"}, EgressProxyImage: proxyImage,
	}
	allowed, err := mgr.Run(t.Context(), cfg, RunRequest{
		SessionID: "egress-smoke", Command: "wget", Args: []string{"-O-", "https://example.com"},
	})
	if err != nil {
		t.Fatalf("allowed run: %v", err)
	}
	if allowed.ExitCode != 0 || !strings.Contains(allowed.Stdout, "Example Domain") {
		if names, err := exec.CommandContext(t.Context(), "docker", "ps", "--format", "{{.Names}}").Output(); err == nil {
			for name := range strings.FieldsSeq(string(names)) {
				if strings.HasSuffix(name, "-proxy") {
					if logs, logErr := exec.CommandContext(t.Context(), "docker", "logs", name).CombinedOutput(); logErr == nil {
						t.Logf("proxy %s logs: %s", name, logs)
					}
				}
			}
		}
		t.Fatalf("allowed output exit=%d stdout=%q stderr=%q", allowed.ExitCode, allowed.Stdout, allowed.Stderr)
	}
	denied, err := mgr.Run(t.Context(), cfg, RunRequest{
		SessionID: "egress-smoke", Command: "wget", Args: []string{"-qO-", "https://github.com"},
	})
	if err != nil {
		t.Fatalf("denied run: %v", err)
	}
	if denied.ExitCode == 0 {
		t.Fatalf("denied host unexpectedly succeeded: %q", denied.Stdout)
	}
	t.Logf("denied stderr=%s", denied.Stderr)
}
