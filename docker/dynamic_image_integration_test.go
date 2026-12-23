package docker

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nexssp/sandbox"
)

func TestDynamicImageRealDockerIntegration(t *testing.T) {
	if os.Getenv("SANDBOX_DOCKER_DYNAMIC_IMAGE_INTEGRATION") != "1" {
		t.Skip("set SANDBOX_DOCKER_DYNAMIC_IMAGE_INTEGRATION=1 to use a real Docker daemon")
	}
	engine, err := NewSandboxEngine(Config{
		WorkspaceDir: t.TempDir(),
		DisableCache: true,
		GoCache: sandbox.GoCacheConfig{
			Mode: sandbox.GoCacheModeFolder,
			Root: filepath.Join(t.TempDir(), "go-cache"),
		},
	})
	if err != nil {
		t.Fatalf("NewSandboxEngine: %v", err)
	}
	defer func() { _ = engine.Close() }()

	profile := sandbox.Profile{Image: "alpine:3.22", AllowedExecutables: []string{"cat"}}
	result, err := engine.Run(t.Context(), "image-selection", profile, sandbox.Command{Argv: []string{"cat", "/etc/os-release"}})
	if err != nil {
		t.Fatalf("Run selected image: %v", err)
	}
	if result.ExitCode != 0 || !strings.Contains(result.Stdout, "Alpine") {
		t.Fatalf("selected image output = %q stderr = %q", result.Stdout, result.Stderr)
	}
	if _, err := engine.Run(t.Context(), "image-selection", sandbox.Profile{Image: "golang:1.27.5-alpine", AllowedExecutables: []string{"cat"}}, sandbox.Command{Argv: []string{"cat", "/etc/os-release"}}); err == nil || !strings.Contains(err.Error(), "session image is fixed") {
		t.Fatalf("session image mutation error = %v", err)
	}
}

func TestDynamicExternalWorkspaceRealDockerIntegration(t *testing.T) {
	if os.Getenv("SANDBOX_DOCKER_DYNAMIC_IMAGE_INTEGRATION") != "1" {
		t.Skip("set SANDBOX_DOCKER_DYNAMIC_IMAGE_INTEGRATION=1 to use a real Docker daemon")
	}
	engine, err := NewSandboxEngine(Config{
		WorkspaceDir: t.TempDir(),
		DisableCache: true,
		GoCache: sandbox.GoCacheConfig{
			Mode: sandbox.GoCacheModeFolder,
			Root: filepath.Join(t.TempDir(), "go-cache"),
		},
	})
	if err != nil {
		t.Fatalf("NewSandboxEngine: %v", err)
	}
	defer func() { _ = engine.Close() }()
	workspace := t.TempDir()
	marker := filepath.Join(workspace, "project.txt")
	if err := os.WriteFile(marker, []byte("workspace-ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := engine.ConfigureSessionWorkspace("project", workspace); err != nil {
		t.Fatalf("ConfigureSessionWorkspace: %v", err)
	}
	result, err := engine.Run(t.Context(), "project", sandbox.Profile{Image: "alpine:3.22", AllowedExecutables: []string{"cat"}}, sandbox.Command{Argv: []string{"cat", "project.txt"}})
	if err != nil {
		t.Fatalf("Run mounted workspace: %v", err)
	}
	if result.ExitCode != 0 || result.Stdout != "workspace-ok" {
		t.Fatalf("workspace output = %q stderr = %q", result.Stdout, result.Stderr)
	}
	if err := engine.Reset(t.Context(), "project"); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if got, err := os.ReadFile(marker); err != nil || string(got) != "workspace-ok" {
		t.Fatalf("external workspace was not preserved: %v %q", err, got)
	}
}
