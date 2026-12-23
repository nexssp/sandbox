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
