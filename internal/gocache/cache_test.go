package gocache

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidatePathRejectsHostGoCacheOverlap(t *testing.T) {
	path := t.TempDir()
	t.Setenv("GOCACHE", filepath.Join(path, "host-cache"))
	if _, err := ValidatePath(context.Background(), path); err == nil || !strings.Contains(err.Error(), "overlaps the host Go cache") {
		t.Fatalf("ValidatePath with overlapping GOCACHE error = %v, want rejection", err)
	}
}

func TestValidatePathReturnsCanonicalSeparateRoot(t *testing.T) {
	path := t.TempDir()
	t.Setenv("GOCACHE", filepath.Join(t.TempDir(), "host-cache"))
	got, err := ValidatePath(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	if got != path {
		t.Fatalf("ValidatePath() = %q, want %q", got, path)
	}
}

func TestValidatePathRejectsMountDelimiters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache,invalid")
	t.Setenv("GOCACHE", filepath.Join(t.TempDir(), "host-cache"))
	if _, err := ValidatePath(context.Background(), path); err == nil || !strings.Contains(err.Error(), "mount delimiter") {
		t.Fatalf("ValidatePath() error = %v, want mount delimiter rejection", err)
	}
}

func TestValidateFolderPathAllowsMissingSeparateRoot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "folder-cache")
	t.Setenv("GOCACHE", filepath.Join(t.TempDir(), "host-cache"))
	got, err := ValidateFolderPath(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	if got != path {
		t.Fatalf("ValidateFolderPath() = %q, want %q", got, path)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ValidateFolderPath created the missing cache root: %v", err)
	}
}

func TestValidateFolderPathRejectsHostGoCacheOverlap(t *testing.T) {
	hostCache := t.TempDir()
	path := filepath.Join(hostCache, "sandbox-cache")
	t.Setenv("GOCACHE", hostCache)
	if _, err := ValidateFolderPath(context.Background(), path); err == nil || !strings.Contains(err.Error(), "overlaps the host Go cache") {
		t.Fatalf("ValidateFolderPath() error = %v, want host-cache overlap rejection", err)
	}
}

func TestValidateFolderPathUsesDefaultHostCacheWhenGoIsUnavailable(t *testing.T) {
	hostCache, err := defaultHostCachePath()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOCACHE", "")
	t.Setenv("PATH", t.TempDir())
	path := filepath.Join(hostCache, "sandbox-cache")
	if _, err := ValidateFolderPath(context.Background(), path); err == nil || !strings.Contains(err.Error(), "overlaps the host Go cache") {
		t.Fatalf("ValidateFolderPath() error = %v, want default host-cache overlap rejection", err)
	}
}

func TestActiveHostCachePathFailsWhenGoIsUnavailable(t *testing.T) {
	t.Setenv("GOCACHE", "")
	t.Setenv("PATH", t.TempDir())
	if _, err := activeHostCachePath(context.Background()); err == nil || !strings.Contains(err.Error(), "go is unavailable") {
		t.Fatalf("activeHostCachePath() error = %v, want missing-go error", err)
	}
}

func TestActiveHostCachePathFailsWhenGoEnvFails(t *testing.T) {
	binDir := t.TempDir()
	goScript := filepath.Join(binDir, "go")
	if err := os.WriteFile(goScript, []byte("#!/bin/sh\nexit 7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(goScript, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOCACHE", "")
	t.Setenv("PATH", binDir)
	if _, err := activeHostCachePath(context.Background()); err == nil || !strings.Contains(err.Error(), "run go env GOCACHE") {
		t.Fatalf("activeHostCachePath() error = %v, want go env failure", err)
	}
}

func TestVerifyContainerAccessExplainsMissingImageShell(t *testing.T) {
	runtimePath := filepath.Join(t.TempDir(), "docker")
	script := "#!/bin/sh\nprintf '%s\\n' 'OCI runtime exec failed: exec: \"/bin/sh\": stat /bin/sh: no such file or directory' >&2\nexit 126\n"
	if err := os.WriteFile(runtimePath, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(runtimePath, 0o700); err != nil {
		t.Fatal(err)
	}
	err := VerifyContainerAccess(t.Context(), runtimePath, "container-test", "1000:1000")
	if err == nil || !strings.Contains(err.Error(), "image must include /bin/sh with a working POSIX test builtin") || !strings.Contains(err.Error(), "no such file or directory") {
		t.Fatalf("VerifyContainerAccess() error = %v, want actionable missing-shell error", err)
	}
}

func TestActiveHostCachePathHonorsContextDeadline(t *testing.T) {
	binDir := t.TempDir()
	goScript := filepath.Join(binDir, "go")
	if err := os.WriteFile(goScript, []byte("#!/bin/sh\nexec /bin/sleep 60\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(goScript, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOCACHE", "")
	t.Setenv("PATH", binDir)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := activeHostCachePath(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("activeHostCachePath() error = %v, want deadline exceeded", err)
	}
}

func TestRejectOverride(t *testing.T) {
	for _, env := range [][]string{
		{"GOCACHE=/tmp/cache"},
		{"gocache=/tmp/cache"},
		{"GOPROXY=https://proxy.golang.org"},
	} {
		err := RejectOverride(env)
		wantError := strings.EqualFold(env[0], "GOCACHE=/tmp/cache")
		if wantError && err == nil {
			t.Errorf("RejectOverride(%q) = nil, want error", env)
		}
		if !wantError && err != nil {
			t.Errorf("RejectOverride(%q) = %v, want nil", env, err)
		}
	}
}
