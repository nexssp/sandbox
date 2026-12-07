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

func TestHostPathIsSandboxOwnedAndIgnoresGOCACHE(t *testing.T) {
	override := t.TempDir()
	t.Setenv("GOCACHE", override)
	path, err := HostPath(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(path) != "gocache" || !strings.Contains(filepath.Base(filepath.Dir(path)), "nexss-sandbox-cache-") {
		t.Fatalf("host cache path = %q, want one stable Sandbox-owned path", path)
	}
	if strings.Contains(path, override) {
		t.Fatalf("host cache path followed GOCACHE override: %q", path)
	}
}

func TestHostPathRejectsHostGoCacheOverlap(t *testing.T) {
	path, err := HostPath(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOCACHE", filepath.Dir(path))
	if _, err := HostPath(context.Background()); err == nil || !strings.Contains(err.Error(), "overlaps the host Go cache") {
		t.Fatalf("HostPath with overlapping GOCACHE error = %v, want rejection", err)
	}
}

func TestEnsureHostPathFailsClosedWithoutQuotaBackend(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("GOCACHE", filepath.Join(t.TempDir(), "host-cache"))
	path, err := HostPath(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureHostPath(context.Background()); !errors.Is(err, ErrQuotaBackendUnavailable) {
		t.Fatalf("EnsureHostPath() error = %v, want quota backend unavailable", err)
	}
	if _, err := os.Lstat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unquota'd cache parent exists after fail-closed call: err = %v", err)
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
