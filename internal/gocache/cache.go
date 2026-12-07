package gocache

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nexssp/sandbox/internal/runtimecleanup"
)

const (
	ContainerPath = "/nexss-gocache"
	goEnvTimeout  = 2 * time.Second
)

var ErrQuotaBackendUnavailable = errors.New("sandbox Go cache is unavailable: no verified quota-enforcing backend is implemented")

// HostPath returns a candidate Sandbox-owned path for diagnostics and overlap
// checks only. It is not safe to create or mount without a quota-enforcing backend.
func HostPath(ctx context.Context) (string, error) {
	if runtime.GOOS == "windows" {
		return "", errors.New("sandbox shared Go cache requires POSIX sticky-directory permissions")
	}
	ctx, cancel := context.WithTimeout(ctx, goEnvTimeout)
	defer cancel()
	parent := filepath.Join(os.TempDir(), "nexss-sandbox-cache-"+strconv.Itoa(os.Getuid()))
	path := filepath.Join(parent, "gocache")
	if strings.Contains(path, ",") {
		return "", errors.New("sandbox Go-cache path cannot contain a comma")
	}
	if err := rejectHostCacheOverlap(ctx, path); err != nil {
		return "", err
	}
	return path, nil
}

// EnsureHostPath refuses to provision an unbounded directory. The candidate
// remains unused until a quota backend proves the limit applies to this exact
// backing store and the cross-UID access policy is verified.
func EnsureHostPath(ctx context.Context) (string, error) {
	path, err := HostPath(ctx)
	if err != nil {
		return "", errors.Join(ErrQuotaBackendUnavailable, fmt.Errorf("validate candidate cache path: %w", err))
	}
	return "", fmt.Errorf("%w (candidate %q remains unused)", ErrQuotaBackendUnavailable, path)
}

func rejectHostCacheOverlap(ctx context.Context, path string) error {
	hostPath, err := activeHostCachePath(ctx)
	if err != nil {
		return fmt.Errorf("resolve host Go cache: %w", err)
	}
	shared, err := canonicalPath(path)
	if err != nil {
		return fmt.Errorf("resolve Sandbox Go-cache path: %w", err)
	}
	host, err := canonicalPath(hostPath)
	if err != nil {
		return fmt.Errorf("resolve host Go-cache path: %w", err)
	}
	if pathsOverlap(shared, host) {
		return fmt.Errorf("sandbox Go-cache path %q overlaps the host Go cache %q", shared, host)
	}
	return nil
}

func activeHostCachePath(ctx context.Context) (string, error) {
	if configured := strings.TrimSpace(os.Getenv("GOCACHE")); configured != "" {
		return configured, nil
	}
	goBinary, err := exec.LookPath("go")
	if err != nil {
		return "", fmt.Errorf("GOCACHE is unset and go is unavailable: %w", err)
	}
	output, err := exec.CommandContext(ctx, goBinary, "env", "GOCACHE").Output()
	if err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("go env GOCACHE timed out: %w", ctx.Err())
		}
		return "", fmt.Errorf("run go env GOCACHE: %w", err)
	}
	configured := strings.TrimSpace(string(output))
	if configured == "" {
		return "", errors.New("go env GOCACHE returned an empty path")
	}
	return configured, nil
}

// canonicalPath resolves existing symlinks but cannot identify bind-mount
// aliases. It is only a path-overlap defense, not proof of filesystem identity.
func canonicalPath(path string) (string, error) {
	abs, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return "", err
	}
	current := abs
	var suffix []string
	for {
		resolved, resolveErr := filepath.EvalSymlinks(current)
		if resolveErr == nil {
			for _, suffixPart := range slices.Backward(suffix) {
				resolved = filepath.Join(resolved, suffixPart)
			}
			return filepath.Clean(resolved), nil
		}
		if !errors.Is(resolveErr, os.ErrNotExist) {
			return "", resolveErr
		}
		parent := filepath.Dir(current)
		if parent == current {
			return abs, nil
		}
		suffix = append(suffix, filepath.Base(current))
		current = parent
	}
}

func pathsOverlap(left, right string) bool {
	return pathContains(left, right) || pathContains(right, left)
}

func pathContains(parent, child string) bool {
	relative, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)))
}

// RejectOverride prevents callers from selecting a session-specific Go cache.
func RejectOverride(env []string) error {
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		if strings.EqualFold(key, "GOCACHE") {
			return errors.New("GOCACHE is Sandbox-managed and cannot be overridden")
		}
	}
	return nil
}

// ValidateLocalRuntime rejects remote daemons because a host bind path is only
// safe when the daemon sees the exact same host filesystem.
func ValidateLocalRuntime(ctx context.Context, runtimeName string) error {
	local, err := runtimecleanup.IsLocalRuntime(ctx, runtimeName)
	if err != nil {
		return fmt.Errorf("verify %s locality for shared Go cache: %w", runtimeName, err)
	}
	if !local {
		return fmt.Errorf("remote %s runtime is unsupported with the shared Go cache", runtimeName)
	}
	return nil
}
