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
	"strings"
	"time"

	"github.com/nexssp/sandbox/internal/runtimecleanup"
)

const (
	ContainerPath = "/nexss-gocache"
	goEnvTimeout  = 2 * time.Second
)

var ErrQuotaBackendUnavailable = errors.New("sandbox Go cache is unavailable: no verified quota-enforcing backend is configured")

// ValidatePath canonicalizes an already-provisioned quota cache directory and
// rejects lexical overlap or same-directory identity with the active host Go
// cache. The trusted quota backend must also require a dedicated filesystem
// distinct from the host cache filesystem because path checks cannot prove all
// possible bind-mount relationships. This function creates nothing and does not
// prove that filesystem quotas are enforced.
func ValidatePath(ctx context.Context, path string) (string, error) {
	if runtime.GOOS == "windows" {
		return "", errors.New("sandbox shared Go cache requires POSIX filesystem permissions")
	}
	return validatePath(ctx, path, false)
}

// ValidateFolderPath canonicalizes a folder-mode cache path and rejects lexical
// overlap or same-directory identity with the active host Go cache. Unlike
// quota mode, this check does not require POSIX filesystem permissions and does
// not verify or provide disk or inode limits.
func ValidateFolderPath(ctx context.Context, path string) (string, error) {
	return validatePath(ctx, path, true)
}

func validatePath(ctx context.Context, path string, allowDefaultHostCache bool) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("sandbox Go-cache root is required")
	}
	if ctx == nil {
		return "", errors.New("validate Go-cache path: context must not be nil")
	}
	ctx, cancel := context.WithTimeout(ctx, goEnvTimeout)
	defer cancel()
	canonical, err := canonicalPath(path)
	if err != nil {
		return "", fmt.Errorf("resolve Sandbox Go-cache path: %w", err)
	}
	if strings.ContainsAny(canonical, ",\x00\r\n") || (runtime.GOOS != "windows" && strings.Contains(canonical, ":")) {
		return "", errors.New("sandbox Go-cache path contains a runtime mount delimiter")
	}
	if err := rejectHostCacheOverlap(ctx, path, allowDefaultHostCache); err != nil {
		return "", err
	}
	return canonical, nil
}

func rejectHostCacheOverlap(ctx context.Context, path string, allowDefaultHostCache bool) error {
	hostPath, err := activeHostCachePath(ctx)
	if err != nil {
		if !allowDefaultHostCache {
			return fmt.Errorf("resolve host Go cache: %w", err)
		}
		hostPath, err = defaultHostCachePath()
		if err != nil {
			return fmt.Errorf("resolve default host Go cache: %w", err)
		}
	}
	sameDirectory, err := sameDirectoryIdentity(path, hostPath)
	if err != nil {
		return fmt.Errorf("compare Sandbox Go-cache directory identity with host Go cache: %w", err)
	}
	if sameDirectory {
		return fmt.Errorf("sandbox Go-cache path %q identifies the same directory as host Go cache %q, possibly through a bind mount", path, hostPath)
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

func sameDirectoryIdentity(left, right string) (bool, error) {
	leftInfo, err := os.Stat(left)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	rightInfo, err := os.Stat(right)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if !leftInfo.IsDir() || !rightInfo.IsDir() {
		return false, nil
	}
	return os.SameFile(leftInfo, rightInfo), nil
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

func defaultHostCachePath() (string, error) {
	cacheDir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(cacheDir, "go-build"), nil
}

// canonicalPath resolves existing symlinks but cannot identify bind-mount
// aliases. It also resolves a non-existing suffix against the nearest existing
// parent so overlap checks cover roots prepared before Sandbox starts.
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
	if runtime.GOOS == "windows" {
		left = strings.ToLower(left)
		right = strings.ToLower(right)
	}
	return pathContains(left, right) || pathContains(right, left)
}

func pathContains(parent, child string) bool {
	relative, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)))
}

// VerifyContainerAccess checks the mounted cache as the identity used for a
// command or service. This catches runtime UID/GID mappings that host stat alone
// cannot prove. The image must include /bin/sh with a working POSIX test builtin;
// images without that probe support fail closed.
func VerifyContainerAccess(ctx context.Context, runtimeName, containerName, user string) error {
	args := []string{"exec"}
	if user != "" {
		args = append(args, "--user", user)
	}
	args = append(args, containerName, "/bin/sh", "-c", "test -r /nexss-gocache && test -w /nexss-gocache && test -x /nexss-gocache")
	output, err := exec.CommandContext(ctx, runtimeName, args...).CombinedOutput()
	if err != nil {
		diagnostic := strings.TrimSpace(string(output))
		lowerDiagnostic := strings.ToLower(diagnostic + " " + err.Error())
		if strings.Contains(lowerDiagnostic, "/bin/sh") &&
			(strings.Contains(lowerDiagnostic, "no such file") || strings.Contains(lowerDiagnostic, "not found")) {
			return fmt.Errorf("verify Go-cache access for container user %q: image must include /bin/sh with a working POSIX test builtin; use an image that provides them: %w: %s", user, err, diagnostic)
		}
		if diagnostic == "" {
			return fmt.Errorf("verify Go-cache access for container user %q: %w", user, err)
		}
		return fmt.Errorf("verify Go-cache access for container user %q: %w: %s", user, err, diagnostic)
	}
	return nil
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
