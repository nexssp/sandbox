//go:build linux

package sandbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

type testGoCacheBackend struct {
	status GoCacheQuotaStatus
	err    error
	root   string
	limits GoCacheQuotaLimits
	calls  int
}

func (backend *testGoCacheBackend) ApplyAndVerify(_ context.Context, root string, limits GoCacheQuotaLimits) (GoCacheQuotaStatus, error) {
	backend.calls++
	backend.root = root
	backend.limits = limits
	return backend.status, backend.err
}

func TestPrepareGoCacheAcceptsMatchingHardQuotaAttestation(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatalf("secure cache root permissions: %v", err)
	}
	backend := &testGoCacheBackend{status: goCacheTestStatus(t, root, 2<<30, 200_000)}
	t.Setenv("GOCACHE", filepath.Join(t.TempDir(), "host-cache"))

	got, err := PrepareGoCache(t.Context(), GoCacheConfig{
		Root: root, MaxBytes: 2 << 30, MaxInodes: 200_000, QuotaBackend: backend,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got != root || backend.calls != 1 || backend.root != root || backend.limits != (GoCacheQuotaLimits{MaxBytes: 2 << 30, MaxInodes: 200_000}) {
		t.Fatalf("PrepareGoCache = %q, backend calls=%d root=%q limits=%+v", got, backend.calls, backend.root, backend.limits)
	}
}

func TestPrepareGoCacheFailsClosedWithoutExplicitConfigOrBackend(t *testing.T) {
	root := t.TempDir()
	t.Setenv("GOCACHE", filepath.Join(t.TempDir(), "host-cache"))
	for name, config := range map[string]GoCacheConfig{
		"missing root":        {MaxBytes: 1024, MaxInodes: 10, QuotaBackend: &testGoCacheBackend{}},
		"missing byte limit":  {Root: root, MaxInodes: 10, QuotaBackend: &testGoCacheBackend{}},
		"missing inode limit": {Root: root, MaxBytes: 1024, QuotaBackend: &testGoCacheBackend{}},
		"missing backend":     {Root: root, MaxBytes: 1024, MaxInodes: 10},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := PrepareGoCache(t.Context(), config); !errors.Is(err, ErrGoCacheQuotaUnavailable) {
				t.Fatalf("PrepareGoCache() error = %v, want quota-unavailable", err)
			}
		})
	}
}

func TestPrepareGoCacheRejectsUnverifiedQuota(t *testing.T) {
	root := t.TempDir()
	status := goCacheTestStatus(t, root, 1024, 10)
	cases := map[string]func(*GoCacheQuotaStatus){
		"missing byte hard limit":            func(s *GoCacheQuotaStatus) { s.BlockHardLimit = false },
		"missing inode hard limit":           func(s *GoCacheQuotaStatus) { s.InodeHardLimit = false },
		"host cache filesystem not separate": func(s *GoCacheQuotaStatus) { s.HostCacheFilesystemSeparate = false },
		"wrong byte limit":                   func(s *GoCacheQuotaStatus) { s.MaxBytes++ },
		"wrong inode limit":                  func(s *GoCacheQuotaStatus) { s.MaxInodes++ },
		"wrong directory":                    func(s *GoCacheQuotaStatus) { s.Root = filepath.Join(root, "other") },
		"wrong inode identity":               func(s *GoCacheQuotaStatus) { s.Inode++ },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			candidate := status
			mutate(&candidate)
			backend := &testGoCacheBackend{status: candidate}
			t.Setenv("GOCACHE", filepath.Join(t.TempDir(), "host-cache"))
			if _, err := PrepareGoCache(t.Context(), GoCacheConfig{Root: root, MaxBytes: 1024, MaxInodes: 10, QuotaBackend: backend}); !errors.Is(err, ErrGoCacheQuotaUnavailable) {
				t.Fatalf("PrepareGoCache() error = %v, want quota-unavailable", err)
			}
		})
	}
}

func TestPrepareGoCacheRejectsHostCacheOverlapBeforeProvisioning(t *testing.T) {
	root := t.TempDir()
	backend := &testGoCacheBackend{status: goCacheTestStatus(t, root, 1024, 10)}
	t.Setenv("GOCACHE", root)
	if _, err := PrepareGoCache(t.Context(), GoCacheConfig{Root: root, MaxBytes: 1024, MaxInodes: 10, QuotaBackend: backend}); err == nil {
		t.Fatal("PrepareGoCache() succeeded with root overlapping host GOCACHE")
	}
	if backend.calls != 0 {
		t.Fatalf("quota backend called %d times despite host-cache overlap", backend.calls)
	}
}

func TestPrepareGoCacheDoesNotCreateMissingRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "not-created")
	backend := &testGoCacheBackend{}
	t.Setenv("GOCACHE", filepath.Join(t.TempDir(), "host-cache"))
	if _, err := PrepareGoCache(t.Context(), GoCacheConfig{Root: root, MaxBytes: 1024, MaxInodes: 10, QuotaBackend: backend}); !errors.Is(err, ErrGoCacheQuotaUnavailable) {
		t.Fatalf("PrepareGoCache() error = %v, want quota-unavailable", err)
	}
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing cache root was created or stat failed unexpectedly: %v", err)
	}
	if backend.calls != 0 {
		t.Fatalf("quota backend called %d times for missing root", backend.calls)
	}
}

func TestPrepareGoCacheRejectsUnsafeRootPermissions(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o777); err != nil {
		t.Fatal(err)
	}
	backend := &testGoCacheBackend{status: goCacheTestStatus(t, root, 1024, 10)}
	t.Setenv("GOCACHE", filepath.Join(t.TempDir(), "host-cache"))
	if _, err := PrepareGoCache(t.Context(), GoCacheConfig{Root: root, MaxBytes: 1024, MaxInodes: 10, QuotaBackend: backend}); !errors.Is(err, ErrGoCacheQuotaUnavailable) {
		t.Fatalf("PrepareGoCache() error = %v, want quota-unavailable", err)
	}
	if backend.calls != 0 {
		t.Fatalf("quota backend called %d times for unsafe permissions", backend.calls)
	}
}

func goCacheTestStatus(t *testing.T, root string, maxBytes, maxInodes int64) GoCacheQuotaStatus {
	t.Helper()
	info, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("test filesystem did not expose Linux stat identity")
	}
	return GoCacheQuotaStatus{
		Root: root, Device: stat.Dev, Inode: stat.Ino,
		MaxBytes: maxBytes, MaxInodes: maxInodes,
		BlockHardLimit: true, InodeHardLimit: true, HostCacheFilesystemSeparate: true,
	}
}
