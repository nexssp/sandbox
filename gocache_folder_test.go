package sandbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrepareGoCacheFolderCreatesDirectory(t *testing.T) {
	hostCache := filepath.Join(t.TempDir(), "host-cache")
	t.Setenv("GOCACHE", hostCache)
	root := filepath.Join(t.TempDir(), "nested", "folder-cache")

	got, err := PrepareGoCache(context.Background(), GoCacheConfig{Mode: GoCacheModeFolder, Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if got != root {
		t.Fatalf("PrepareGoCache() = %q, want %q", got, root)
	}
	info, err := os.Stat(root)
	if err != nil {
		t.Fatalf("stat created cache folder: %v", err)
	}
	if !info.IsDir() {
		t.Fatalf("created cache root is not a directory: %s", info.Mode())
	}
}

func TestPrepareGoCacheFolderRejectsHostCacheOverlap(t *testing.T) {
	hostCache := t.TempDir()
	root := filepath.Join(hostCache, "folder-cache")
	t.Setenv("GOCACHE", hostCache)

	_, err := PrepareGoCache(context.Background(), GoCacheConfig{Mode: GoCacheModeFolder, Root: root})
	if err == nil || !strings.Contains(err.Error(), "overlaps the host Go cache") {
		t.Fatalf("PrepareGoCache() error = %v, want host-cache overlap rejection", err)
	}
	if _, statErr := os.Lstat(root); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("overlapping cache root was created: %v", statErr)
	}
}

func TestPrepareGoCacheFolderRejectsQuotaSettings(t *testing.T) {
	t.Setenv("GOCACHE", filepath.Join(t.TempDir(), "host-cache"))
	root := filepath.Join(t.TempDir(), "folder-cache")
	_, err := PrepareGoCache(context.Background(), GoCacheConfig{
		Mode: GoCacheModeFolder, Root: root, MaxBytes: 1024,
	})
	if err == nil || !strings.Contains(err.Error(), "does not accept quota limits") {
		t.Fatalf("PrepareGoCache() error = %v, want mixed folder/quota settings rejection", err)
	}
	if _, statErr := os.Lstat(root); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("invalid cache root was created: %v", statErr)
	}
}

func TestPrepareGoCacheFolderRejectsNonAbsoluteAndUncleanPaths(t *testing.T) {
	unclean := t.TempDir() + string(filepath.Separator) + "nested" + string(filepath.Separator) + ".." + string(filepath.Separator) + "cache"
	for _, root := range []string{"relative/cache", unclean} {
		t.Run(root, func(t *testing.T) {
			t.Setenv("GOCACHE", filepath.Join(t.TempDir(), "host-cache"))
			if _, err := PrepareGoCache(context.Background(), GoCacheConfig{Mode: GoCacheModeFolder, Root: root}); err == nil || !strings.Contains(err.Error(), "clean absolute") {
				t.Fatalf("PrepareGoCache() error = %v, want clean absolute path rejection", err)
			}
		})
	}
}

func TestPrepareGoCacheFolderRejectsCanceledContext(t *testing.T) {
	t.Setenv("GOCACHE", filepath.Join(t.TempDir(), "host-cache"))
	root := filepath.Join(t.TempDir(), "folder-cache")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := PrepareGoCache(ctx, GoCacheConfig{Mode: GoCacheModeFolder, Root: root}); !errors.Is(err, context.Canceled) {
		t.Fatalf("PrepareGoCache() error = %v, want context canceled", err)
	}
	if _, statErr := os.Lstat(root); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("cache root was created for canceled context: %v", statErr)
	}
}

func TestPrepareGoCacheZeroValueModeRemainsQuotaMode(t *testing.T) {
	root := filepath.Join(t.TempDir(), "quota-cache")
	_, err := PrepareGoCache(context.Background(), GoCacheConfig{Root: root})
	if !errors.Is(err, ErrGoCacheQuotaUnavailable) {
		t.Fatalf("PrepareGoCache() error = %v, want quota backend unavailable", err)
	}
	if _, statErr := os.Lstat(root); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("zero-value quota mode created a cache root: %v", statErr)
	}
}
