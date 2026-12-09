//go:build linux

package gocache

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSameDirectoryIdentityRecognizesAliasedDirectoryPath(t *testing.T) {
	target := t.TempDir()
	alias := filepath.Join(t.TempDir(), "cache-alias")
	if err := os.Symlink(target, alias); err != nil {
		t.Fatal(err)
	}

	// Bind-mounted aliases of the same directory retain the same device/inode
	// identity on Linux; this exercises that identity check without mounting.
	same, err := sameDirectoryIdentity(target, alias)
	if err != nil {
		t.Fatal(err)
	}
	if !same {
		t.Fatalf("sameDirectoryIdentity(%q, %q) = false, want same directory identity", target, alias)
	}
}

func TestValidatePathRejectsAliasedHostCacheDirectory(t *testing.T) {
	hostCache := t.TempDir()
	alias := filepath.Join(t.TempDir(), "cache-alias")
	if err := os.Symlink(hostCache, alias); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOCACHE", hostCache)

	if _, err := ValidatePath(t.Context(), alias); err == nil || !strings.Contains(err.Error(), "same directory as host Go cache") {
		t.Fatalf("ValidatePath(%q) error = %v, want same-directory alias rejection", alias, err)
	}
}
