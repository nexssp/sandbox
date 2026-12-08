//go:build linux

package sandbox

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWorkspaceFSNoFollowRejectsSymlinksAtEveryPathComponent(t *testing.T) {
	workspaceDir := t.TempDir()
	gitDir := filepath.Join(workspaceDir, ".git")
	if err := os.MkdirAll(gitDir, 0o700); err != nil {
		t.Fatal(err)
	}
	gitConfig := filepath.Join(gitDir, "config")
	if err := os.WriteFile(gitConfig, []byte("safe"), 0o600); err != nil {
		t.Fatal(err)
	}
	sourceDir := filepath.Join(workspaceDir, "src")
	if err := os.Mkdir(sourceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sourceFile := filepath.Join(sourceDir, "main.go")
	if err := os.WriteFile(sourceFile, []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{
		"git-link":    ".git",
		"source-link": "src",
		"file-link":   "src/main.go",
	} {
		if err := os.Symlink(target, filepath.Join(workspaceDir, name)); err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
	}

	workspace, err := OpenWorkspaceFS(workspaceDir, 1024)
	if err != nil {
		t.Fatalf("OpenWorkspaceFS: %v", err)
	}
	defer workspace.Close()

	for _, relativePath := range []string{
		"git-link/config",
		"source-link/main.go",
		"file-link",
	} {
		if _, err := workspace.ReadFileNoFollow(relativePath); err == nil {
			t.Errorf("ReadFileNoFollow(%q) unexpectedly followed a symlink", relativePath)
		}
		if err := workspace.WriteFileNoFollow(relativePath, []byte("changed")); err == nil {
			t.Errorf("WriteFileNoFollow(%q) unexpectedly accepted a symlink", relativePath)
		}
	}
	if got, err := os.ReadFile(gitConfig); err != nil || string(got) != "safe" {
		t.Fatalf(".git/config = %q, err = %v; symlink write changed Git metadata", got, err)
	}
	if got, err := os.ReadFile(sourceFile); err != nil || string(got) != "package main\n" {
		t.Fatalf("src/main.go = %q, err = %v; symlink write changed source", got, err)
	}

	if err := workspace.WriteFileNoFollow("new/deep/file.go", []byte("package main\n")); err != nil {
		t.Fatalf("write through real directories: %v", err)
	}
	if got, err := workspace.ReadFileNoFollow("new/deep/file.go"); err != nil || string(got) != "package main\n" {
		t.Fatalf("read no-follow file = %q, err = %v", got, err)
	}
}
