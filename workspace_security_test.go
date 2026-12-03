package sandbox_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/nexssp/kernel/xerr"

	"github.com/nexssp/sandbox"
)

func TestWorkspaceExecutableValidation(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	workspaceDir := filepath.Join(root, "workspace")
	if err := os.MkdirAll(filepath.Join(workspaceDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, relative := range []string{"bin/project-api", "bin/worker-agent"} {
		file := filepath.Join(workspaceDir, filepath.FromSlash(relative))
		if err := os.WriteFile(file, []byte("generated executable fixture"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(file, 0o755); err != nil {
			t.Fatal(err)
		}
		got, isWorkspacePath, err := sandbox.ValidateWorkspaceExecutable(workspaceDir, "./"+relative)
		if err != nil || !isWorkspacePath || got != relative {
			t.Fatalf("ValidateWorkspaceExecutable(%q) = (%q, %v, %v), want canonical workspace path", relative, got, isWorkspacePath, err)
		}
	}

	nonExecutable := filepath.Join(workspaceDir, "bin", "not-executable")
	if err := os.WriteFile(nonExecutable, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "outside-app")
	if err := os.WriteFile(outside, []byte("outside executable"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(workspaceDir, "bin", "outside-link")
	if err := os.Symlink(outside, symlink); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	attacks := []string{
		"../outside-app",
		"bin/../outside-app",
		outside,
		"./bin/outside-link",
		"./bin",
		"./bin/missing-app",
		`..\outside-app`,
		`C:relative-app`,
		"./bin/app\x00",
	}
	if runtime.GOOS != "windows" {
		attacks = append(attacks, "./bin/not-executable")
	}
	for _, executable := range attacks {
		if _, _, err := sandbox.ValidateWorkspaceExecutable(workspaceDir, executable); err == nil {
			t.Errorf("ValidateWorkspaceExecutable(%q) unexpectedly succeeded", executable)
		}
	}

	if _, isWorkspacePath, err := sandbox.ValidateWorkspaceExecutable(workspaceDir, "go"); err != nil || isWorkspacePath {
		t.Fatalf("bare executable validation = (workspace path %v, err %v), want no workspace check", isWorkspacePath, err)
	}
}

func TestWorkspaceExecutableValidationDoesNotCreateMissingWorkspace(t *testing.T) {
	parent := t.TempDir()
	workspaceDir := filepath.Join(parent, "missing-workspace")
	if _, _, err := sandbox.ValidateWorkspaceExecutable(workspaceDir, "./bin/missing-app"); err == nil {
		t.Fatal("validation succeeded for an executable in a missing workspace")
	}
	if _, err := os.Stat(workspaceDir); !os.IsNotExist(err) {
		t.Fatalf("validation created the workspace or stat failed unexpectedly: %v", err)
	}
}

func TestWorkspaceExecutablePathRejectsNULAndDriveRelativePaths(t *testing.T) {
	for _, executable := range []string{"./bin/app\x00", `C:relative-app`} {
		if _, _, err := sandbox.WorkspaceExecutablePath(executable); err == nil {
			t.Errorf("WorkspaceExecutablePath(%q) unexpectedly succeeded", executable)
		}
	}
}

func TestWorkspaceFS_PathTraversalAttacks(t *testing.T) {
	t.Parallel()

	tempDir := t.TempDir()
	outsideFile := filepath.Join(tempDir, "sensitive_root.txt")
	_ = os.WriteFile(outsideFile, []byte("SUPER_SECRET_KEY=12345"), 0o600)

	wsDir := filepath.Join(tempDir, "workspace")
	_ = os.MkdirAll(wsDir, 0o755)

	ws, err := sandbox.NewConfinedWorkspaceTools(wsDir, 1<<20)
	if err != nil {
		t.Fatalf("failed initializing workspace: %v", err)
	}
	t.Cleanup(func() {
		if err := ws.Close(); err != nil {
			t.Errorf("close workspace fs: %v", err)
		}
	})

	readAct := ws.ReadAction()
	writeAct := ws.WriteAction()
	ctx := context.Background()

	attacks := []struct {
		name string
		path string
	}{
		{"Relative dot-dot", "../sensitive_root.txt"},
		{"Deep traversal", "../../../../../../../etc/passwd"},
		{"Absolute path unix", "/etc/shadow"},
		{"Null byte injection", "valid.txt\x00../../sensitive_root.txt"},
		{"Double slash traversal", "..//..//sensitive_root.txt"},
		{"Windows separator traversal", "..\\sensitive_root.txt"},
	}

	for _, tc := range attacks {
		t.Run("Read-"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := readAct.Do(ctx, sandbox.ReadReq{Path: tc.path})
			if err == nil {
				t.Fatalf("SECURITY FLAW: Path traversal succeeded for %q", tc.path)
			}
			if xerr.KindFrom(err) != xerr.KindForbidden && xerr.KindFrom(err) != xerr.KindBadRequest && xerr.KindFrom(err) != xerr.KindNotFound {
				t.Fatalf("expected Forbidden/BadRequest error, got kind %q: %v", xerr.KindFrom(err), err)
			}
		})

		t.Run("Write-"+tc.name, func(t *testing.T) {
			_, err := writeAct.Do(ctx, sandbox.WriteReq{Path: tc.path, Content: "malicious payload"})
			if err == nil {
				t.Fatalf("SECURITY FLAW: Write traversal succeeded for %q", tc.path)
			}
		})
	}
}

func TestWorkspaceFS_HighConcurrencyRace(t *testing.T) {
	t.Parallel()

	wsDir := t.TempDir()
	ws, err := sandbox.NewConfinedWorkspaceTools(wsDir, 1<<20)
	if err != nil {
		t.Fatalf("failed init: %v", err)
	}
	defer ws.Close()

	writeAct := ws.WriteAction()
	readAct := ws.ReadAction()
	ctx := context.Background()

	const routines = 64
	var wg sync.WaitGroup
	wg.Add(routines)

	for i := range routines {
		go func(_ int) {
			defer wg.Done()
			fileName := filepath.Join("sub", "worker.txt")
			_, _ = writeAct.Do(ctx, sandbox.WriteReq{Path: fileName, Content: "content"})
			_, _ = readAct.Do(ctx, sandbox.ReadReq{Path: fileName})
		}(i)
	}

	wg.Wait()
}
