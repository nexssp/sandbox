//go:build linux

package sandbox_test

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nexssp/sandbox"
)

func TestWorkspaceExecutableValidationDoesNotBlockOnFIFO(t *testing.T) {
	workspaceDir := t.TempDir()
	fifo := filepath.Join(workspaceDir, "worker")
	if err := syscall.Mkfifo(fifo, 0o700); err != nil {
		t.Fatal(err)
	}

	result := make(chan error, 1)
	go func() {
		_, _, err := sandbox.ValidateWorkspaceExecutable(workspaceDir, "./worker")
		result <- err
	}()

	select {
	case err := <-result:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("FIFO validation error = %v, want a regular-file rejection", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("validation blocked while inspecting a FIFO")
	}
}
