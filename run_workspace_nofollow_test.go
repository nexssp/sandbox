package sandbox

import (
	"strings"
	"testing"
)

func TestRunWorkspaceNoFollowFileOperationsStayClaimFenced(t *testing.T) {
	manager, err := NewRunWorkspaceManager(t.TempDir(), NewMockSandbox(), StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	ctx := workspaceTestContext(t.Context(), "tenant-a", "user-a", "run-a", nil)
	created, err := manager.Create(ctx, RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeSession})
	if err != nil {
		t.Fatal(err)
	}
	fence, err := manager.Claim(ctx, created.Handle)
	if err != nil {
		t.Fatal(err)
	}
	profile := Profile{MaxFileBytes: 64}
	if err := manager.WriteFileNoFollow(ctx, created.Handle, fence, profile, "src/main.txt", []byte("before value")); err != nil {
		t.Fatalf("WriteFileNoFollow: %v", err)
	}
	if err := manager.EditFileNoFollow(ctx, created.Handle, fence, profile, "src/main.txt", []byte("before"), []byte("after")); err != nil {
		t.Fatalf("EditFileNoFollow: %v", err)
	}
	content, err := manager.ReadFileNoFollow(ctx, created.Handle, fence, profile, "src/main.txt")
	if err != nil || string(content) != "after value" {
		t.Fatalf("ReadFileNoFollow = %q, err = %v", content, err)
	}
	if err := manager.WriteFileNoFollow(ctx, created.Handle, fence, profile, "src/repeated.txt", []byte("first one; second one")); err != nil {
		t.Fatalf("write repeated fixture: %v", err)
	}
	if err := manager.EditFileNoFollow(ctx, created.Handle, fence, profile, "src/repeated.txt", []byte("one"), []byte("two")); err == nil || !strings.Contains(err.Error(), "exactly once") {
		t.Fatalf("ambiguous edit error = %v, want exact-single-match rejection", err)
	}
	if err := manager.Finish(ctx, created.Handle, fence, "completed"); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.ReadFileNoFollow(ctx, created.Handle, fence, profile, "src/main.txt"); err == nil {
		t.Fatal("ReadFileNoFollow succeeded after its claim was finished")
	}
}

type legacyWorkspaceEngine struct{ Engine }

func TestRunWorkspaceNoFollowRejectsEnginesWithoutTheCapability(t *testing.T) {
	manager, err := NewRunWorkspaceManager(t.TempDir(), legacyWorkspaceEngine{Engine: NewMockSandbox()}, StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	ctx := workspaceTestContext(t.Context(), "tenant-a", "user-a", "run-a", nil)
	created, err := manager.Create(ctx, RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeSession})
	if err != nil {
		t.Fatal(err)
	}
	fence, err := manager.Claim(ctx, created.Handle)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.ReadFileNoFollow(ctx, created.Handle, fence, Profile{}, "file.txt"); err == nil {
		t.Fatal("no-follow read succeeded on an Engine without NoFollowFileEngine")
	}
}
