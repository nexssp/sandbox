package sandbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nexssp/kernel/xctx"
	"github.com/nexssp/kernel/xerr"
)

func TestRunWorkspaceLifecycleFencesAndCleansIdempotently(t *testing.T) {
	root := t.TempDir()
	engine := NewMockSandbox()
	manager, err := NewRunWorkspaceManager(root, engine, StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	ctx := workspaceTestContext(t.Context(), "tenant-a", "user-a", "run-a", nil)
	created, err := manager.Create(ctx, RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeSession})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.Handle, "ws1_") || created.Fence != 0 || created.Status != runWorkspaceStatusActive {
		t.Fatalf("create result = %+v", created)
	}
	fence, err := manager.Claim(ctx, created.Handle)
	if err != nil || fence != 1 {
		t.Fatalf("claim fence = %d, err = %v; want 1", fence, err)
	}

	profile := Profile{Name: "test", Image: "test-image", AllowedExecutables: []string{"echo"}}
	if err := manager.WriteFile(ctx, created.Handle, fence, profile, "src/main.txt", []byte("hello")); err != nil {
		t.Fatalf("write workspace file: %v", err)
	}
	if err := manager.WriteFile(ctx, created.Handle, fence, profile, "../escape.txt", []byte("no")); xerr.KindFrom(err) != xerr.KindForbidden {
		t.Fatalf("traversal write error = %v, want forbidden", err)
	}
	content, err := manager.ReadFile(ctx, created.Handle, fence, profile, "src/main.txt")
	if err != nil || string(content) != "hello" {
		t.Fatalf("read content = %q, err = %v", content, err)
	}

	result, err := manager.Run(ctx, created.Handle, fence, profile, Command{Argv: []string{"echo", "ok"}})
	if err != nil || result.ExitCode != 0 {
		t.Fatalf("run result = %+v, err = %v", result, err)
	}
	if err := manager.Finish(ctx, created.Handle, fence, "completed"); err != nil {
		t.Fatalf("finish: %v", err)
	}
	if err := manager.WriteFile(ctx, created.Handle, fence, profile, "src/stale.txt", []byte("no")); xerr.KindFrom(err) != xerr.KindConflict {
		t.Fatalf("stale write error = %v, want conflict", err)
	}

	fence2, err := manager.Claim(ctx, created.Handle)
	if err != nil || fence2 != 2 {
		t.Fatalf("second claim fence = %d, err = %v; want 2", fence2, err)
	}
	if err := manager.Finish(ctx, created.Handle, fence2, "failed"); err != nil {
		t.Fatalf("finish second claim: %v", err)
	}
	if err := manager.Cleanup(ctx, created.Handle, fence2); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if err := manager.Cleanup(ctx, created.Handle, fence2); err != nil {
		t.Fatalf("repeat cleanup must be idempotent: %v", err)
	}
	for _, staleFence := range []uint64{0, fence} {
		if err := manager.Cleanup(ctx, created.Handle, staleFence); xerr.KindFrom(err) != xerr.KindConflict {
			t.Fatalf("cleanup with stale fence %d error = %v, want conflict", staleFence, err)
		}
	}
	if _, err := manager.Claim(ctx, created.Handle); xerr.KindFrom(err) != xerr.KindConflict {
		t.Fatalf("claim after cleanup error = %v, want conflict", err)
	}
}

func TestRunWorkspaceResolvePersistsOpaqueSelectorAndReusesEngineSession(t *testing.T) {
	root := t.TempDir()
	engine := NewMockSandbox()
	manager, err := NewRunWorkspaceManager(root, engine, StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	workspaceID := "agent:opaque/root-persistence-test"
	firstRun := workspaceTestContext(t.Context(), "tenant-a", "user-a", "run-a", nil)
	selected, err := manager.Resolve(firstRun, workspaceID, RunWorkspaceCreateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if selected.Handle == workspaceID || !strings.HasPrefix(selected.Handle, "ws2_") || selected.Scope != RunWorkspaceScopeUser || selected.Status != runWorkspaceStatusActive {
		t.Fatalf("first selector resolution = %+v, want a stable opaque handle in user scope", selected)
	}
	other, err := manager.Resolve(firstRun, "agent:opaque/id-2", RunWorkspaceCreateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if other.Handle == selected.Handle {
		t.Fatalf("distinct workspace IDs resolved to the same handle %q", selected.Handle)
	}
	fence, err := manager.Claim(firstRun, selected.Handle)
	if err != nil {
		t.Fatal(err)
	}
	profile := Profile{Name: "test", Image: "test-image", AllowedExecutables: []string{"echo"}}
	if err := manager.WriteFile(firstRun, selected.Handle, fence, profile, "src/marker.txt", []byte("persistent")); err != nil {
		t.Fatalf("write selected workspace: %v", err)
	}
	if err := manager.Finish(firstRun, selected.Handle, fence, "completed"); err != nil {
		t.Fatal(err)
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}

	restarted, err := NewRunWorkspaceManager(root, engine, StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	secondRun := workspaceTestContext(t.Context(), "tenant-a", "user-a", "run-b", nil)
	reused, err := restarted.Resolve(secondRun, workspaceID, RunWorkspaceCreateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if reused.Handle != selected.Handle || reused.Status != runWorkspaceStatusActive {
		t.Fatalf("re-resolved selector = %+v, want the same active handle %q", reused, selected.Handle)
	}
	fence, err = restarted.Claim(secondRun, reused.Handle)
	if err != nil {
		t.Fatal(err)
	}
	content, err := restarted.ReadFile(secondRun, reused.Handle, fence, profile, "src/marker.txt")
	if err != nil || string(content) != "persistent" {
		t.Fatalf("read from re-resolved session = %q, err = %v", content, err)
	}
	if err := restarted.Finish(secondRun, reused.Handle, fence, "completed"); err != nil {
		t.Fatal(err)
	}
}

func TestRunWorkspaceResolveUserSelectorIsNamespacedByTenantAndUser(t *testing.T) {
	manager, err := NewRunWorkspaceManager(t.TempDir(), NewMockSandbox(), StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	const workspaceID = "agent:shared-selector"
	principals := []struct {
		name   string
		tenant string
		user   string
	}{
		{name: "owner", tenant: "tenant-a", user: "user-a"},
		{name: "other user", tenant: "tenant-a", user: "user-b"},
		{name: "same user in other tenant", tenant: "tenant-b", user: "user-a"},
	}
	handles := make(map[string]string, len(principals))
	var ownerHandle string
	for index, principal := range principals {
		ctx := workspaceTestContext(t.Context(), principal.tenant, principal.user, "run-"+principal.name, nil)
		selected, err := manager.Resolve(ctx, workspaceID, RunWorkspaceCreateRequest{})
		if err != nil {
			t.Fatalf("resolve for %s: %v", principal.name, err)
		}
		if previous, exists := handles[selected.Handle]; exists {
			t.Fatalf("same workspace ID for %s and %s resolved to shared handle %q", previous, principal.name, selected.Handle)
		}
		handles[selected.Handle] = principal.name

		digest, err := validateRunWorkspaceHandle(selected.Handle)
		if err != nil {
			t.Fatalf("validate handle for %s: %v", principal.name, err)
		}
		record, err := manager.readRecord(digest)
		if err != nil || record.TenantID != principal.tenant || record.OwnerUserID != principal.user {
			t.Fatalf("record for %s = %+v, err = %v", principal.name, record, err)
		}
		if index == 0 && !strings.HasPrefix(selected.Handle, "ws2_") {
			t.Fatalf("selector handle = %q, want ws2_ prefix", selected.Handle)
		}
		if index == 0 {
			ownerHandle = selected.Handle
		}
	}

	reused, err := manager.Resolve(workspaceTestContext(t.Context(), "tenant-a", "user-a", "run-reuse", nil), workspaceID, RunWorkspaceCreateRequest{})
	if err != nil {
		t.Fatalf("resolve again for the same principal: %v", err)
	}
	if reused.Handle != ownerHandle {
		t.Fatalf("same principal/selector handle = %q, want stable handle %q", reused.Handle, ownerHandle)
	}
}

func TestRunWorkspaceResolveGroupSelectorUsesSingleWriterLease(t *testing.T) {
	root := t.TempDir()
	engine := NewMockSandbox()
	first, err := NewRunWorkspaceManager(root, engine, StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := NewRunWorkspaceManager(root, engine, StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	workspaceID := "shared:team-a:repo-1"
	request := RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeGroup, GroupID: "team-a"}
	firstUser := workspaceTestContext(t.Context(), "tenant-a", "user-a", "run-a", []string{runWorkspaceGroupPermissionPrefix + "team-a"})
	secondUser := workspaceTestContext(t.Context(), "tenant-a", "user-b", "run-b", []string{runWorkspaceGroupPermissionPrefix + "team-a"})
	unauthorized := workspaceTestContext(t.Context(), "tenant-a", "user-c", "run-c", nil)
	if _, err := first.Resolve(unauthorized, workspaceID, request); xerr.KindFrom(err) != xerr.KindForbidden {
		t.Fatalf("unauthorized group resolution error = %v, want forbidden", err)
	}
	firstSelection, err := first.Resolve(firstUser, workspaceID, request)
	if err != nil {
		t.Fatal(err)
	}
	secondSelection, err := second.Resolve(secondUser, workspaceID, request)
	if err != nil {
		t.Fatal(err)
	}
	if firstSelection.Handle != secondSelection.Handle || !strings.HasPrefix(firstSelection.Handle, "ws2_") {
		t.Fatalf("group selector handles = %q and %q, want the same opaque handle", firstSelection.Handle, secondSelection.Handle)
	}
	otherTenant := workspaceTestContext(t.Context(), "tenant-b", "user-a", "run-other-tenant", []string{runWorkspaceGroupPermissionPrefix + "team-a"})
	otherTenantSelection, err := second.Resolve(otherTenant, workspaceID, request)
	if err != nil {
		t.Fatalf("resolve same group selector in another tenant: %v", err)
	}
	if otherTenantSelection.Handle == firstSelection.Handle {
		t.Fatalf("same group selector in another tenant reused handle %q", firstSelection.Handle)
	}
	otherGroup := workspaceTestContext(t.Context(), "tenant-a", "user-a", "run-other-group", []string{runWorkspaceGroupPermissionPrefix + "team-b"})
	otherGroupSelection, err := first.Resolve(otherGroup, workspaceID, RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeGroup, GroupID: "team-b"})
	if err != nil {
		t.Fatalf("resolve same selector in another group: %v", err)
	}
	if otherGroupSelection.Handle == firstSelection.Handle {
		t.Fatalf("same group selector in another group reused handle %q", firstSelection.Handle)
	}
	userSelection, err := first.Resolve(firstUser, workspaceID, RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeUser})
	if err != nil {
		t.Fatalf("resolve same ID in user scope: %v", err)
	}
	if userSelection.Handle == firstSelection.Handle {
		t.Fatalf("user and group selectors reused handle %q", firstSelection.Handle)
	}

	fence, err := first.Claim(firstUser, firstSelection.Handle)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.Claim(secondUser, secondSelection.Handle); xerr.KindFrom(err) != xerr.KindConflict {
		t.Fatalf("concurrent group claim error = %v, want conflict", err)
	}
	if err := first.Finish(firstUser, firstSelection.Handle, fence, "completed"); err != nil {
		t.Fatal(err)
	}
	secondFence, err := second.Claim(secondUser, secondSelection.Handle)
	if err != nil || secondFence <= fence {
		t.Fatalf("second group claim fence = %d, err = %v; want a later fence", secondFence, err)
	}
	if err := second.Finish(secondUser, secondSelection.Handle, secondFence, "completed"); err != nil {
		t.Fatal(err)
	}
}

func TestRunWorkspaceCanceledRunQuarantinesResultNilError(t *testing.T) {
	root := t.TempDir()
	ctx, cancel := context.WithCancel(workspaceTestContext(t.Context(), "tenant-a", "user-a", "run-a", nil))
	engine := &cancelingResultEngine{MockSandboxEngine: NewMockSandbox(), cancel: cancel}
	manager, err := NewRunWorkspaceManager(root, engine, StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	created, err := manager.Create(ctx, RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeSession})
	if err != nil {
		t.Fatal(err)
	}
	fence, err := manager.Claim(ctx, created.Handle)
	if err != nil {
		t.Fatal(err)
	}

	profile := Profile{Name: "test", Image: "test-image", AllowedExecutables: []string{"echo"}}
	result, err := manager.Run(ctx, created.Handle, fence, profile, Command{Argv: []string{"echo", "ok"}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run error = %v, want context canceled", err)
	}
	if result.Stdout != "" || result.Stderr != "" {
		t.Fatalf("Run returned output after cancellation: %+v", result)
	}
	digest, _ := validateRunWorkspaceHandle(created.Handle)
	record, err := manager.readRecord(digest)
	if err != nil {
		t.Fatal(err)
	}
	if record.Status != runWorkspaceStatusQuarantined || record.Phase != runWorkspacePhaseIdle || record.LastOutcome != "uncertain" {
		t.Fatalf("record after canceled run = %+v, want quarantined/idle/uncertain", record)
	}
	if _, err := manager.Claim(workspaceTestContext(t.Context(), "tenant-a", "user-a", "run-a", nil), created.Handle); xerr.KindFrom(err) != xerr.KindConflict {
		t.Fatalf("claim after canceled run error = %v, want conflict", err)
	}
}

func TestRunWorkspaceMetadataLivesOutsideMountedWorkspaceRoot(t *testing.T) {
	workspaceRoot := t.TempDir()
	manager, err := NewRunWorkspaceManager(workspaceRoot, NewMockSandbox(), StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	if withinWorkspace(workspaceRoot, manager.stateDir) {
		t.Fatalf("metadata root %q is under mounted workspace root %q", manager.stateDir, workspaceRoot)
	}
	ctx := workspaceTestContext(t.Context(), "tenant-a", "user-a", "run-a", nil)
	created, err := manager.Create(ctx, RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeSession})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := validateRunWorkspaceHandle(created.Handle)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(manager.stateDir, digest+".json")); err != nil {
		t.Fatalf("metadata record is not stored in private state root: %v", err)
	}
}

func TestRunWorkspaceMetadataRootRejectsOverlap(t *testing.T) {
	workspaceRoot := t.TempDir()
	configRoot := filepath.Join(workspaceRoot, ".private-config")
	if _, err := runWorkspaceStateDir(configRoot, workspaceRoot, "test-engine"); err == nil {
		t.Fatal("metadata root nested below mounted workspace was accepted")
	}
}

func TestRunWorkspaceExplicitStateRootWorksWithoutHomeOrXDG(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	workspaceRoot := t.TempDir()
	stateRoot := t.TempDir()
	manager, err := NewRunWorkspaceManagerWithStateRoot(workspaceRoot, stateRoot, NewMockSandbox(), StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	relative, err := filepath.Rel(stateRoot, manager.stateDir)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		t.Fatalf("state directory %q is outside explicit root %q: relative=%q err=%v", manager.stateDir, stateRoot, relative, err)
	}
	ctx := workspaceTestContext(t.Context(), "tenant-a", "user-a", "run-a", nil)
	created, err := manager.Create(ctx, RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeSession})
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := validateRunWorkspaceHandle(created.Handle)
	if _, err := os.Stat(filepath.Join(manager.stateDir, digest+".json")); err != nil {
		t.Fatalf("workspace record not stored under explicit state root: %v", err)
	}
}

func TestRunWorkspaceMissingConfigRootFailsWithActionableError(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("HOME/XDG_CONFIG_HOME determine UserConfigDir on Linux")
	}
	t.Setenv("HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	_, err := NewRunWorkspaceManagerWithStateRoot(t.TempDir(), "", NewMockSandbox(), StaticPolicy{})
	if err == nil || !strings.Contains(err.Error(), "configure workspace_state_root") {
		t.Fatalf("constructor error = %v, want actionable config-root error", err)
	}
}

func TestRunWorkspaceCleanupRetriesAfterResetFailure(t *testing.T) {
	engine := &resetRetryEngine{MockSandboxEngine: NewMockSandbox(), failNext: true}
	manager, err := NewRunWorkspaceManager(t.TempDir(), engine, StaticPolicy{})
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
	if err := manager.Finish(ctx, created.Handle, fence, "completed"); err != nil {
		t.Fatal(err)
	}
	if err := manager.Cleanup(ctx, created.Handle, fence); xerr.KindFrom(err) != xerr.KindUnavailable {
		t.Fatalf("first cleanup error = %v, want unavailable", err)
	}
	digest, _ := validateRunWorkspaceHandle(created.Handle)
	record, err := manager.readRecord(digest)
	if err != nil || record.Status != runWorkspaceStatusCleaning {
		t.Fatalf("state after reset failure = %q, err = %v; want cleaning", record.Status, err)
	}
	if err := manager.Cleanup(ctx, created.Handle, fence); err != nil {
		t.Fatalf("retry cleanup: %v", err)
	}
	if engine.resetCalls != 2 {
		t.Fatalf("Reset calls = %d, want 2", engine.resetCalls)
	}
	if err := manager.Cleanup(ctx, created.Handle, fence); err != nil {
		t.Fatalf("repeat successful cleanup: %v", err)
	}
	if engine.resetCalls != 2 {
		t.Fatalf("idempotent cleanup repeated Reset, calls = %d", engine.resetCalls)
	}
}

type resetRetryEngine struct {
	*MockSandboxEngine
	failNext   bool
	resetCalls int
}

func (e *resetRetryEngine) Reset(ctx context.Context, sessionID string) error {
	e.resetCalls++
	if e.failNext {
		e.failNext = false
		return errors.New("injected reset failure")
	}
	return e.MockSandboxEngine.Reset(ctx, sessionID)
}

type cancelingResultEngine struct {
	*MockSandboxEngine
	cancel context.CancelFunc
}

func (e *cancelingResultEngine) Run(context.Context, string, Profile, Command) (ExecutionResult, error) {
	e.cancel()
	return ExecutionResult{ExitCode: 0, Stdout: "late result"}, nil
}

func withinWorkspace(root, candidate string) bool {
	relative, err := filepath.Rel(root, candidate)
	return err == nil && (relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))))
}

func TestRunWorkspaceBearerHandleStillRequiresIdentityAndScope(t *testing.T) {
	manager, err := NewRunWorkspaceManager(t.TempDir(), NewMockSandbox(), StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	owner := workspaceTestContext(t.Context(), "tenant-a", "user-a", "root-run", nil)
	created, err := manager.Create(owner, RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeSession})
	if err != nil {
		t.Fatal(err)
	}

	outsider := workspaceTestContext(t.Context(), "tenant-a", "user-b", "other-run", nil)
	if _, err := manager.Claim(outsider, created.Handle); xerr.KindFrom(err) != xerr.KindForbidden {
		t.Fatalf("other run without authorization error = %v, want forbidden", err)
	}
	if _, err := manager.Claim(context.Background(), created.Handle); xerr.KindFrom(err) != xerr.KindForbidden {
		t.Fatalf("unscoped bearer access error = %v, want forbidden", err)
	}

	child := xctx.WithExecutionID(owner, "child-action")
	fence, err := manager.Claim(child, created.Handle)
	if err != nil {
		t.Fatalf("intended child with inherited root scope could not claim: %v", err)
	}
	if err := manager.Finish(child, created.Handle, fence, "completed"); err != nil {
		t.Fatal(err)
	}
}

func TestRunWorkspaceUserAndGroupScopes(t *testing.T) {
	manager, err := NewRunWorkspaceManager(t.TempDir(), NewMockSandbox(), StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	owner := workspaceTestContext(t.Context(), "tenant-a", "user-a", "run-a", nil)
	userWorkspace, err := manager.Create(owner, RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeUser})
	if err != nil {
		t.Fatal(err)
	}
	otherRun := workspaceTestContext(t.Context(), "tenant-a", "user-a", "run-b", nil)
	fence, err := manager.Claim(otherRun, userWorkspace.Handle)
	if err != nil {
		t.Fatalf("same user could not claim user-scoped workspace: %v", err)
	}
	if err := manager.Finish(otherRun, userWorkspace.Handle, fence, "completed"); err != nil {
		t.Fatal(err)
	}

	withoutGroupPermission := workspaceTestContext(t.Context(), "tenant-a", "user-a", "run-c", nil)
	if _, err := manager.Create(withoutGroupPermission, RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeGroup, GroupID: "team-a"}); xerr.KindFrom(err) != xerr.KindForbidden {
		t.Fatalf("group creation without permission error = %v, want forbidden", err)
	}
	groupOwner := workspaceTestContext(t.Context(), "tenant-a", "user-a", "run-c", []string{runWorkspaceGroupPermissionPrefix + "team-a"})
	groupWorkspace, err := manager.Create(groupOwner, RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeGroup, GroupID: "team-a"})
	if err != nil {
		t.Fatal(err)
	}
	member := workspaceTestContext(t.Context(), "tenant-a", "user-b", "member-run", []string{runWorkspaceGroupPermissionPrefix + "team-a"})
	groupFence, err := manager.Claim(member, groupWorkspace.Handle)
	if err != nil {
		t.Fatalf("authorized group member could not claim: %v", err)
	}
	if err := manager.Finish(member, groupWorkspace.Handle, groupFence, "completed"); err != nil {
		t.Fatal(err)
	}
	unauthorizedMember := workspaceTestContext(t.Context(), "tenant-a", "user-c", "member-run-2", nil)
	if _, err := manager.Claim(unauthorizedMember, groupWorkspace.Handle); xerr.KindFrom(err) != xerr.KindForbidden {
		t.Fatalf("group bearer without permission error = %v, want forbidden", err)
	}
}

func TestRunWorkspaceRecoveryQuarantinesUncertainClaims(t *testing.T) {
	root := t.TempDir()
	engine := NewMockSandbox()
	manager, err := NewRunWorkspaceManager(root, engine, StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	owner := workspaceTestContext(t.Context(), "tenant-a", "user-a", "interrupted-run", nil)
	created, err := manager.Create(owner, RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeSession})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Claim(owner, created.Handle); err != nil {
		t.Fatal(err)
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}

	restarted, err := NewRunWorkspaceManager(root, engine, StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	recoveryCtx := workspaceTestContext(t.Context(), "tenant-a", "operator", "recovery-run", []string{runWorkspaceRecoverPermission})
	result, err := restarted.Recover(recoveryCtx)
	if err != nil || result.Quarantined != 1 {
		t.Fatalf("recovery = %+v, err = %v; want one quarantined workspace", result, err)
	}
	if _, err := restarted.Claim(owner, created.Handle); xerr.KindFrom(err) != xerr.KindConflict {
		t.Fatalf("quarantined workspace claim error = %v, want conflict", err)
	}
}

func TestRunWorkspaceManagerRejectsInProcessExecution(t *testing.T) {
	manager, err := NewRunWorkspaceManager(t.TempDir(), NewInProcessEngine(t.TempDir()), PermissivePolicy{})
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
	_, err = manager.Run(ctx, created.Handle, fence, Profile{}, Command{Argv: []string{"echo", "unsafe"}})
	if xerr.KindFrom(err) != xerr.KindUnavailable {
		t.Fatalf("in-process run error = %v, want unavailable", err)
	}
}

func workspaceTestContext(ctx context.Context, tenant, user, execution string, permissions []string) context.Context {
	ctx = xctx.WithTenantID(ctx, tenant)
	ctx = xctx.WithUserID(ctx, user)
	ctx = xctx.WithExecutionID(ctx, execution)
	if len(permissions) > 0 {
		ctx = xctx.WithPermissions(ctx, permissions)
	}
	return ctx
}
