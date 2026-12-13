package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/nexssp/kernel/xerr"

	"github.com/nexssp/sandbox/internal/runtimecleanup"
)

type quarantinedResetTestEngine struct {
	*MockSandboxEngine
	runErr    error
	resetErr  error
	stopErr   error
	resetHook func(string) error
	resetIDs  []string
	stopped   []string
	events    []string
}

func (e *quarantinedResetTestEngine) Run(context.Context, string, Profile, Command) (ExecutionResult, error) {
	e.events = append(e.events, "run")
	return ExecutionResult{}, e.runErr
}

func (e *quarantinedResetTestEngine) Reset(ctx context.Context, sessionID string) error {
	e.events = append(e.events, "reset")
	e.resetIDs = append(e.resetIDs, sessionID)
	if e.resetErr != nil {
		return e.resetErr
	}
	if err := e.MockSandboxEngine.Reset(ctx, sessionID); err != nil {
		return err
	}
	if e.resetHook != nil {
		return e.resetHook(sessionID)
	}
	return nil
}

func (e *quarantinedResetTestEngine) StartService(_ context.Context, request ServiceStartRequest) (ServiceInfo, error) {
	e.events = append(e.events, "start-service")
	return ServiceInfo{ID: request.ServiceID, Port: request.Port, HostPort: 45678, Running: true}, nil
}

func (e *quarantinedResetTestEngine) ServiceStatus(_ context.Context, serviceID string) (ServiceInfo, error) {
	return ServiceInfo{ID: serviceID, Port: 8080, HostPort: 45678, Running: true}, nil
}

func (e *quarantinedResetTestEngine) StopService(_ context.Context, serviceID string) error {
	e.events = append(e.events, "stop-service")
	e.stopped = append(e.stopped, serviceID)
	return e.stopErr
}

func newQuarantinedResetFixture(t *testing.T, withService bool) (manager *RunWorkspaceManager, engine *quarantinedResetTestEngine, ctx context.Context, handle, digest string) {
	t.Helper()
	engine = &quarantinedResetTestEngine{
		MockSandboxEngine: NewMockSandbox(),
		runErr:            errors.New("uncertain engine failure"),
	}
	manager, err := NewRunWorkspaceManager(t.TempDir(), engine, StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close workspace manager: %v", err)
		}
	})

	ctx = workspaceTestContext(t.Context(), "tenant-a", "user-a", "run-a", nil)
	selected, err := manager.Resolve(ctx, "profile:reset-test", RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeUser})
	if err != nil {
		t.Fatalf("resolve profile workspace: %v", err)
	}
	fence, err := manager.Claim(ctx, selected.Handle)
	if err != nil {
		t.Fatalf("claim profile workspace: %v", err)
	}
	profile := Profile{Name: "reset-test", Image: "test-image", AllowedExecutables: []string{"echo"}}
	if withService {
		_, err = manager.StartService(ctx, selected.Handle, fence, RunWorkspaceServiceStartRequest{
			Profile: profile,
			Command: Command{Argv: []string{"echo", "serve"}},
			Port:    8080,
		})
		if err != nil {
			t.Fatalf("start owned workspace service: %v", err)
		}
	}
	if err := manager.WriteFileNoFollow(ctx, selected.Handle, fence, profile, "src/main.txt", []byte("preserved until confirmed reset")); err != nil {
		t.Fatalf("write profile workspace fixture: %v", err)
	}
	if _, err := manager.Run(ctx, selected.Handle, fence, profile, Command{Argv: []string{"echo", "uncertain"}}); !errors.Is(err, engine.runErr) {
		t.Fatalf("uncertain Engine run error = %v, want injected failure", err)
	}
	digest, err = validateRunWorkspaceHandle(selected.Handle)
	if err != nil {
		t.Fatalf("validate selected handle: %v", err)
	}
	handle = selected.Handle
	return manager, engine, ctx, handle, digest
}

func TestResetQuarantinedResetsOnlySelectedSessionAndAdvancesFence(t *testing.T) {
	manager, engine, ctx, handle, digest := newQuarantinedResetFixture(t, true)
	original, err := manager.readRecord(digest)
	if err != nil {
		t.Fatal(err)
	}
	previousFence := original.Fence
	sessionID := runWorkspaceSessionID(digest)
	if err := manager.ResetQuarantined(ctx, handle); err != nil {
		t.Fatalf("ResetQuarantined: %v", err)
	}
	if !slices.Equal(engine.resetIDs, []string{sessionID}) {
		t.Fatalf("Engine.Reset session IDs = %v, want only %q", engine.resetIDs, sessionID)
	}
	if !slices.Equal(engine.events[len(engine.events)-2:], []string{"stop-service", "reset"}) {
		t.Fatalf("reset events = %v, want owned services stopped before Engine.Reset", engine.events)
	}
	if len(engine.stopped) != 1 {
		t.Fatalf("stopped services = %v, want one recorded service", engine.stopped)
	}
	if _, exists := engine.Files[sessionID]; exists {
		t.Fatal("Engine reset left the discarded profile workspace files in place")
	}
	record, err := manager.readRecord(digest)
	if err != nil {
		t.Fatalf("read reset lifecycle record: %v", err)
	}
	if record.Status != runWorkspaceStatusActive || record.Phase != runWorkspacePhaseIdle || record.ClaimRootExecution != "" || record.Fence != previousFence+1 || record.LastOutcome != "reset" || len(record.Services) != 0 {
		t.Fatalf("lifecycle record after reset = %+v, want active/idle, cleared ownership, advanced fence, and reset outcome", record)
	}
	newFence, err := manager.Claim(ctx, handle)
	if err != nil || newFence != previousFence+2 {
		t.Fatalf("claim after reset fence = %d, err = %v; want fence %d", newFence, err, previousFence+2)
	}
	if err := manager.Finish(ctx, handle, newFence, "completed"); err != nil {
		t.Fatalf("finish post-reset claim: %v", err)
	}
}

func TestResetQuarantinedRejectsNonQuarantinedWorkspace(t *testing.T) {
	engine := &quarantinedResetTestEngine{MockSandboxEngine: NewMockSandbox()}
	manager, err := NewRunWorkspaceManager(t.TempDir(), engine, StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	ctx := workspaceTestContext(t.Context(), "tenant-a", "user-a", "run-a", nil)
	selected, err := manager.Resolve(ctx, "profile:active-test", RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeUser})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.ResetQuarantined(ctx, selected.Handle); xerr.KindFrom(err) != xerr.KindConflict {
		t.Fatalf("reset active workspace error = %v, want conflict", err)
	}
	if len(engine.resetIDs) != 0 {
		t.Fatalf("Engine.Reset called for active workspace: %v", engine.resetIDs)
	}
}

func TestResetQuarantinedRequiresOwnerAuthorization(t *testing.T) {
	manager, engine, _, handle, _ := newQuarantinedResetFixture(t, false)
	otherOwner := workspaceTestContext(t.Context(), "tenant-a", "user-b", "run-b", nil)
	if err := manager.ResetQuarantined(otherOwner, handle); xerr.KindFrom(err) != xerr.KindForbidden {
		t.Fatalf("reset by another owner error = %v, want forbidden", err)
	}
	otherTenant := workspaceTestContext(t.Context(), "tenant-b", "user-a", "run-b", nil)
	if err := manager.ResetQuarantined(otherTenant, handle); xerr.KindFrom(err) != xerr.KindForbidden {
		t.Fatalf("reset by another tenant error = %v, want forbidden", err)
	}
	if len(engine.resetIDs) != 0 {
		t.Fatalf("Engine.Reset called for unauthorized caller: %v", engine.resetIDs)
	}
}

func TestResetQuarantinedRefusesHeldLeaseAndNonIdleRecord(t *testing.T) {
	t.Run("held lease", func(t *testing.T) {
		manager, engine, ctx, handle, digest := newQuarantinedResetFixture(t, false)
		lease, acquired, err := runtimecleanup.TryAcquire("sandbox-run-workspace:" + digest)
		if err != nil || !acquired {
			t.Fatalf("acquire test lease = (%v, %v)", acquired, err)
		}
		defer lease.Close()
		if err := manager.ResetQuarantined(ctx, handle); xerr.KindFrom(err) != xerr.KindConflict {
			t.Fatalf("reset with a held lease error = %v, want conflict", err)
		}
		if len(engine.resetIDs) != 0 {
			t.Fatalf("Engine.Reset called while workspace lease was held: %v", engine.resetIDs)
		}
	})

	t.Run("non-idle record", func(t *testing.T) {
		manager, engine, ctx, handle, digest := newQuarantinedResetFixture(t, false)
		record, err := manager.readRecord(digest)
		if err != nil {
			t.Fatal(err)
		}
		record.Phase = runWorkspacePhaseRunning
		record.ClaimRootExecution = "run-a"
		if err := manager.writeRecord(digest, record); err != nil {
			t.Fatal(err)
		}
		if err := manager.ResetQuarantined(ctx, handle); xerr.KindFrom(err) != xerr.KindConflict {
			t.Fatalf("reset non-idle workspace error = %v, want conflict", err)
		}
		if len(engine.resetIDs) != 0 {
			t.Fatalf("Engine.Reset called for non-idle workspace: %v", engine.resetIDs)
		}
	})
}

func TestResetQuarantinedRefusesUnsafeFenceAndEngineFailureKeepsQuarantine(t *testing.T) {
	t.Run("fence cannot advance", func(t *testing.T) {
		manager, engine, ctx, handle, digest := newQuarantinedResetFixture(t, false)
		record, err := manager.readRecord(digest)
		if err != nil {
			t.Fatal(err)
		}
		record.Fence = math.MaxUint64
		if err := manager.writeRecord(digest, record); err != nil {
			t.Fatal(err)
		}
		if err := manager.ResetQuarantined(ctx, handle); xerr.KindFrom(err) != xerr.KindConflict {
			t.Fatalf("reset with exhausted fence error = %v, want conflict", err)
		}
		if len(engine.resetIDs) != 0 {
			t.Fatalf("Engine.Reset called with exhausted fence: %v", engine.resetIDs)
		}
	})

	t.Run("Engine.Reset fails", func(t *testing.T) {
		manager, engine, ctx, handle, digest := newQuarantinedResetFixture(t, false)
		original, err := manager.readRecord(digest)
		if err != nil {
			t.Fatal(err)
		}
		previousFence := original.Fence
		engine.resetErr = errors.New("injected reset failure")
		if err := manager.ResetQuarantined(ctx, handle); xerr.KindFrom(err) != xerr.KindUnavailable {
			t.Fatalf("reset failure = %v, want unavailable", err)
		}
		record, err := manager.readRecord(digest)
		if err != nil {
			t.Fatal(err)
		}
		if record.Status != runWorkspaceStatusQuarantined || record.Phase != runWorkspacePhaseIdle || record.Fence != previousFence {
			t.Fatalf("lifecycle state after failed reset = %+v, want quarantined/idle with unchanged fence", record)
		}
	})
}

func TestResetQuarantinedDoesNotResetWhenOwnedServiceCannotStop(t *testing.T) {
	manager, engine, ctx, handle, digest := newQuarantinedResetFixture(t, true)
	engine.stopErr = errors.New("injected service stop failure")
	if err := manager.ResetQuarantined(ctx, handle); xerr.KindFrom(err) != xerr.KindUnavailable {
		t.Fatalf("reset with un-stoppable service error = %v, want unavailable", err)
	}
	if len(engine.resetIDs) != 0 {
		t.Fatalf("Engine.Reset called before owned service stopped: %v", engine.resetIDs)
	}
	record, err := manager.readRecord(digest)
	if err != nil {
		t.Fatal(err)
	}
	if record.Status != runWorkspaceStatusQuarantined || record.Phase != runWorkspacePhaseIdle || len(record.Services) != 1 {
		t.Fatalf("lifecycle state after service-stop failure = %+v, want quarantine and retained service ownership", record)
	}
}

func TestResetQuarantinedMetadataWriteFailureLeavesPersistedQuarantine(t *testing.T) {
	manager, engine, ctx, handle, digest := newQuarantinedResetFixture(t, false)
	recordPath := filepath.Join(manager.stateDir, digest+".json")
	backupPath := recordPath + ".before-write-failure"
	engine.resetHook = func(string) error {
		if err := os.Rename(recordPath, backupPath); err != nil {
			return err
		}
		return os.Mkdir(recordPath, 0o700)
	}
	if err := manager.ResetQuarantined(ctx, handle); err == nil {
		t.Fatal("ResetQuarantined unexpectedly succeeded after its metadata path became unwritable")
	}
	if len(engine.resetIDs) != 1 {
		t.Fatalf("Engine.Reset calls = %v, want the selected session reset before failed metadata write", engine.resetIDs)
	}
	raw, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatalf("read preserved pre-reset lifecycle metadata: %v", err)
	}
	var persisted runWorkspaceRecord
	if err := json.Unmarshal(raw, &persisted); err != nil {
		t.Fatalf("decode preserved lifecycle metadata: %v", err)
	}
	if persisted.Status != runWorkspaceStatusQuarantined || persisted.Phase != runWorkspacePhaseIdle {
		t.Fatalf("persisted lifecycle state after metadata-write failure = %+v, want quarantined/idle", persisted)
	}
}
