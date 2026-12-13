package sandbox

import (
	"errors"
	"math"
	"slices"
	"testing"

	"github.com/nexssp/kernel/xerr"

	"github.com/nexssp/sandbox/internal/runtimecleanup"
)

func TestUnblockQuarantinedPreservesSelectedSessionAndAdvancesFence(t *testing.T) {
	manager, engine, ctx, handle, digest := newQuarantinedResetFixture(t, true)
	original, err := manager.readRecord(digest)
	if err != nil {
		t.Fatal(err)
	}
	previousFence := original.Fence
	sessionID := runWorkspaceSessionID(digest)
	if info, err := manager.Resolve(ctx, "profile:reset-test", RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeUser}); err != nil {
		t.Fatalf("resolve quarantined workspace: %v", err)
	} else if info.Status != runWorkspaceStatusQuarantined || info.LastOutcome != "uncertain" {
		t.Fatalf("quarantined workspace info = %+v, want quarantined with uncertain outcome", info)
	}

	if err := manager.UnblockQuarantined(ctx, handle); err != nil {
		t.Fatalf("UnblockQuarantined: %v", err)
	}
	if len(engine.resetIDs) != 0 {
		t.Fatalf("Engine.Reset called while unblocking: %v", engine.resetIDs)
	}
	if !slices.Equal(engine.events[len(engine.events)-1:], []string{"stop-service"}) {
		t.Fatalf("unblock events = %v, want recorded services stopped without Engine.Reset", engine.events)
	}
	if len(engine.stopped) != 1 {
		t.Fatalf("stopped services = %v, want the single recorded service", engine.stopped)
	}
	if got := string(engine.Files[sessionID]["src/main.txt"]); got != "preserved until confirmed reset" {
		t.Fatalf("profile workspace file after unblock = %q, want original contents", got)
	}

	record, err := manager.readRecord(digest)
	if err != nil {
		t.Fatalf("read unblocked lifecycle record: %v", err)
	}
	if record.Status != runWorkspaceStatusActive || record.Phase != runWorkspacePhaseIdle || record.ClaimRootExecution != "" || record.Fence != previousFence+1 || record.LastOutcome != "unblocked" || len(record.Services) != 0 {
		t.Fatalf("lifecycle record after unblock = %+v, want active/idle, cleared ownership, advanced fence, and unblocked outcome", record)
	}

	newFence, err := manager.Claim(ctx, handle)
	if err != nil || newFence != previousFence+2 {
		t.Fatalf("claim after unblock fence = %d, err = %v; want fence %d", newFence, err, previousFence+2)
	}
	if got := string(engine.Files[sessionID]["src/main.txt"]); got != "preserved until confirmed reset" {
		t.Fatalf("profile workspace file after new claim = %q, want original contents", got)
	}
	if err := manager.Finish(ctx, handle, newFence, "completed"); err != nil {
		t.Fatalf("finish post-unblock claim: %v", err)
	}
}

func TestUnblockQuarantinedRejectsNonQuarantinedWorkspace(t *testing.T) {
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
	if err := manager.UnblockQuarantined(ctx, selected.Handle); xerr.KindFrom(err) != xerr.KindConflict {
		t.Fatalf("unblock active workspace error = %v, want conflict", err)
	}
	if len(engine.resetIDs) != 0 {
		t.Fatalf("Engine.Reset called for active workspace: %v", engine.resetIDs)
	}
}

func TestUnblockQuarantinedRequiresOwnerAndExclusiveLease(t *testing.T) {
	t.Run("owner authorization", func(t *testing.T) {
		manager, engine, _, handle, _ := newQuarantinedResetFixture(t, false)
		otherOwner := workspaceTestContext(t.Context(), "tenant-a", "user-b", "run-b", nil)
		if err := manager.UnblockQuarantined(otherOwner, handle); xerr.KindFrom(err) != xerr.KindForbidden {
			t.Fatalf("unblock by another owner error = %v, want forbidden", err)
		}
		if len(engine.resetIDs) != 0 {
			t.Fatalf("Engine.Reset called for unauthorized caller: %v", engine.resetIDs)
		}
	})

	t.Run("held lease", func(t *testing.T) {
		manager, engine, ctx, handle, digest := newQuarantinedResetFixture(t, false)
		lease, acquired, err := runtimecleanup.TryAcquire("sandbox-run-workspace:" + digest)
		if err != nil || !acquired {
			t.Fatalf("acquire test lease = (%v, %v)", acquired, err)
		}
		defer lease.Close()
		if err := manager.UnblockQuarantined(ctx, handle); xerr.KindFrom(err) != xerr.KindConflict {
			t.Fatalf("unblock with held lease error = %v, want conflict", err)
		}
		if len(engine.resetIDs) != 0 {
			t.Fatalf("Engine.Reset called while workspace lease was held: %v", engine.resetIDs)
		}
		record, err := manager.readRecord(digest)
		if err != nil {
			t.Fatal(err)
		}
		if record.Status != runWorkspaceStatusQuarantined {
			t.Fatalf("workspace status after held-lease conflict = %q, want quarantined", record.Status)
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
		if err := manager.UnblockQuarantined(ctx, handle); xerr.KindFrom(err) != xerr.KindConflict {
			t.Fatalf("unblock non-idle workspace error = %v, want conflict", err)
		}
		record, err = manager.readRecord(digest)
		if err != nil {
			t.Fatal(err)
		}
		if record.Status != runWorkspaceStatusQuarantined || record.Phase != runWorkspacePhaseRunning || record.ClaimRootExecution != "run-a" {
			t.Fatalf("lifecycle state after non-idle conflict = %+v, want unchanged quarantine and claim state", record)
		}
		if len(engine.resetIDs) != 0 {
			t.Fatalf("Engine.Reset called for non-idle workspace: %v", engine.resetIDs)
		}
	})
}

func TestUnblockQuarantinedServiceStopFailureKeepsQuarantineAndFiles(t *testing.T) {
	manager, engine, ctx, handle, digest := newQuarantinedResetFixture(t, true)
	sessionID := runWorkspaceSessionID(digest)
	engine.stopErr = errors.New("injected service stop failure")
	if err := manager.UnblockQuarantined(ctx, handle); xerr.KindFrom(err) != xerr.KindUnavailable {
		t.Fatalf("unblock with un-stoppable service error = %v, want unavailable", err)
	}
	if len(engine.resetIDs) != 0 {
		t.Fatalf("Engine.Reset called before owned service stopped: %v", engine.resetIDs)
	}
	if got := string(engine.Files[sessionID]["src/main.txt"]); got != "preserved until confirmed reset" {
		t.Fatalf("profile workspace file after failed unblock = %q, want original contents", got)
	}
	record, err := manager.readRecord(digest)
	if err != nil {
		t.Fatal(err)
	}
	if record.Status != runWorkspaceStatusQuarantined || record.Phase != runWorkspacePhaseIdle || len(record.Services) != 1 {
		t.Fatalf("lifecycle state after service-stop failure = %+v, want quarantine and retained service ownership", record)
	}
}

func TestUnblockQuarantinedRefusesExhaustedFence(t *testing.T) {
	manager, engine, ctx, handle, digest := newQuarantinedResetFixture(t, false)
	record, err := manager.readRecord(digest)
	if err != nil {
		t.Fatal(err)
	}
	record.Fence = math.MaxUint64
	if err := manager.writeRecord(digest, record); err != nil {
		t.Fatal(err)
	}
	if err := manager.UnblockQuarantined(ctx, handle); xerr.KindFrom(err) != xerr.KindConflict {
		t.Fatalf("unblock with exhausted fence error = %v, want conflict", err)
	}
	if len(engine.resetIDs) != 0 {
		t.Fatalf("Engine.Reset called with exhausted fence: %v", engine.resetIDs)
	}
}
