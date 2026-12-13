package sandbox

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"

	"github.com/nexssp/kernel/xerr"
)

func TestRunWorkspaceServiceLifecycleUsesSameFencedCodingSession(t *testing.T) {
	engine := newRunWorkspaceServiceTestEngine()
	manager, err := NewRunWorkspaceManager(t.TempDir(), engine, StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	ctx := workspaceTestContext(t.Context(), "tenant-service", "user-service", "run-service", nil)
	created, err := manager.Create(ctx, RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeSession})
	if err != nil {
		t.Fatal(err)
	}
	fence, err := manager.Claim(ctx, created.Handle)
	if err != nil {
		t.Fatal(err)
	}
	profile := Profile{
		Name: "preview", Image: "test-image", Workspace: "/workspace",
		AllowedExecutables: []string{"echo"}, AllowedEnvKeys: []string{"APP_ENV"},
	}
	command := Command{Argv: []string{"echo", "preview"}, Dir: "/workspace", Env: []string{"APP_ENV=preview"}}
	if err := manager.WriteFileNoFollow(ctx, created.Handle, fence, profile, "src/main.txt", []byte("preview")); err != nil {
		t.Fatalf("no-follow write: %v", err)
	}
	if _, err := manager.Run(ctx, created.Handle, fence, profile, command); err != nil {
		t.Fatalf("exec: %v", err)
	}
	info, err := manager.StartService(ctx, created.Handle, fence, RunWorkspaceServiceStartRequest{
		Profile: profile, Command: command, Port: 3000,
	})
	if err != nil {
		t.Fatalf("start preview service: %v", err)
	}
	if _, err := manager.ServiceStatus(ctx, created.Handle, fence, info.ID); err != nil {
		t.Fatalf("preview service status: %v", err)
	}

	digest, err := validateRunWorkspaceHandle(created.Handle)
	if err != nil {
		t.Fatal(err)
	}
	expectedSession := runWorkspaceSessionID(digest)
	expectedProfile := cloneRunWorkspaceProfile(profile)
	expectedProfile.ApplyDefaults()
	engine.mu.Lock()
	writeSession := engine.writeSession
	runSession := engine.runSession
	started := engine.startedRequest
	statusSession := engine.serviceSessions[info.ID]
	engine.mu.Unlock()
	if writeSession != expectedSession || runSession != expectedSession || started.SessionID != expectedSession || statusSession != expectedSession {
		t.Fatalf("workspace session mismatch: write=%q exec=%q preview=%q status=%q want %q", writeSession, runSession, started.SessionID, statusSession, expectedSession)
	}
	if !reflect.DeepEqual(started.Profile, expectedProfile) || !reflect.DeepEqual(started.Command, command) {
		t.Fatalf("preview request lost profile or command fields: profile=%+v command=%+v", started.Profile, started.Command)
	}
	if err := manager.Finish(ctx, created.Handle, fence, "completed"); err != nil {
		t.Fatalf("Finish with running preview: %v", err)
	}
	record, err := manager.readRecord(digest)
	if err != nil || len(record.Services) != 0 {
		t.Fatalf("Finish did not clear stopped preview ownership: services=%+v err=%v", record.Services, err)
	}
	engine.mu.Lock()
	_, serviceStillRunning := engine.services[info.ID]
	engine.mu.Unlock()
	if serviceStillRunning {
		t.Fatalf("Finish left preview service %q running", info.ID)
	}
}

func TestRunWorkspaceServiceOwnershipAndFenceAreWorkspaceScoped(t *testing.T) {
	engine := newRunWorkspaceServiceTestEngine()
	manager, err := NewRunWorkspaceManager(t.TempDir(), engine, StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	ctx := workspaceTestContext(t.Context(), "tenant-service", "user-service", "run-service", nil)
	first, err := manager.Create(ctx, RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeUser})
	if err != nil {
		t.Fatal(err)
	}
	second, err := manager.Create(ctx, RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeUser})
	if err != nil {
		t.Fatal(err)
	}
	firstFence, err := manager.Claim(ctx, first.Handle)
	if err != nil {
		t.Fatal(err)
	}
	secondFence, err := manager.Claim(ctx, second.Handle)
	if err != nil {
		t.Fatal(err)
	}
	profile := Profile{Name: "preview", Image: "test-image", AllowedExecutables: []string{"echo"}}
	info, err := manager.StartService(ctx, first.Handle, firstFence, RunWorkspaceServiceStartRequest{
		Profile: profile, Command: Command{Argv: []string{"echo"}}, Port: 3000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.ServiceStatus(ctx, second.Handle, secondFence, info.ID); !errors.Is(err, ErrUnknownService) {
		t.Fatalf("cross-workspace status error = %v, want ErrUnknownService", err)
	}
	if err := manager.StopService(ctx, second.Handle, secondFence, info.ID); !errors.Is(err, ErrUnknownService) {
		t.Fatalf("cross-workspace stop error = %v, want ErrUnknownService", err)
	}
	if _, err := manager.ServiceStatus(ctx, first.Handle, firstFence+1, info.ID); xerr.KindFrom(err) != xerr.KindConflict {
		t.Fatalf("stale-fence status error = %v, want conflict", err)
	}
	if err := manager.StopService(ctx, first.Handle, firstFence, info.ID); err != nil {
		t.Fatalf("owner stop after rejected cross-workspace attempts: %v", err)
	}
	if err := manager.Finish(ctx, first.Handle, firstFence, "completed"); err != nil {
		t.Fatal(err)
	}
	if err := manager.Finish(ctx, second.Handle, secondFence, "completed"); err != nil {
		t.Fatal(err)
	}
}

func TestRunWorkspaceServiceStartFailureRollsBackCreatedService(t *testing.T) {
	engine := newRunWorkspaceServiceTestEngine()
	manager, err := NewRunWorkspaceManager(t.TempDir(), engine, StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	ctx := workspaceTestContext(t.Context(), "tenant-service", "user-service", "run-service", nil)
	created, err := manager.Create(ctx, RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeUser})
	if err != nil {
		t.Fatal(err)
	}
	fence, err := manager.Claim(ctx, created.Handle)
	if err != nil {
		t.Fatal(err)
	}
	startFailure := errors.New("injected engine startup failure")
	engine.mu.Lock()
	engine.startErrAfterCreate = startFailure
	engine.mu.Unlock()

	_, err = manager.StartService(ctx, created.Handle, fence, RunWorkspaceServiceStartRequest{
		Profile: Profile{Name: "preview", Image: "test-image", AllowedExecutables: []string{"echo"}},
		Command: Command{Argv: []string{"echo"}}, Port: 3000,
	})
	if !errors.Is(err, startFailure) {
		t.Fatalf("StartService error = %v, want original engine failure", err)
	}
	digest, _ := validateRunWorkspaceHandle(created.Handle)
	record, err := manager.readRecord(digest)
	if err != nil || len(record.Services) != 0 {
		t.Fatalf("successful rollback left service ownership: services=%+v err=%v", record.Services, err)
	}
	engine.mu.Lock()
	serviceCount := len(engine.services)
	engine.mu.Unlock()
	if serviceCount != 0 {
		t.Fatalf("successful rollback left %d Engine services running", serviceCount)
	}
	if err := manager.Finish(ctx, created.Handle, fence, "failed"); err != nil {
		t.Fatalf("Finish after successful startup rollback: %v", err)
	}
}

func TestRunWorkspaceCleanupAndRecoveryRetainServiceOwnershipUntilStopped(t *testing.T) {
	engine := newRunWorkspaceServiceTestEngine()
	manager, err := NewRunWorkspaceManager(t.TempDir(), engine, StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	ctx := workspaceTestContext(t.Context(), "tenant-service", "user-service", "run-service", nil)
	created, err := manager.Create(ctx, RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeSession})
	if err != nil {
		t.Fatal(err)
	}
	fence, err := manager.Claim(ctx, created.Handle)
	if err != nil {
		t.Fatal(err)
	}
	info, err := manager.StartService(ctx, created.Handle, fence, RunWorkspaceServiceStartRequest{
		Profile: Profile{Name: "preview", Image: "test-image", AllowedExecutables: []string{"echo"}},
		Command: Command{Argv: []string{"echo"}}, Port: 3000,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Model an idle record created by an earlier lifecycle version that retained
	// a preview after its run. Cleanup must still stop all persisted ownership.
	digest, _ := validateRunWorkspaceHandle(created.Handle)
	record, err := manager.readRecord(digest)
	if err != nil {
		t.Fatal(err)
	}
	record.Phase = runWorkspacePhaseIdle
	record.ClaimRootExecution = ""
	if err := manager.writeRecord(digest, record); err != nil {
		t.Fatal(err)
	}
	if err := manager.releaseClaim(digest, fence); err != nil {
		t.Fatal(err)
	}
	engine.mu.Lock()
	engine.stopErr = errors.New("temporary stop failure")
	engine.mu.Unlock()
	if err := manager.Cleanup(ctx, created.Handle, fence); err == nil {
		t.Fatal("Cleanup succeeded despite Engine stop failure")
	}
	record, err = manager.readRecord(digest)
	if err != nil || record.Status != runWorkspaceStatusCleaning || len(record.Services) != 1 || record.Services[0].ID != info.ID {
		t.Fatalf("failed cleanup lost ownership: status=%q services=%+v err=%v", record.Status, record.Services, err)
	}
	engine.mu.Lock()
	engine.stopErr = nil
	engine.mu.Unlock()
	recoveryContext := workspaceTestContext(t.Context(), "tenant-service", "user-service", "recovery-run", []string{runWorkspaceRecoverPermission})
	recovery, err := manager.Recover(recoveryContext)
	if err != nil || recovery.Cleaned != 1 {
		t.Fatalf("recovery = %+v, err = %v; want one cleaned workspace", recovery, err)
	}
	record, err = manager.readRecord(digest)
	if err != nil || record.Status != runWorkspaceStatusCleaned || len(record.Services) != 0 {
		t.Fatalf("recovery did not finish cleanup: status=%q services=%+v err=%v", record.Status, record.Services, err)
	}
}

func TestRunWorkspaceFinishStopFailurePreservesOwnershipForRecovery(t *testing.T) {
	engine := newRunWorkspaceServiceTestEngine()
	manager, err := NewRunWorkspaceManager(t.TempDir(), engine, StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	ctx := workspaceTestContext(t.Context(), "tenant-service", "user-service", "run-service", nil)
	created, err := manager.Create(ctx, RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeSession})
	if err != nil {
		t.Fatal(err)
	}
	fence, err := manager.Claim(ctx, created.Handle)
	if err != nil {
		t.Fatal(err)
	}
	info, err := manager.StartService(ctx, created.Handle, fence, RunWorkspaceServiceStartRequest{
		Profile: Profile{Name: "preview", Image: "test-image", AllowedExecutables: []string{"echo"}},
		Command: Command{Argv: []string{"echo"}}, Port: 3000,
	})
	if err != nil {
		t.Fatal(err)
	}
	engine.mu.Lock()
	engine.stopErr = errors.New("temporary Finish stop failure")
	engine.mu.Unlock()
	if err := manager.Finish(ctx, created.Handle, fence, "completed"); err == nil {
		t.Fatal("Finish succeeded despite Engine stop failure")
	}
	digest, _ := validateRunWorkspaceHandle(created.Handle)
	record, err := manager.readRecord(digest)
	if err != nil || record.Status != runWorkspaceStatusActive || record.Phase != runWorkspacePhaseClaimed || len(record.Services) != 1 || record.Services[0].ID != info.ID {
		t.Fatalf("failed Finish lost recoverable service ownership: status=%q phase=%q services=%+v err=%v", record.Status, record.Phase, record.Services, err)
	}
	if _, err := manager.ServiceStatus(ctx, created.Handle, fence, info.ID); xerr.KindFrom(err) != xerr.KindConflict {
		t.Fatalf("claim remained usable after failed Finish, error=%v", err)
	}
	engine.mu.Lock()
	engine.stopErr = nil
	engine.mu.Unlock()
	recoveryContext := workspaceTestContext(t.Context(), "tenant-service", "user-service", "recovery-run", []string{runWorkspaceRecoverPermission})
	recovery, err := manager.Recover(recoveryContext)
	if err != nil || recovery.Quarantined != 1 {
		t.Fatalf("recovery = %+v, err = %v; want one quarantined workspace", recovery, err)
	}
	record, err = manager.readRecord(digest)
	if err != nil || record.Status != runWorkspaceStatusQuarantined || len(record.Services) != 0 {
		t.Fatalf("recovery did not stop the owned service: status=%q services=%+v err=%v", record.Status, record.Services, err)
	}
}

func TestRunWorkspaceRecoveryStopsPendingStartBeforeQuarantining(t *testing.T) {
	workspaceRoot := t.TempDir()
	engine := newRunWorkspaceServiceTestEngine()
	manager, err := NewRunWorkspaceManager(workspaceRoot, engine, StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := workspaceTestContext(t.Context(), "tenant-service", "user-service", "run-service", nil)
	created, err := manager.Create(ctx, RunWorkspaceCreateRequest{Scope: RunWorkspaceScopeSession})
	if err != nil {
		t.Fatal(err)
	}
	fence, err := manager.Claim(ctx, created.Handle)
	if err != nil {
		t.Fatal(err)
	}
	startFailure := errors.New("interrupted after engine start")
	rollbackFailure := errors.New("temporary rollback stop failure")
	engine.mu.Lock()
	engine.startErrAfterCreate = startFailure
	engine.stopErr = rollbackFailure
	engine.mu.Unlock()
	_, startErr := manager.StartService(ctx, created.Handle, fence, RunWorkspaceServiceStartRequest{
		Profile: Profile{Name: "preview", Image: "test-image", AllowedExecutables: []string{"echo"}},
		Command: Command{Argv: []string{"echo"}}, Port: 3000,
	})
	if startErr == nil {
		t.Fatal("StartService succeeded despite injected ambiguous engine failure")
	}
	if !errors.Is(startErr, startFailure) || !errors.Is(startErr, rollbackFailure) {
		t.Fatalf("StartService error = %v, want both startup and rollback causes", startErr)
	}
	digest, _ := validateRunWorkspaceHandle(created.Handle)
	before, err := manager.readRecord(digest)
	if err != nil || len(before.Services) != 1 || before.Services[0].State != runWorkspaceServiceStarting {
		t.Fatalf("pending service was not durably recorded: %+v err=%v", before.Services, err)
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	engine.mu.Lock()
	engine.stopErr = nil
	engine.mu.Unlock()

	restarted, err := NewRunWorkspaceManager(workspaceRoot, engine, StaticPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	recoveryContext := workspaceTestContext(t.Context(), "tenant-service", "user-service", "recovery-run", []string{runWorkspaceRecoverPermission})
	recovery, err := restarted.Recover(recoveryContext)
	if err != nil || recovery.Quarantined != 1 {
		t.Fatalf("recovery = %+v, err = %v; want one quarantined workspace", recovery, err)
	}
	after, err := restarted.readRecord(digest)
	if err != nil || after.Status != runWorkspaceStatusQuarantined || len(after.Services) != 0 {
		t.Fatalf("pending service was not reconciled before quarantine: status=%q services=%+v err=%v", after.Status, after.Services, err)
	}
}

type runWorkspaceServiceTestEngine struct {
	*MockSandboxEngine
	mu                  sync.Mutex
	writeSession        string
	runSession          string
	startedRequest      ServiceStartRequest
	serviceSessions     map[string]string
	services            map[string]ServiceInfo
	stopErr             error
	startErrAfterCreate error
}

func newRunWorkspaceServiceTestEngine() *runWorkspaceServiceTestEngine {
	return &runWorkspaceServiceTestEngine{
		MockSandboxEngine: NewMockSandbox(),
		serviceSessions:   make(map[string]string),
		services:          make(map[string]ServiceInfo),
	}
}

func (e *runWorkspaceServiceTestEngine) WriteFileNoFollow(ctx context.Context, sessionID string, profile Profile, relativePath string, content []byte) error {
	e.mu.Lock()
	e.writeSession = sessionID
	e.mu.Unlock()
	return e.MockSandboxEngine.WriteFileNoFollow(ctx, sessionID, profile, relativePath, content)
}

func (e *runWorkspaceServiceTestEngine) Run(ctx context.Context, sessionID string, profile Profile, command Command) (ExecutionResult, error) {
	e.mu.Lock()
	e.runSession = sessionID
	e.mu.Unlock()
	return e.MockSandboxEngine.Run(ctx, sessionID, profile, command)
}

func (e *runWorkspaceServiceTestEngine) StartService(ctx context.Context, request ServiceStartRequest) (ServiceInfo, error) {
	if err := ctx.Err(); err != nil {
		return ServiceInfo{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	info := ServiceInfo{ID: request.ServiceID, Port: request.Port, HostPort: 43127, Running: true}
	e.startedRequest = request
	e.serviceSessions[info.ID] = request.SessionID
	e.services[info.ID] = info
	if e.startErrAfterCreate != nil {
		return ServiceInfo{}, e.startErrAfterCreate
	}
	return info, nil
}

func (e *runWorkspaceServiceTestEngine) ServiceStatus(ctx context.Context, serviceID string) (ServiceInfo, error) {
	if err := ctx.Err(); err != nil {
		return ServiceInfo{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	info, ok := e.services[serviceID]
	if !ok {
		return ServiceInfo{}, ErrUnknownService
	}
	return info, nil
}

func (e *runWorkspaceServiceTestEngine) StopService(ctx context.Context, serviceID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stopErr != nil {
		return e.stopErr
	}
	if _, ok := e.services[serviceID]; !ok {
		return ErrUnknownService
	}
	delete(e.services, serviceID)
	return nil
}

var _ ServiceEngine = (*runWorkspaceServiceTestEngine)(nil)
