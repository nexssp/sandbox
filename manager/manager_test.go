package manager

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/nexssp/sandbox"
)

type fakeEngine struct {
	mu       sync.Mutex
	closed   bool
	image    string
	max      int
	sessions map[string]string
	profiles []sandbox.Profile
	commands [][]string
}

func newFakeEngine(cfg Config) *fakeEngine {
	return &fakeEngine{image: cfg.Image, max: cfg.MaxSessions, sessions: map[string]string{}}
}

func (f *fakeEngine) Name() string { return "fake-sandbox-engine" }

func (f *fakeEngine) Run(_ context.Context, sessionID string, profile sandbox.Profile, command sandbox.Command) (sandbox.ExecutionResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.profiles = append(f.profiles, profile)
	f.commands = append(f.commands, append([]string(nil), command.Argv...))
	if _, ok := f.sessions[sessionID]; !ok {
		return sandbox.ExecutionResult{}, errors.New("session was not configured")
	}
	return sandbox.ExecutionResult{Stdout: "out", Stderr: "err"}, nil
}

func (f *fakeEngine) RunWithOutputCallbacks(ctx context.Context, sessionID string, profile sandbox.Profile, command sandbox.Command, callbacks sandbox.OutputCallbacks) (sandbox.ExecutionResult, error) {
	result, err := f.Run(ctx, sessionID, profile, command)
	if callbacks.Stdout != nil {
		callbacks.Stdout(sessionID, []byte("live-"))
	}
	return result, err
}

func (*fakeEngine) WriteFile(context.Context, string, sandbox.Profile, string, []byte) error {
	return nil
}

func (*fakeEngine) ReadFile(context.Context, string, sandbox.Profile, string) ([]byte, error) {
	return nil, nil
}
func (*fakeEngine) Reset(context.Context, string) error { return nil }

func (f *fakeEngine) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func (f *fakeEngine) ConfigureSessionWorkspace(sessionID, root string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return xerrShutdown()
	}
	if _, exists := f.sessions[sessionID]; !exists && f.max > 0 && len(f.sessions) >= f.max {
		return errors.New("too many sessions")
	}
	f.sessions[sessionID] = root
	return nil
}

func xerrShutdown() error {
	return errors.New("engine closed")
}

func (f *fakeEngine) ListSessions() []sandbox.SessionInfo {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	result := make([]sandbox.SessionInfo, 0, len(f.sessions))
	for id := range f.sessions {
		result = append(result, sandbox.SessionInfo{SessionID: id, Image: f.image, Active: true, Workspace: f.sessions[id]})
	}
	return result
}

func TestManagerSharesEngineAcrossSessionsAndEnforcesItsLimit(t *testing.T) {
	t.Parallel()
	workspace := t.TempDir()
	created := []*fakeEngine{}
	mgr := NewWithFactory(func(cfg Config) (sandbox.Engine, error) {
		engine := newFakeEngine(cfg)
		created = append(created, engine)
		return engine, nil
	})
	cfg := Config{
		Engine: "docker", Image: "alpine:3.22", Workspace: workspace,
		StateRoot: t.TempDir(), MaxSessions: 2,
	}
	for _, sessionID := range []string{"", "worker"} {
		if _, err := mgr.Run(t.Context(), cfg, RunRequest{
			SessionID: sessionID, Command: "echo", Args: []string{"hello"},
		}); err != nil {
			t.Fatalf("Run(%q): %v", sessionID, err)
		}
	}
	if len(created) != 1 {
		t.Fatalf("created %d engines across session IDs, want 1 shared engine", len(created))
	}
	if len(created[0].sessions) != 2 {
		t.Fatalf("configured sessions = %d, want 2 before max limit", len(created[0].sessions))
	}
	if _, err := mgr.Run(t.Context(), cfg, RunRequest{SessionID: "third", Command: "echo"}); err == nil {
		t.Fatal("third session bypassed engine MaxSessions")
	}
	if _, exists := created[0].sessions["default"]; !exists {
		t.Fatal("empty SessionID did not map to default session")
	}
	sessions := mgr.Sessions()
	if len(sessions) != 2 {
		t.Fatalf("Sessions = %+v, want 2 configured sessions", sessions)
	}
}

func TestManagerStreamsAndStops(t *testing.T) {
	t.Parallel()
	workspace := t.TempDir()
	var engine *fakeEngine
	mgr := NewWithFactory(func(cfg Config) (sandbox.Engine, error) {
		engine = newFakeEngine(cfg)
		return engine, nil
	})
	cfg := Config{Engine: "docker", Image: "alpine:3.22", Workspace: workspace, StateRoot: t.TempDir(), MaxSessions: 2}
	var streamed strings.Builder
	result, err := mgr.RunWithOutputCallbacks(t.Context(), cfg, RunRequest{
		SessionID: "worker", Command: "echo", Args: []string{"hello"},
	}, sandbox.OutputCallbacks{Stdout: func(_ string, chunk []byte) { streamed.Write(chunk) }})
	if err != nil {
		t.Fatalf("RunWithOutputCallbacks: %v", err)
	}
	if result.Stdout != "out" || streamed.String() != "live-" {
		t.Fatalf("result=%q streamed=%q", result.Stdout, streamed.String())
	}
	if len(engine.profiles) != 1 || engine.profiles[0].Image != "alpine:3.22" {
		t.Fatalf("profile = %+v", engine.profiles)
	}
	stopped, err := mgr.Stop(t.Context(), "docker", workspace)
	if err != nil || stopped != 1 || !engine.closed {
		t.Fatalf("Stop = %d, %v closed=%v", stopped, err, engine.closed)
	}
	if len(mgr.Sessions()) != 0 {
		t.Fatal("sessions remain after Stop")
	}
}

func TestManagerCloseDuringEngineCreation(t *testing.T) {
	t.Parallel()
	entered := make(chan struct{})
	release := make(chan struct{})
	var engine *fakeEngine
	mgr := NewWithFactory(func(cfg Config) (sandbox.Engine, error) {
		close(entered)
		<-release
		engine = newFakeEngine(cfg)
		return engine, nil
	})
	cfg := Config{Engine: "docker", Image: "alpine:3.22", Workspace: t.TempDir(), StateRoot: t.TempDir()}
	runResult := make(chan error, 1)
	go func() {
		_, err := mgr.Run(context.Background(), cfg, RunRequest{Command: "echo"})
		runResult <- err
	}()
	<-entered
	closeResult := make(chan error, 1)
	go func() { closeResult <- mgr.Close() }()
	for {
		mgr.mu.Lock()
		closed := mgr.closed
		mgr.mu.Unlock()
		if closed {
			break
		}
	}
	close(release)
	if err := <-runResult; err == nil {
		t.Fatal("Run succeeded after Manager.Close raced engine creation")
	}
	if err := <-closeResult; err != nil {
		t.Fatalf("Close: %v", err)
	}
	if engine == nil || !engine.closed {
		t.Fatal("engine created during Close was not closed")
	}
	if len(mgr.Sessions()) != 0 {
		t.Fatal("sessions remain after Close")
	}
}

func TestNormalizeConfigAllowlistValidation(t *testing.T) {
	t.Setenv("NEXSS_EGRESS_PROXY_IMAGE", "")
	base := Config{
		Engine: "docker", Image: "alpine:3.22", Workspace: t.TempDir(), StateRoot: t.TempDir(),
		NetworkMode: "allowlist", AllowHosts: []string{"Example.COM", "*.example.com"},
		EgressProxyImage: "nexssp-sandbox-egress-proxy:test",
	}
	normalized, err := normalizeConfig(base)
	if err != nil {
		t.Fatalf("normalizeConfig: %v", err)
	}
	if strings.Join(normalized.AllowHosts, ",") != "*.example.com,example.com" || len(normalized.AllowPorts) != 2 {
		t.Fatalf("normalized allowlist = %+v", normalized)
	}
	for _, host := range []string{"*.", "*.com", "example.com:443", "bad host", "*.", "a..example.com", "-bad.example.com"} {
		cfg := base
		cfg.AllowHosts = []string{host}
		if _, err := normalizeConfig(cfg); err == nil {
			t.Fatalf("host %q was accepted", host)
		}
	}
	missingImage := base
	missingImage.EgressProxyImage = ""
	if _, err := normalizeConfig(missingImage); err == nil {
		t.Fatal("missing proxy image was accepted")
	}
	badImage := base
	badImage.EgressProxyImage = "-bad image"
	if _, err := normalizeConfig(badImage); err == nil {
		t.Fatal("bad proxy image was accepted")
	}
	podman := base
	podman.Engine = "podman"
	if _, err := normalizeConfig(podman); err == nil {
		t.Fatal("podman allowlist was accepted")
	}
}
