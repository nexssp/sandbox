package docker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nexssp/kernel/xerr"

	"github.com/nexssp/sandbox"
	"github.com/nexssp/sandbox/internal/gocache"
	"github.com/nexssp/sandbox/internal/gopolicy"
)

const (
	dockerStubEnv          = "NEXSS_SANDBOX_TEST_DOCKER_STUB"
	callbackBarrierAddrEnv = "SANDBOX_TEST_EXEC_BARRIER_ADDR"
)

const testSharedGoCachePath = "/tmp/nexss-sandbox-test-gocache"

func newTestSandboxEngine(cfg Config) (*SandboxEngine, error) {
	return newSandboxEngine(cfg, func(context.Context) (string, error) {
		return testSharedGoCachePath, nil
	})
}

func TestMain(m *testing.M) {
	if os.Getenv(dockerStubEnv) == "1" {
		os.Exit(runDockerStub(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func runDockerStub(args []string) int {
	if logPath := os.Getenv("SANDBOX_RUNTIME_LOG"); logPath != "" {
		log, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G703 -- Test log path is assigned from t.TempDir by installDockerStub.
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		if _, err := fmt.Fprintln(log, strings.Join(args, " ")); err != nil {
			fmt.Fprintln(os.Stderr, err)
			_ = log.Close()
			return 2
		}
		if err := log.Close(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	}

	if len(args) == 0 {
		return 0
	}
	switch args[0] {
	case "version":
		if os.Getenv("SANDBOX_FAIL_VERSION") == "1" {
			return 42
		}
	case "info":
		fmt.Fprintf(os.Stdout, "%s|%s\n", os.Getenv("SANDBOX_TEST_CGROUP_DRIVER"), os.Getenv("SANDBOX_TEST_CGROUP_SECURITY_OPTIONS"))
	case "context":
		if len(args) > 1 && args[1] == "show" {
			fmt.Println("default")
		} else if len(args) > 1 && args[1] == "inspect" {
			fmt.Print(`[{"Endpoints":{"docker":{"Host":"unix:///var/run/docker.sock"}}}]`)
		}
	case "ps":
		for _, arg := range args[1:] {
			if name, ok := strings.CutPrefix(arg, "name="); ok {
				if os.Getenv("SANDBOX_FORCE_CREATE") != "1" {
					fmt.Println(name)
				}
			}
		}
	case "start":
		if os.Getenv("SANDBOX_FORCE_CREATE") == "1" {
			return 42
		}
	case "update":
		if os.Getenv("SANDBOX_FAIL_UPDATE") == "1" {
			fmt.Fprintln(os.Stderr, "resource-update-failed")
			return 42
		}
	case "top":
		if os.Getenv("SANDBOX_FAIL_TOP") == "1" {
			fmt.Fprintln(os.Stderr, "container is not running")
			return 1
		}
		fmt.Fprintln(os.Stdout, "PID COMMAND")
	case "exec":
		if os.Getenv("SANDBOX_FAIL_GOCACHE_NO_SHELL") == "1" && strings.Contains(strings.Join(args[1:], " "), gocache.ContainerPath) {
			fmt.Fprintln(os.Stderr, `OCI runtime exec failed: exec: "/bin/sh": stat /bin/sh: no such file or directory`)
			return 126
		}
		if os.Getenv("SANDBOX_FAIL_GOCACHE_VERIFY") == "1" && strings.Contains(strings.Join(args[1:], " "), gocache.ContainerPath) {
			if marker := os.Getenv("SANDBOX_GOCACHE_VERIFY_MARKER"); marker != "" {
				_ = os.WriteFile(marker, []byte("verification failed"), 0o600) // #nosec G703 -- test fixture sets this to a t.TempDir path.
			}
			fmt.Fprintln(os.Stderr, "injected Go-cache access failure")
			return 42
		}
		if strings.Contains(strings.Join(args[1:], " "), "test -r "+gocache.ContainerPath) {
			break
		}
		switch os.Getenv("SANDBOX_TEST_EXEC_OUTPUT") {
		case "live":
			fmt.Fprintln(os.Stdout, "first-output")
			fmt.Fprintln(os.Stderr, "first-error")
			if err := waitForCallbackRelease(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 2
			}
			fmt.Fprintln(os.Stdout, "second-output")
		case "bounded":
			fmt.Fprint(os.Stdout, "0123456789")
			fmt.Fprint(os.Stderr, "abcdefghij")
		default:
			fmt.Println("executed")
		}
	case "rm":
		if os.Getenv("SANDBOX_FAIL_RM_AFTER_GOCACHE_VERIFY") == "1" {
			if marker := os.Getenv("SANDBOX_GOCACHE_VERIFY_MARKER"); marker != "" {
				if _, err := os.Stat(marker); err == nil { // #nosec G703 -- test fixture sets this to a t.TempDir path.
					if _, err := os.Stat(marker + ".rm-failed"); errors.Is(err, os.ErrNotExist) { // #nosec G703 -- derived from the same t.TempDir fixture path.
						_ = os.WriteFile(marker+".rm-failed", []byte("removal failed"), 0o600)
						fmt.Fprintln(os.Stderr, "injected container removal failure")
						return 42
					}
				}
			}
		}
	}
	return 0
}

func waitForCallbackRelease() error {
	address := os.Getenv(callbackBarrierAddrEnv)
	host, _, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" {
		return fmt.Errorf("callback barrier address must be a loopback host: %q", address)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address) // #nosec G704 -- The test supplies its own loopback listener.
	if err != nil {
		return fmt.Errorf("connect callback barrier: %w", err)
	}
	defer conn.Close()

	var release [1]byte
	if _, err := io.ReadFull(conn, release[:]); err != nil {
		return fmt.Errorf("wait for callback barrier release: %w", err)
	}
	if release[0] != 1 {
		return fmt.Errorf("unexpected callback barrier signal: %d", release[0])
	}
	return nil
}

func installDockerStub(t *testing.T) string {
	t.Helper()
	binDir := t.TempDir()
	logPath := filepath.Join(t.TempDir(), "docker.log")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	stubName := "docker"
	if runtime.GOOS == "windows" {
		stubName += ".exe"
	}
	if err := os.WriteFile(filepath.Join(binDir, stubName), binary, 0o700); err != nil { // #nosec G306,G703 -- Test runtime stub is a copy of the test binary under t.TempDir.
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv(dockerStubEnv, "1")
	t.Setenv("DOCKER_HOST", "")
	t.Setenv("DOCKER_CONTEXT", "")
	t.Setenv("SANDBOX_TEST_CGROUP_DRIVER", "systemd")
	t.Setenv("SANDBOX_TEST_CGROUP_SECURITY_OPTIONS", `[]`)
	t.Setenv("SANDBOX_RUNTIME_LOG", logPath)
	t.Setenv("SANDBOX_FAIL_GOCACHE_VERIFY", "")
	t.Setenv("SANDBOX_GOCACHE_VERIFY_MARKER", "")
	t.Setenv("SANDBOX_FAIL_RM_AFTER_GOCACHE_VERIFY", "")
	t.Setenv("SANDBOX_FORCE_CREATE", "")
	return logPath
}

func TestSessionWorkspacesAndResetAreIsolated(t *testing.T) {
	logPath := installDockerStub(t)
	ctx := t.Context()
	workspaceRoot := t.TempDir()
	engine, err := newTestSandboxEngine(Config{
		WorkspaceDir:       workspaceRoot,
		DefaultImage:       "test-image",
		AllowLocalFallback: true,
		DisableCache:       true,
	})
	if err != nil {
		t.Fatalf("NewSandboxEngine() error = %v", err)
	}
	defer func() {
		if err := engine.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	}()

	profile := sandbox.Profile{MaxFileBytes: 1024}
	if err := engine.WriteFile(ctx, "alpha", profile, "marker.txt", []byte("alpha")); err != nil {
		t.Fatal(err)
	}
	if err := engine.WriteFile(ctx, "beta", profile, "marker.txt", []byte("beta")); err != nil {
		t.Fatal(err)
	}

	alpha := engine.getSession("alpha")
	beta := engine.getSession("beta")
	if alpha.workspaceDir == beta.workspaceDir || alpha.containerName == beta.containerName {
		t.Fatalf("sessions share isolation state: alpha=%+v beta=%+v", alpha, beta)
	}
	if _, err := engine.ReadFile(ctx, "alpha", profile, "marker.txt"); err != nil {
		t.Fatalf("alpha could not read its file: %v", err)
	}
	if got, err := engine.ReadFile(ctx, "beta", profile, "marker.txt"); err != nil || string(got) != "beta" {
		t.Fatalf("beta file = %q, error = %v; want beta", got, err)
	}

	if _, err := engine.Run(ctx, "alpha", sandbox.Profile{}, sandbox.Command{Argv: []string{"true"}}); err != nil {
		t.Fatalf("Run(alpha) error = %v", err)
	}
	if _, err := engine.Run(ctx, "beta", sandbox.Profile{}, sandbox.Command{Argv: []string{"true"}}); err != nil {
		t.Fatalf("Run(beta) error = %v", err)
	}
	if err := engine.Reset(ctx, "alpha"); err != nil {
		t.Fatalf("Reset(alpha) error = %v", err)
	}
	if _, err := engine.ReadFile(ctx, "alpha", profile, "marker.txt"); err == nil {
		t.Fatal("alpha workspace remained after reset")
	}
	if got, err := engine.ReadFile(ctx, "beta", profile, "marker.txt"); err != nil || string(got) != "beta" {
		t.Fatalf("beta file after alpha reset = %q, error = %v; want beta", got, err)
	}

	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), "exec -i=false") || !strings.Contains(string(log), alpha.containerName) {
		t.Fatalf("runtime log does not show alpha container execution: %s", log)
	}
	for _, env := range gopolicy.Environment() {
		if !strings.Contains(string(log), "-e "+env) {
			t.Errorf("Docker command did not receive fixed Go module setting %q: %s", env, log)
		}
	}
	if !strings.Contains(string(log), "rm -f "+alpha.containerName) {
		t.Fatalf("runtime log does not show alpha-only container reset: %s", log)
	}
	if strings.Contains(string(log), "rm -f "+beta.containerName) {
		t.Fatalf("reset of alpha removed beta's container: %s", log)
	}
}

func TestRunRejectsManagedGoModuleEnvironmentOverrides(t *testing.T) {
	logPath := installDockerStub(t)
	engine := &SandboxEngine{}
	for _, env := range gopolicy.Environment() {
		key, _, _ := strings.Cut(env, "=")
		_, err := engine.Run(t.Context(), "override", sandbox.Profile{}, sandbox.Command{
			Argv: []string{"true"},
			Env:  []string{key + "=caller-value"},
		})
		if xerr.KindFrom(err) != xerr.KindForbidden || !strings.Contains(err.Error(), "is Sandbox-managed") {
			t.Fatalf("Run with %s override error = %v, want managed-environment rejection", key, err)
		}
	}
	if _, err := os.Stat(logPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Docker was invoked despite rejected environment overrides; stat error = %v", err)
	}
}

func TestCreatedContainerIsLabeledAndClosePreservesWorkspace(t *testing.T) {
	logPath := installDockerStub(t)
	t.Setenv("SANDBOX_FORCE_CREATE", "1")
	workspace := t.TempDir()
	marker := filepath.Join(workspace, "keep.txt")
	if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	engine, err := newTestSandboxEngine(Config{
		WorkspaceDir: workspace,
		DefaultImage: "test-image",
		DisableCache: true,
	})
	if err != nil {
		t.Fatalf("NewSandboxEngine: %v", err)
	}
	if err := engine.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{
		"io.nexss.sandbox.managed=true",
		"io.nexss.sandbox.workspace=",
		"io.nexss.sandbox.host=",
		"io.nexss.sandbox.owner=",
		"io.nexss.sandbox.lease=" + engine.containerName,
	} {
		if !strings.Contains(string(log), "--label "+label) {
			t.Errorf("container run did not include label %q: %s", label, log)
		}
	}
	if got, err := os.ReadFile(marker); err != nil || string(got) != "keep" {
		t.Fatalf("workspace marker = %q, error = %v; want preserved data", got, err)
	}
}

func TestConstructorOverridesImageEntrypointBeforeStartingContainer(t *testing.T) {
	logPath := installDockerStub(t)
	t.Setenv("SANDBOX_FORCE_CREATE", "1")
	engine, err := newTestSandboxEngine(Config{
		WorkspaceDir: t.TempDir(), DefaultImage: "image-with-entrypoint", DisableCache: true,
	})
	if err != nil {
		t.Fatalf("NewSandboxEngine() error = %v", err)
	}
	defer func() {
		if err := engine.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	}()
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), "--entrypoint tail image-with-entrypoint -f /dev/null") {
		t.Fatalf("constructor did not replace the image entrypoint with the inert workspace process: %s", log)
	}
}

func TestRunEnablesDockerStdinWhenInputProvided(t *testing.T) {
	logPath := installDockerStub(t)
	engine := &SandboxEngine{
		workspaceDir:  t.TempDir(),
		goCacheDir:    testSharedGoCachePath,
		defaultImage:  "test-image",
		containerName: "engine-test",
	}

	_, err := engine.Run(t.Context(), "stdin-test", sandbox.Profile{}, sandbox.Command{
		Argv:  []string{"wc", "-w"},
		Stdin: []byte("capital of poland"),
	})
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), "exec -i -w") {
		t.Fatalf("Docker exec did not enable stdin: %s", log)
	}
	if strings.Contains(string(log), "exec -i=false") {
		t.Fatalf("Docker exec disabled stdin despite receiving input: %s", log)
	}
}

func TestRunWithOutputCallbacksStreamsLiveChunks(t *testing.T) {
	installDockerStub(t)
	t.Setenv("SANDBOX_TEST_EXEC_OUTPUT", "live")
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for callback barrier: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	t.Setenv(callbackBarrierAddrEnv, listener.Addr().String())
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	engine := &SandboxEngine{workspaceDir: t.TempDir(), goCacheDir: testSharedGoCachePath, defaultImage: "test-image", containerName: "callback-test"}
	var stdout, stderr strings.Builder
	events := make(chan string, 8)
	callbacks := sandbox.OutputCallbacks{
		Stdout: func(_ string, chunk []byte) {
			_, _ = stdout.Write(chunk)
			events <- "stdout"
		},
		Stderr: func(_ string, chunk []byte) {
			_, _ = stderr.Write(chunk)
			events <- "stderr"
		},
	}
	type runResult struct {
		result sandbox.ExecutionResult
		err    error
	}
	type acceptResult struct {
		conn net.Conn
		err  error
	}
	accepted := make(chan acceptResult, 1)
	go func() {
		conn, err := listener.Accept()
		accepted <- acceptResult{conn: conn, err: err}
	}()
	done := make(chan runResult, 1)
	go func() {
		result, err := engine.RunWithOutputCallbacks(ctx, "live-session", sandbox.Profile{MaxOutputBytes: 128}, sandbox.Command{Argv: []string{"printf", "ignored"}}, callbacks)
		done <- runResult{result: result, err: err}
	}()

	var conn net.Conn
	select {
	case acceptedConn := <-accepted:
		if acceptedConn.err != nil {
			t.Fatalf("accept callback barrier: %v", acceptedConn.err)
		}
		conn = acceptedConn.conn
	case completed := <-done:
		t.Fatalf("RunWithOutputCallbacks() returned before barrier: %v", completed.err)
	case <-ctx.Done():
		t.Fatalf("waiting for callback barrier: %v", ctx.Err())
	}
	t.Cleanup(func() { _ = conn.Close() })

	seen := map[string]bool{}
	for !seen["stdout"] || !seen["stderr"] {
		select {
		case stream := <-events:
			seen[stream] = true
		case completed := <-done:
			t.Fatalf("RunWithOutputCallbacks() returned before barrier release: %v", completed.err)
		case <-ctx.Done():
			t.Fatalf("waiting for live output callbacks: %v", ctx.Err())
		}
	}
	select {
	case completed := <-done:
		t.Fatalf("RunWithOutputCallbacks() returned before barrier release: %v", completed.err)
	default:
	}
	if _, err := conn.Write([]byte{1}); err != nil {
		t.Fatalf("release callback barrier: %v", err)
	}
	var completed runResult
	select {
	case completed = <-done:
	case <-ctx.Done():
		t.Fatalf("waiting for RunWithOutputCallbacks(): %v", ctx.Err())
	}
	if completed.err != nil {
		t.Fatalf("RunWithOutputCallbacks() error = %v", completed.err)
	}
	if stdout.String() != completed.result.Stdout || stderr.String() != completed.result.Stderr {
		t.Fatalf("callbacks = stdout %q, stderr %q; result = stdout %q, stderr %q", stdout.String(), stderr.String(), completed.result.Stdout, completed.result.Stderr)
	}
	if !strings.Contains(stdout.String(), "first-output") || !strings.Contains(stderr.String(), "first-error") {
		t.Fatalf("callbacks missed output: stdout %q, stderr %q", stdout.String(), stderr.String())
	}
}

func TestRunWithOutputCallbacksRespectOutputLimit(t *testing.T) {
	installDockerStub(t)
	t.Setenv("SANDBOX_TEST_EXEC_OUTPUT", "bounded")
	engine := &SandboxEngine{workspaceDir: t.TempDir(), goCacheDir: testSharedGoCachePath, defaultImage: "test-image", containerName: "bounded-callback-test"}
	var stdout, stderr strings.Builder
	result, err := engine.RunWithOutputCallbacks(t.Context(), "bounded-session", sandbox.Profile{MaxOutputBytes: 5}, sandbox.Command{Argv: []string{"printf", "ignored"}}, sandbox.OutputCallbacks{
		Stdout: func(_ string, chunk []byte) { _, _ = stdout.Write(chunk) },
		Stderr: func(_ string, chunk []byte) { _, _ = stderr.Write(chunk) },
	})
	if err != nil {
		t.Fatalf("RunWithOutputCallbacks() error = %v", err)
	}
	if stdout.String() != "01234" || stderr.String() != "abcde" {
		t.Fatalf("callback output = stdout %q, stderr %q; want capped prefixes", stdout.String(), stderr.String())
	}
	if result.Stdout != stdout.String() || result.Stderr != stderr.String() || !result.Truncated {
		t.Fatalf("result = %+v, callbacks = stdout %q, stderr %q; want truncated capped output", result, stdout.String(), stderr.String())
	}
}

func TestAllowLocalFallbackDoesNotRunHostCommand(t *testing.T) {
	installDockerStub(t)
	t.Setenv("SANDBOX_FAIL_VERSION", "1")
	_, err := NewSandboxEngine(Config{WorkspaceDir: t.TempDir(), AllowLocalFallback: true, DisableCache: true})
	if err == nil {
		t.Fatal("NewSandboxEngine() succeeded despite unavailable Docker while fallback was enabled")
	}
}

func TestNewSandboxEngineFailsClosedWithoutVerifiedCacheQuota(t *testing.T) {
	logPath := installDockerStub(t)
	_, err := NewSandboxEngine(Config{WorkspaceDir: t.TempDir(), DisableCache: true})
	if !errors.Is(err, gocache.ErrQuotaBackendUnavailable) {
		t.Fatalf("NewSandboxEngine() error = %v, want unavailable cache quota", err)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(log), "run ") {
		t.Fatalf("Docker created a container without verified cache quota: %s", log)
	}
}

func TestExecAdvancedRemovesSessionContainerWhenGoCacheAccessVerificationFails(t *testing.T) {
	logPath := installDockerStub(t)
	t.Setenv("SANDBOX_FORCE_CREATE", "1")
	marker := filepath.Join(t.TempDir(), "verification-failed")
	t.Setenv("SANDBOX_GOCACHE_VERIFY_MARKER", marker)
	t.Setenv("SANDBOX_FAIL_GOCACHE_VERIFY", "1")
	engine := &SandboxEngine{workspaceDir: t.TempDir(), goCacheDir: testSharedGoCachePath, defaultImage: "test-image", containerName: "verify-advanced"}
	t.Cleanup(func() {
		if err := engine.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	})

	if _, err := engine.ExecAdvanced(t.Context(), ExecCommandReq{Command: "/bin/true"}); err == nil || !strings.Contains(err.Error(), "injected Go-cache access failure") {
		t.Fatalf("ExecAdvanced() error = %v, want Go-cache access verification failure", err)
	}
	session := engine.getSession("")
	if session.containerCreated || session.lease != nil || session.networkMode != "" {
		t.Fatalf("ExecAdvanced left container ownership active after cleanup: %+v", session)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(log)
	verifyAt := strings.Index(logText, "/bin/sh -c test -r /nexss-gocache")
	removeAt := strings.LastIndex(logText, "rm -f "+session.containerName)
	if verifyAt < 0 || removeAt <= verifyAt {
		t.Fatalf("cache verification failure was not followed by container removal: %s", logText)
	}
}

func TestExecAdvancedCleansUpWhenImageLacksGoCacheProbeShell(t *testing.T) {
	logPath := installDockerStub(t)
	t.Setenv("SANDBOX_FORCE_CREATE", "1")
	t.Setenv("SANDBOX_FAIL_GOCACHE_NO_SHELL", "1")
	engine := &SandboxEngine{workspaceDir: t.TempDir(), goCacheDir: testSharedGoCachePath, defaultImage: "test-image", containerName: "no-shell-advanced"}
	t.Cleanup(func() {
		if err := engine.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	})
	if _, err := engine.ExecAdvanced(t.Context(), ExecCommandReq{Command: "/bin/true"}); err == nil || !strings.Contains(err.Error(), "image must include /bin/sh with a working POSIX test builtin") {
		t.Fatalf("ExecAdvanced() error = %v, want actionable no-shell Go-cache probe failure", err)
	}
	session := engine.getSession("")
	if session.containerCreated || session.lease != nil {
		t.Fatalf("ExecAdvanced retained ownership after no-shell cleanup: %+v", session)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(log)
	verifyAt := strings.Index(logText, "/bin/sh -c test -r /nexss-gocache")
	removeAt := strings.LastIndex(logText, "rm -f "+session.containerName)
	if verifyAt < 0 || removeAt <= verifyAt {
		t.Fatalf("no-shell cache probe failure was not followed by container removal: %s", logText)
	}
}

func TestRunRetainsSessionOwnershipUntilGoCacheFailureCleanupCanRetry(t *testing.T) {
	logPath := installDockerStub(t)
	t.Setenv("SANDBOX_FORCE_CREATE", "1")
	marker := filepath.Join(t.TempDir(), "verification-failed")
	t.Setenv("SANDBOX_GOCACHE_VERIFY_MARKER", marker)
	t.Setenv("SANDBOX_FAIL_GOCACHE_VERIFY", "1")
	t.Setenv("SANDBOX_FAIL_RM_AFTER_GOCACHE_VERIFY", "1")
	engine := &SandboxEngine{workspaceDir: t.TempDir(), goCacheDir: testSharedGoCachePath, defaultImage: "test-image", containerName: "verify-run"}
	t.Cleanup(func() {
		if err := engine.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	})
	const sessionID = "verify-cleanup-retry"
	if _, err := engine.Run(t.Context(), sessionID, sandbox.Profile{}, sandbox.Command{Argv: []string{"true"}}); err == nil || !strings.Contains(err.Error(), "remove container after Go-cache access verification failure") {
		t.Fatalf("Run() error = %v, want verification and cleanup failure", err)
	}
	session := engine.getSession(sessionID)
	if !session.containerCreated || session.lease == nil {
		t.Fatalf("failed removal lost retryable container ownership: %+v", session)
	}
	if err := engine.CloseContext(t.Context()); err != nil {
		t.Fatalf("CloseContext retry: %v", err)
	}
	if session.containerCreated || session.lease != nil {
		t.Fatalf("successful retry did not reconcile container ownership: %+v", session)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(log), "rm -f "+session.containerName); got < 3 {
		t.Fatalf("container removal attempts = %d, want initial cleanup, failed verification cleanup, and retry: %s", got, log)
	}
}

func TestRunReturnsResourceUpdateFailure(t *testing.T) {
	logPath := installDockerStub(t)
	t.Setenv("SANDBOX_FAIL_UPDATE", "1")
	engine := &SandboxEngine{workspaceDir: t.TempDir(), goCacheDir: testSharedGoCachePath, defaultImage: "test-image", containerName: "engine-test"}
	_, err := engine.Run(t.Context(), "session", sandbox.Profile{}, sandbox.Command{Argv: []string{"true"}})
	if err == nil || !strings.Contains(err.Error(), "resource-update-failed") {
		t.Fatalf("Run() error = %v, want resource update failure", err)
	}
	log, readErr := os.ReadFile(logPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if strings.Contains(string(log), "exec ") {
		t.Fatalf("command executed despite failed resource update: %s", log)
	}
}

func TestRunReportsEnforcedResourceLimits(t *testing.T) {
	installDockerStub(t)
	engine := &SandboxEngine{workspaceDir: t.TempDir(), goCacheDir: testSharedGoCachePath, defaultImage: "test-image", containerName: "enforced-engine"}
	result, err := engine.Run(t.Context(), "session", sandbox.Profile{}, sandbox.Command{Argv: []string{"true"}})
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	want := sandbox.CgroupLimitStatus{CPU: true, Memory: true, PIDs: true}
	if result.CgroupLimits != want {
		t.Fatalf("CgroupLimits = %+v, want %+v", result.CgroupLimits, want)
	}
}

func TestRootlessDockerWithoutCgroupsSkipsResourceFlagsAndReportsUnenforced(t *testing.T) {
	logPath := installDockerStub(t)
	t.Setenv("SANDBOX_TEST_CGROUP_DRIVER", "none")
	t.Setenv("SANDBOX_TEST_CGROUP_SECURITY_OPTIONS", `["name=rootless"]`)
	engine := &SandboxEngine{workspaceDir: t.TempDir(), goCacheDir: testSharedGoCachePath, defaultImage: "test-image", containerName: "rootless-engine"}
	result, err := engine.Run(t.Context(), "", sandbox.Profile{}, sandbox.Command{Argv: []string{"true"}})
	if err != nil {
		t.Fatalf("Run() on rootless Docker without cgroups error = %v", err)
	}
	if result.CgroupLimits != (sandbox.CgroupLimitStatus{}) {
		t.Fatalf("CgroupLimits = %+v, want all limits reported unenforced", result.CgroupLimits)
	}
	inspect := engine.InspectContainer(t.Context())
	if inspect.CgroupLimits != (sandbox.CgroupLimitStatus{}) || !strings.Contains(inspect.Memory, "not enforced") || !strings.Contains(inspect.PIDs, "not enforced") {
		t.Fatalf("InspectContainer() should report unenforced resource limits: %+v", inspect)
	}
	if info := engine.Info(); !strings.Contains(info, "PIDs: 64 (not enforced)") {
		t.Fatalf("Info() should report unenforced PID limit: %q", info)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(log), "--memory") || strings.Contains(string(log), "--cpus") || strings.Contains(string(log), "--pids-limit") || strings.Contains(string(log), "update ") {
		t.Fatalf("rootless no-cgroup run passed or updated unsupported resource flags: %s", log)
	}
	if !strings.Contains(string(log), "exec ") {
		t.Fatalf("command did not execute after skipping unavailable resource limits: %s", log)
	}
}

func TestRootfulDockerWithoutCgroupsStillFailsWhenResourceUpdateFails(t *testing.T) {
	logPath := installDockerStub(t)
	t.Setenv("SANDBOX_TEST_CGROUP_DRIVER", "none")
	t.Setenv("SANDBOX_TEST_CGROUP_SECURITY_OPTIONS", `[]`)
	t.Setenv("SANDBOX_FAIL_UPDATE", "1")
	engine := &SandboxEngine{workspaceDir: t.TempDir(), goCacheDir: testSharedGoCachePath, defaultImage: "test-image", containerName: "rootful-engine"}
	if _, err := engine.Run(t.Context(), "session", sandbox.Profile{}, sandbox.Command{Argv: []string{"true"}}); err == nil || !strings.Contains(err.Error(), "resource-update-failed") {
		t.Fatalf("Run() error = %v, want resource update failure for a non-rootless daemon", err)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), "update ") || strings.Contains(string(log), "exec ") {
		t.Fatalf("expected failed resource update before command execution: %s", log)
	}
}

func TestDefaultSessionUsesBaseWorkspace(t *testing.T) {
	workspaceRoot := t.TempDir()
	engine := &SandboxEngine{workspaceDir: workspaceRoot, containerName: "engine-test"}

	if got := engine.getSession("").workspaceDir; got != workspaceRoot {
		t.Fatalf("default session workspace = %q, want base workspace %q", got, workspaceRoot)
	}
}

func TestCloseRemovesAllSessionContainersAndPreservesWorkspaces(t *testing.T) {
	logPath := installDockerStub(t)
	engine := &SandboxEngine{workspaceDir: t.TempDir(), containerName: "engine-test"}
	sessions := []*sandboxSession{engine.getSession(""), engine.getSession("alpha"), engine.getSession("beta")}
	for _, session := range sessions {
		session.containerCreated = true
		if err := os.MkdirAll(session.workspaceDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(session.workspaceDir, "marker.txt"), []byte(session.containerName), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := engine.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, session := range sessions {
		if !strings.Contains(string(log), "rm -f "+session.containerName) {
			t.Errorf("Close() did not remove container %q: %s", session.containerName, log)
		}
		got, err := os.ReadFile(filepath.Join(session.workspaceDir, "marker.txt"))
		if err != nil || string(got) != session.containerName {
			t.Errorf("Close() did not preserve workspace file for %q: contents=%q, error=%v", session.containerName, got, err)
		}
	}
}

func TestClosedEngineRejectsOperations(t *testing.T) {
	logPath := installDockerStub(t)
	engine := &SandboxEngine{workspaceDir: t.TempDir(), containerName: "closed-engine"}
	if err := engine.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := engine.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	if _, err := engine.Run(t.Context(), "", sandbox.Profile{}, sandbox.Command{Argv: []string{"true"}}); xerr.KindFrom(err) != xerr.KindShutdown {
		t.Fatalf("Run after Close error kind = %q, want %q (err %v)", xerr.KindFrom(err), xerr.KindShutdown, err)
	}
	if err := engine.WriteFile(t.Context(), "", sandbox.Profile{}, "marker.txt", []byte("no")); xerr.KindFrom(err) != xerr.KindShutdown {
		t.Fatalf("WriteFile after Close error kind = %q, want %q (err %v)", xerr.KindFrom(err), xerr.KindShutdown, err)
	}
	if err := engine.ConfigureSessionWorkspace("closed", t.TempDir()); xerr.KindFrom(err) != xerr.KindShutdown {
		t.Fatalf("ConfigureSessionWorkspace after Close error kind = %q, want %q (err %v)", xerr.KindFrom(err), xerr.KindShutdown, err)
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatalf("runtime was invoked after Close; stat err = %v", err)
	}
}

func TestBridgeNetworkRequiresOptInAndIsFixedPerSession(t *testing.T) {
	logPath := installDockerStub(t)
	t.Setenv("SANDBOX_FORCE_CREATE", "1")
	ctx := t.Context()

	withoutOptIn, err := newTestSandboxEngine(Config{WorkspaceDir: t.TempDir(), DefaultImage: "test-image", DisableCache: true})
	if err != nil {
		t.Fatalf("NewSandboxEngine without opt-in: %v", err)
	}
	if _, err := withoutOptIn.Run(ctx, "bridge-disabled", sandbox.Profile{NetworkMode: "bridge"}, sandbox.Command{Argv: []string{"true"}}); err == nil {
		t.Fatal("bridge profile succeeded without host opt-in")
	}
	if err := withoutOptIn.Close(); err != nil {
		t.Errorf("Close without opt-in: %v", err)
	}

	withOptIn, err := newTestSandboxEngine(Config{
		WorkspaceDir:       t.TempDir(),
		DefaultImage:       "test-image",
		DisableCache:       true,
		AllowBridgeNetwork: true,
	})
	if err != nil {
		t.Fatalf("NewSandboxEngine with opt-in: %v", err)
	}
	defer func() {
		if err := withOptIn.Close(); err != nil {
			t.Errorf("Close with opt-in: %v", err)
		}
	}()

	bridgeProfile := sandbox.Profile{NetworkMode: "bridge"}
	if _, err := withOptIn.Run(ctx, "bridge-enabled", bridgeProfile, sandbox.Command{Argv: []string{"true"}}); err != nil {
		t.Fatalf("bridge Run with opt-in: %v", err)
	}
	if _, err := withOptIn.Run(ctx, "bridge-enabled", sandbox.Profile{NetworkMode: "none"}, sandbox.Command{Argv: []string{"true"}}); err == nil {
		t.Fatal("session changed from bridge to none without recreation")
	}
	if err := withOptIn.Reset(ctx, "bridge-enabled"); err != nil {
		t.Fatalf("Reset bridge session: %v", err)
	}
	if _, err := withOptIn.Run(ctx, "bridge-enabled", sandbox.Profile{NetworkMode: "none"}, sandbox.Command{Argv: []string{"true"}}); err != nil {
		t.Fatalf("Run with none after Reset: %v", err)
	}

	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), "--network bridge") {
		t.Fatalf("runtime log lacks opted-in --network bridge: %s", log)
	}
}

func TestRunMapsWorkspaceExecutableToContainerWorkspace(t *testing.T) {
	logPath := installDockerStub(t)
	engine := &SandboxEngine{
		workspaceDir:  t.TempDir(),
		goCacheDir:    testSharedGoCachePath,
		defaultImage:  "test-image",
		containerName: "workspace-executable",
	}
	sessionID := "workspace-executable"
	workspaceDir := engine.getSession(sessionID).workspaceDir
	binary := filepath.Join(workspaceDir, "bin", "project-api")
	if err := os.MkdirAll(filepath.Dir(binary), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binary, []byte("executable fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(binary, 0o755); err != nil {
		t.Fatal(err)
	}

	_, err := engine.Run(t.Context(), sessionID, sandbox.Profile{}, sandbox.Command{
		Argv: []string{"./bin/project-api", "--health"},
	})
	if err != nil {
		t.Fatalf("Run workspace executable: %v", err)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), "/workspace/bin/project-api --health") {
		t.Fatalf("Docker did not run the workspace executable from its mounted path: %s", log)
	}
}

func TestExecAdvancedWorkspacePathAndLegacyContainerAbsolutePath(t *testing.T) {
	logPath := installDockerStub(t)
	engine := &SandboxEngine{
		workspaceDir:  t.TempDir(),
		goCacheDir:    testSharedGoCachePath,
		defaultImage:  "test-image",
		containerName: "advanced-executable",
	}
	binary := filepath.Join(engine.getSession("").workspaceDir, "bin", "worker-agent")
	if err := os.MkdirAll(filepath.Dir(binary), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binary, []byte("executable fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(binary, 0o755); err != nil {
		t.Fatal(err)
	}

	for _, request := range []ExecCommandReq{
		{Command: "./bin/worker-agent", Args: []string{"--version"}},
		{Command: "/bin/sh", Args: []string{"-c", "printf legacy"}},
	} {
		if _, err := engine.ExecAdvanced(t.Context(), request); err != nil {
			t.Fatalf("ExecAdvanced(%q): %v", request.Command, err)
		}
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range gopolicy.Environment() {
		if !strings.Contains(string(log), "-e "+env) {
			t.Errorf("ExecAdvanced did not receive fixed Go module setting %q: %s", env, log)
		}
	}
	for _, want := range []string{"/workspace/bin/worker-agent --version", "/bin/sh -c printf legacy"} {
		if !strings.Contains(string(log), want) {
			t.Errorf("Docker log does not contain %q: %s", want, log)
		}
	}

	before := string(log)
	if _, err := engine.ExecAdvanced(t.Context(), ExecCommandReq{Command: "/workspace/../tmp/escape"}); err == nil {
		t.Fatal("ExecAdvanced accepted an absolute path that references the workspace")
	}
	log, err = os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(log) != before {
		t.Fatalf("rejected workspace path reached Docker: before=%q after=%q", before, log)
	}
}

func TestExecAdvancedAppliesSafeDefaultResourceLimits(t *testing.T) {
	logPath := installDockerStub(t)
	engine := &SandboxEngine{workspaceDir: t.TempDir(), goCacheDir: testSharedGoCachePath, defaultImage: "test-image", containerName: "advanced-limits"}
	result, err := engine.ExecAdvanced(t.Context(), ExecCommandReq{Command: "/bin/true"})
	if err != nil {
		t.Fatalf("ExecAdvanced() error = %v", err)
	}
	want := sandbox.CgroupLimitStatus{CPU: true, Memory: true, PIDs: true}
	if result.CgroupLimits != want {
		t.Fatalf("ExecAdvanced CgroupLimits = %+v, want %+v", result.CgroupLimits, want)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(log)
	if !strings.Contains(logText, "update --memory 1024m --memory-swap 1024m --cpus 1 --pids-limit 64") {
		t.Fatalf("ExecAdvanced did not apply safe default limits: %s", logText)
	}
	if strings.Index(logText, "update --memory") > strings.Index(logText, "exec -e GOMODCACHE=/dev/null") {
		t.Fatalf("ExecAdvanced executed before its resource updates: %s", logText)
	}
}

func TestNamedFlowSessionLimitsAreInspectableAndAggregated(t *testing.T) {
	installDockerStub(t)
	engine := &SandboxEngine{workspaceDir: t.TempDir(), goCacheDir: testSharedGoCachePath, defaultImage: "test-image", containerName: "flow-limits"}
	engine.getSession("").containerCreated = true
	profile := sandbox.Profile{MemoryMB: 1536, CPUs: 2, PidsLimit: 96}
	result, err := engine.Run(t.Context(), "flow_builder", profile, sandbox.Command{Argv: []string{"true"}})
	if err != nil {
		t.Fatalf("Run(flow_builder) error = %v", err)
	}
	want := sandbox.CgroupLimitStatus{CPU: true, Memory: true, PIDs: true}
	if result.CgroupLimits != want {
		t.Fatalf("Flow session CgroupLimits = %+v, want %+v", result.CgroupLimits, want)
	}
	inspect := engine.InspectSession(t.Context(), "flow_builder")
	if inspect.Memory != "1536 MB" || inspect.CPUs != "2" || inspect.PIDs != "96" || inspect.CgroupLimits != want {
		t.Fatalf("InspectSession(flow_builder) = %+v, want requested values and enforced status", inspect)
	}
	if info := engine.Info(); !strings.Contains(info, "Memory: mixed across 2 sessions (not enforced in one or more sessions)") ||
		!strings.Contains(info, "CPUs: mixed across 2 sessions (not enforced in one or more sessions)") ||
		!strings.Contains(info, "PIDs: mixed across 2 sessions (not enforced in one or more sessions)") {
		t.Fatalf("Info() omitted the named profile or still-live unconfigured default session: %q", info)
	}
	defaultInspect := engine.InspectContainer(t.Context())
	if defaultInspect.Memory != "1024 MB (not enforced)" || defaultInspect.PIDs != "64 (not enforced)" {
		t.Fatalf("InspectContainer() default session values = %+v, want normal defaults and unenforced state", defaultInspect)
	}
}

func TestAggregateMixedProfilesStillReportsUnenforcedLimits(t *testing.T) {
	got := aggregateResourceValues([]resourceLimitValue{
		{value: "1024 MB", enforced: false},
		{value: "1536 MB", enforced: false},
	})
	want := "mixed across 2 sessions (not enforced in one or more sessions)"
	if got != want {
		t.Fatalf("aggregateResourceValues() = %q, want %q", got, want)
	}
}

func TestInspectSessionReportsUnknownWhenDockerTopFails(t *testing.T) {
	installDockerStub(t)
	t.Setenv("SANDBOX_FAIL_TOP", "1")
	engine := &SandboxEngine{workspaceDir: t.TempDir(), defaultImage: "test-image", containerName: "inspect-top-failure"}
	engine.getSession("active").containerCreated = true
	if got := engine.InspectSession(t.Context(), "active").Status; got != "Unknown" {
		t.Fatalf("InspectSession() status = %q after docker top failure, want Unknown", got)
	}
}

func TestResetClearsStoredLimitMetadataAndInspectionState(t *testing.T) {
	installDockerStub(t)
	engine := &SandboxEngine{workspaceDir: t.TempDir(), goCacheDir: testSharedGoCachePath, defaultImage: "test-image", containerName: "reset-limits"}
	defer func() {
		if err := engine.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	}()
	profile := sandbox.Profile{MemoryMB: 1536, CPUs: 2, PidsLimit: 96}
	if _, err := engine.Run(t.Context(), "flow_builder", profile, sandbox.Command{Argv: []string{"true"}}); err != nil {
		t.Fatalf("Run(flow_builder) error = %v", err)
	}
	if err := engine.Reset(t.Context(), "flow_builder"); err != nil {
		t.Fatalf("Reset(flow_builder) error = %v", err)
	}
	session := engine.getSession("flow_builder")
	if session.limitsConfigured || session.cgroupLimits != (sandbox.CgroupLimitStatus{}) || session.resourceMemoryMB != 0 || session.resourceCPUs != 0 || session.resourcePIDs != 0 {
		t.Fatalf("Reset left stale resource metadata on the session: %+v", session)
	}
	inspect := engine.InspectSession(t.Context(), "flow_builder")
	if inspect.Status != "Stopped" || inspect.Memory != "1024 MB (not enforced)" || inspect.PIDs != "64 (not enforced)" || inspect.CgroupLimits != (sandbox.CgroupLimitStatus{}) {
		t.Fatalf("InspectSession() after Reset = %+v, want stopped with default limits unenforced", inspect)
	}
}

func TestIndependentSessionsFailClosedWithoutVerifiedCacheQuota(t *testing.T) {
	engine := &SandboxEngine{
		workspaceDir:  t.TempDir(),
		defaultImage:  "test-image",
		containerName: "shared-cache-test",
		sessions:      make(map[string]*sandboxSession),
	}
	for _, sessionID := range []string{"alpha", "beta"} {
		session := engine.getSession(sessionID)
		session.mu.Lock()
		err := engine.ensureWorkspaceContainer(t.Context(), session, "none", "")
		session.mu.Unlock()
		if !errors.Is(err, gocache.ErrQuotaBackendUnavailable) {
			t.Fatalf("create %s session error = %v, want unavailable quota backend", sessionID, err)
		}
		if session.containerCreated || session.lease != nil {
			t.Errorf("session %s created a container or lease despite unavailable cache quota", sessionID)
		}
	}
}

func TestProfileImageSelectsContainerAndIsImmutable(t *testing.T) {
	logPath := installDockerStub(t)
	t.Setenv("SANDBOX_FORCE_CREATE", "1")
	engine, err := newTestSandboxEngine(Config{WorkspaceDir: t.TempDir(), DisableCache: true})
	if err != nil {
		t.Fatalf("NewSandboxEngine() error = %v", err)
	}
	defer func() {
		if err := engine.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	}()
	initial, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(initial), " run -d ") {
		t.Fatalf("engine eagerly created a container without an explicitly configured image: %s", initial)
	}
	profile := sandbox.Profile{
		Image: "node:22-alpine", AllowedExecutables: []string{"node"},
		MemoryMB: 256, CPUs: 0.5, PidsLimit: 32,
	}
	if _, err := engine.Run(t.Context(), "image-session", profile, sandbox.Command{Argv: []string{"node", "--version"}}); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	log := string(logData)
	if !strings.Contains(log, " node:22-alpine -f /dev/null") {
		t.Fatalf("container was not started from profile.Image: %s", log)
	}
	if strings.Contains(log, "golang:1.25-alpine") {
		t.Fatalf("fallback image was used for a profile-selected image: %s", log)
	}
	if _, err := engine.Run(t.Context(), "image-session", sandbox.Profile{Image: "golang:1.26-alpine", AllowedExecutables: []string{"node"}}, sandbox.Command{Argv: []string{"node", "--version"}}); err == nil || !strings.Contains(err.Error(), "session image is fixed") {
		t.Fatalf("image mutation error = %v", err)
	}
}

func TestMaxSessionsAndListSessions(t *testing.T) {
	installDockerStub(t)
	t.Setenv("SANDBOX_FORCE_CREATE", "1")
	engine, err := newTestSandboxEngine(Config{WorkspaceDir: t.TempDir(), DisableCache: true, MaxSessions: 2})
	if err != nil {
		t.Fatalf("NewSandboxEngine() error = %v", err)
	}
	defer func() { _ = engine.Close() }()
	profile := sandbox.Profile{Image: "node:22-alpine", AllowedExecutables: []string{"node"}}
	for _, id := range []string{"one", "two"} {
		if _, err := engine.Run(t.Context(), id, profile, sandbox.Command{Argv: []string{"node", "--version"}}); err != nil {
			t.Fatalf("Run(%s) error = %v", id, err)
		}
	}
	if _, err := engine.Run(t.Context(), "three", profile, sandbox.Command{Argv: []string{"node", "--version"}}); err == nil || !strings.Contains(err.Error(), "maximum active sandboxes (2)") {
		t.Fatalf("max sessions error = %v", err)
	}
	active := 0
	for _, info := range engine.ListSessions() {
		if info.Active {
			active++
			if info.Image != "node:22-alpine" {
				t.Fatalf("session image = %q", info.Image)
			}
		}
	}
	if active != 2 {
		t.Fatalf("active sessions = %d, want 2", active)
	}
	if err := engine.Reset(t.Context(), "one"); err != nil {
		t.Fatalf("Reset(one) error = %v", err)
	}
	if _, err := engine.Run(t.Context(), "three", profile, sandbox.Command{Argv: []string{"node", "--version"}}); err != nil {
		t.Fatalf("Run(three) after Reset error = %v", err)
	}
}

func TestExternalWorkspaceMountAndResetPreservesFiles(t *testing.T) {
	logPath := installDockerStub(t)
	t.Setenv("SANDBOX_FORCE_CREATE", "1")
	workspace := t.TempDir()
	marker := filepath.Join(workspace, "project.txt")
	if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	engine, err := newTestSandboxEngine(Config{WorkspaceDir: t.TempDir(), DisableCache: true})
	if err != nil {
		t.Fatalf("NewSandboxEngine() error = %v", err)
	}
	defer func() { _ = engine.Close() }()
	if err := engine.ConfigureSessionWorkspace("project", workspace); err != nil {
		t.Fatalf("ConfigureSessionWorkspace() error = %v", err)
	}
	canonicalWorkspace, err := sandbox.CanonicalHostWorkspaceRoot(workspace)
	if err != nil {
		t.Fatalf("CanonicalHostWorkspaceRoot() error = %v", err)
	}
	profile := sandbox.Profile{Image: "node:22-alpine", AllowedExecutables: []string{"node"}}
	if _, err := engine.Run(t.Context(), "project", profile, sandbox.Command{Argv: []string{"node", "--version"}}); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), canonicalWorkspace) {
		t.Fatalf("external workspace was not mounted: %s", log)
	}
	if err := engine.Reset(t.Context(), "project"); err != nil {
		t.Fatalf("Reset() error = %v", err)
	}
	if got, err := os.ReadFile(marker); err != nil || string(got) != "keep" {
		t.Fatalf("external workspace marker was not preserved: %v %q", err, got)
	}
}
