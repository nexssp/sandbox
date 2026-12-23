package podman

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexssp/kernel/xerr"

	"github.com/nexssp/sandbox"
	"github.com/nexssp/sandbox/internal/gocache"
	"github.com/nexssp/sandbox/internal/gopolicy"
)

const (
	podmanStubEnv          = "NEXSS_SANDBOX_TEST_PODMAN_STUB"
	callbackBarrierAddrEnv = "SANDBOX_TEST_EXEC_BARRIER_ADDR"
	testSharedGoCachePath  = "/tmp/nexss-sandbox-test-gocache"
)

func newTestSandboxEngine(cfg Config) (*SandboxEngine, error) {
	return newSandboxEngine(cfg, func(context.Context) (string, error) {
		return testSharedGoCachePath, nil
	})
}

func TestMain(m *testing.M) {
	if os.Getenv(podmanStubEnv) == "1" {
		os.Exit(runPodmanStub(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func runPodmanStub(args []string) int {
	if logPath := os.Getenv("SANDBOX_RUNTIME_LOG"); logPath != "" {
		log, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G703 -- Test log path is assigned from t.TempDir by installPodmanStub.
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
		if os.Getenv("SANDBOX_FAIL_INFO") == "1" {
			return 42
		}
		fmt.Fprintln(os.Stdout, os.Getenv("SANDBOX_TEST_PODMAN_INFO"))
	case "system":
		fmt.Print("[]")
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
		if controller := os.Getenv("SANDBOX_FAIL_UPDATE_CONTROLLER"); controller != "" {
			flag := map[string]string{"cpu": "--cpus", "memory": "--memory", "pids": "--pids-limit"}[controller]
			if slices.Contains(args, flag) {
				diagnostic := os.Getenv("SANDBOX_UPDATE_ERROR")
				if diagnostic == "" {
					diagnostic = "resource-update-failed"
				}
				fmt.Fprintln(os.Stderr, diagnostic)
				return 42
			}
		}
	case "exec":
		if os.Getenv("SANDBOX_FAIL_GOCACHE_NO_SHELL") == "1" && strings.Contains(strings.Join(args[1:], " "), gocache.ContainerPath) {
			fmt.Fprintln(os.Stderr, `OCI runtime exec failed: exec: "/bin/sh": stat /bin/sh: no such file or directory`)
			return 126
		}
		if os.Getenv("SANDBOX_FAIL_GOCACHE_VERIFY") == "1" && strings.Contains(strings.Join(args[1:], " "), gocache.ContainerPath) {
			if marker := os.Getenv("SANDBOX_GOCACHE_VERIFY_MARKER"); marker != "" {
				_ = os.WriteFile(marker, []byte("verification failed"), 0o600) // #nosec G703 -- Test marker path is assigned from t.TempDir by the parent test.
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
		case "legacy-large":
			const outputSize = (1 << 20) + 1
			fmt.Fprint(os.Stdout, strings.Repeat("o", outputSize))
			fmt.Fprint(os.Stderr, strings.Repeat("e", outputSize))
		default:
			fmt.Println("executed")
		}
	case "rm":
		if os.Getenv("SANDBOX_FAIL_RM_AFTER_GOCACHE_VERIFY") == "1" {
			if marker := os.Getenv("SANDBOX_GOCACHE_VERIFY_MARKER"); marker != "" {
				if _, err := os.Stat(marker); err == nil { // #nosec G703 -- Test marker path is assigned from t.TempDir by the parent test.
					if _, err := os.Stat(marker + ".rm-failed"); errors.Is(err, os.ErrNotExist) { // #nosec G703 -- Test marker path is assigned from t.TempDir by the parent test.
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

func installPodmanStub(t *testing.T) string {
	t.Helper()
	binDir := t.TempDir()
	logPath := filepath.Join(t.TempDir(), "podman.log")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	stubName := "podman"
	if runtime.GOOS == "windows" {
		stubName += ".exe"
	}
	if err := os.WriteFile(filepath.Join(binDir, stubName), binary, 0o700); err != nil { // #nosec G306,G703 -- Test runtime stub is a copy of the test binary under t.TempDir.
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv(podmanStubEnv, "1")
	t.Setenv("CONTAINER_HOST", "")
	t.Setenv("CONTAINER_CONNECTION", "")
	t.Setenv("SANDBOX_TEST_PODMAN_INFO", `{"host":{"cgroupVersion":"v2","security":{"rootless":false},"cgroupControllers":["cpu","memory","pids"]}}`)
	t.Setenv("SANDBOX_RUNTIME_LOG", logPath)
	t.Setenv("SANDBOX_FAIL_GOCACHE_VERIFY", "")
	t.Setenv("SANDBOX_GOCACHE_VERIFY_MARKER", "")
	t.Setenv("SANDBOX_FAIL_RM_AFTER_GOCACHE_VERIFY", "")
	t.Setenv("SANDBOX_FORCE_CREATE", "")
	return logPath
}

func TestSessionWorkspacesAndResetAreIsolated(t *testing.T) {
	logPath := installPodmanStub(t)
	ctx := t.Context()
	workspaceRoot := t.TempDir()
	engine, err := newTestSandboxEngine(Config{
		WorkspaceDir:       workspaceRoot,
		DefaultImage:       "test-image",
		AllowLocalFallback: true,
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
	if !strings.Contains(string(log), "exec -i") || !strings.Contains(string(log), alpha.containerName) {
		t.Fatalf("runtime log does not show alpha container execution: %s", log)
	}
	for _, env := range gopolicy.Environment() {
		if !strings.Contains(string(log), "-e "+env) {
			t.Errorf("Podman command did not receive fixed Go module setting %q: %s", env, log)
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
	logPath := installPodmanStub(t)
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
		t.Fatalf("Podman was invoked despite rejected environment overrides; stat error = %v", err)
	}
}

func TestRunWithOutputCallbacksStreamsLiveChunks(t *testing.T) {
	installPodmanStub(t)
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
	installPodmanStub(t)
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

func TestRunPreservesUnboundedOutputWithoutCallbacks(t *testing.T) {
	installPodmanStub(t)
	t.Setenv("SANDBOX_TEST_EXEC_OUTPUT", "legacy-large")
	engine := &SandboxEngine{workspaceDir: t.TempDir(), goCacheDir: testSharedGoCachePath, defaultImage: "test-image", containerName: "legacy-output-test"}
	result, err := engine.Run(t.Context(), "legacy-session", sandbox.Profile{MaxOutputBytes: 5}, sandbox.Command{Argv: []string{"printf", "ignored"}})
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	wantBytes := (1 << 20) + 1
	if len(result.Stdout) != wantBytes || strings.Trim(result.Stdout, "o") != "" {
		t.Fatalf("stdout length = %d, want %d uncapped bytes", len(result.Stdout), wantBytes)
	}
	if len(result.Stderr) != wantBytes || strings.Trim(result.Stderr, "e") != "" {
		t.Fatalf("stderr length = %d, want %d uncapped bytes", len(result.Stderr), wantBytes)
	}
	if result.Truncated {
		t.Fatal("Run() reported truncated output without opting into callbacks")
	}
}

func TestCreatedContainerIsLabeledAndClosePreservesWorkspace(t *testing.T) {
	logPath := installPodmanStub(t)
	t.Setenv("SANDBOX_FORCE_CREATE", "1")
	workspace := t.TempDir()
	marker := filepath.Join(workspace, "keep.txt")
	if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	engine, err := newTestSandboxEngine(Config{WorkspaceDir: workspace, DefaultImage: "image-with-entrypoint"})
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
	if !strings.Contains(string(log), "--entrypoint sleep image-with-entrypoint infinity") {
		t.Fatalf("constructor did not replace the image entrypoint with the inert workspace process: %s", log)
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

func TestAllowLocalFallbackDoesNotRunHostCommand(t *testing.T) {
	installPodmanStub(t)
	t.Setenv("SANDBOX_FAIL_VERSION", "1")
	_, err := NewSandboxEngine(Config{WorkspaceDir: t.TempDir(), AllowLocalFallback: true})
	if err == nil {
		t.Fatal("NewSandboxEngine() succeeded despite unavailable Podman while fallback was enabled")
	}
}

func TestNewSandboxEngineFailsClosedWithoutVerifiedCacheQuota(t *testing.T) {
	logPath := installPodmanStub(t)
	_, err := NewSandboxEngine(Config{WorkspaceDir: t.TempDir()})
	if !errors.Is(err, gocache.ErrQuotaBackendUnavailable) {
		t.Fatalf("NewSandboxEngine() error = %v, want unavailable cache quota", err)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(log), "run ") {
		t.Fatalf("Podman created a container without verified cache quota: %s", log)
	}
}

func TestRunRemovesPodmanSessionContainerWhenGoCacheAccessVerificationFails(t *testing.T) {
	logPath := installPodmanStub(t)
	t.Setenv("SANDBOX_FORCE_CREATE", "1")
	marker := filepath.Join(t.TempDir(), "verification-failed")
	t.Setenv("SANDBOX_GOCACHE_VERIFY_MARKER", marker)
	t.Setenv("SANDBOX_FAIL_GOCACHE_VERIFY", "1")
	engine := &SandboxEngine{workspaceDir: t.TempDir(), goCacheDir: testSharedGoCachePath, defaultImage: "test-image", containerName: "verify-podman"}
	t.Cleanup(func() {
		if err := engine.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	})
	const sessionID = "verify-podman-session"
	if _, err := engine.Run(t.Context(), sessionID, sandbox.Profile{}, sandbox.Command{Argv: []string{"true"}}); err == nil || !strings.Contains(err.Error(), "injected Go-cache access failure") {
		t.Fatalf("Run() error = %v, want Go-cache access verification failure", err)
	}
	session := engine.getSession(sessionID)
	if session.containerCreated || session.lease != nil || session.networkMode != "" {
		t.Fatalf("Podman Run left container ownership active after cleanup: %+v", session)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(log)
	verifyAt := strings.Index(logText, "/bin/sh -c test -r /nexss-gocache")
	removeAt := strings.LastIndex(logText, "rm -f "+session.containerName)
	if verifyAt < 0 || removeAt <= verifyAt {
		t.Fatalf("cache verification failure was not followed by Podman container removal: %s", logText)
	}
}

func TestRunCleansUpWhenImageLacksGoCacheProbeShell(t *testing.T) {
	logPath := installPodmanStub(t)
	t.Setenv("SANDBOX_FORCE_CREATE", "1")
	t.Setenv("SANDBOX_FAIL_GOCACHE_NO_SHELL", "1")
	engine := &SandboxEngine{workspaceDir: t.TempDir(), goCacheDir: testSharedGoCachePath, defaultImage: "test-image", containerName: "no-shell-podman"}
	t.Cleanup(func() {
		if err := engine.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	})
	const sessionID = "no-shell-podman-session"
	if _, err := engine.Run(t.Context(), sessionID, sandbox.Profile{}, sandbox.Command{Argv: []string{"true"}}); err == nil || !strings.Contains(err.Error(), "image must include /bin/sh with a working POSIX test builtin") {
		t.Fatalf("Run() error = %v, want actionable no-shell Go-cache probe failure", err)
	}
	session := engine.getSession(sessionID)
	if session.containerCreated || session.lease != nil {
		t.Fatalf("Podman Run retained ownership after no-shell cleanup: %+v", session)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(log)
	verifyAt := strings.Index(logText, "/bin/sh -c test -r /nexss-gocache")
	removeAt := strings.LastIndex(logText, "rm -f "+session.containerName)
	if verifyAt < 0 || removeAt <= verifyAt {
		t.Fatalf("no-shell cache probe failure was not followed by Podman container removal: %s", logText)
	}
}

func TestRunRetainsPodmanSessionOwnershipUntilGoCacheFailureCleanupCanRetry(t *testing.T) {
	logPath := installPodmanStub(t)
	t.Setenv("SANDBOX_FORCE_CREATE", "1")
	marker := filepath.Join(t.TempDir(), "verification-failed")
	t.Setenv("SANDBOX_GOCACHE_VERIFY_MARKER", marker)
	t.Setenv("SANDBOX_FAIL_GOCACHE_VERIFY", "1")
	t.Setenv("SANDBOX_FAIL_RM_AFTER_GOCACHE_VERIFY", "1")
	engine := &SandboxEngine{workspaceDir: t.TempDir(), goCacheDir: testSharedGoCachePath, defaultImage: "test-image", containerName: "verify-podman-retry"}
	t.Cleanup(func() {
		if err := engine.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	})
	const sessionID = "verify-podman-retry-session"
	if _, err := engine.Run(t.Context(), sessionID, sandbox.Profile{}, sandbox.Command{Argv: []string{"true"}}); err == nil || !strings.Contains(err.Error(), "remove container after Go-cache access verification failure") {
		t.Fatalf("Run() error = %v, want verification and cleanup failure", err)
	}
	session := engine.getSession(sessionID)
	if !session.containerCreated || session.lease == nil {
		t.Fatalf("failed Podman removal lost retryable container ownership: %+v", session)
	}
	if err := engine.CloseContext(t.Context()); err != nil {
		t.Fatalf("CloseContext retry: %v", err)
	}
	if session.containerCreated || session.lease != nil {
		t.Fatalf("successful Podman retry did not reconcile container ownership: %+v", session)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(log), "rm -f "+session.containerName); got < 3 {
		t.Fatalf("Podman container removal attempts = %d, want initial cleanup, failed verification cleanup, and retry: %s", got, log)
	}
}

func TestRunReturnsResourceUpdateFailure(t *testing.T) {
	logPath := installPodmanStub(t)
	t.Setenv("SANDBOX_FAIL_UPDATE", "1")
	engine := &SandboxEngine{workspaceDir: t.TempDir(), goCacheDir: testSharedGoCachePath, defaultImage: "test-image", containerName: "engine-test"}
	_, err := engine.Run(t.Context(), "session", sandbox.Profile{}, sandbox.Command{Argv: []string{"true"}})
	if err == nil || !strings.Contains(err.Error(), "update memory resource limit") || !strings.Contains(err.Error(), "resource-update-failed") {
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

func TestRunAttemptsLimitsOnTargetWithoutUsingClientCgroupInfo(t *testing.T) {
	logPath := installPodmanStub(t)
	t.Setenv("SANDBOX_TEST_PODMAN_INFO", `{"host":{"cgroupVersion":"v2","security":{"rootless":true},"cgroupControllers":[]}}`)
	t.Setenv("SANDBOX_FAIL_INFO", "1")
	engine := &SandboxEngine{workspaceDir: t.TempDir(), goCacheDir: testSharedGoCachePath, defaultImage: "test-image", containerName: "engine-test"}
	result, err := engine.Run(t.Context(), "flow_profile", sandbox.Profile{}, sandbox.Command{Argv: []string{"true"}})
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	want := sandbox.CgroupLimitStatus{CPU: true, Memory: true, PIDs: true}
	if result.CgroupLimits != want {
		t.Fatalf("CgroupLimits = %+v, want %+v", result.CgroupLimits, want)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(log), "info --format json") {
		t.Fatalf("resource enforcement relied on client-visible Podman info instead of target updates: %s", log)
	}
	for _, update := range []string{"update --memory 1024m", "update --cpus 1", "update --pids-limit 64"} {
		if !strings.Contains(string(log), update+" "+engine.getSession("flow_profile").containerName) {
			t.Errorf("Podman did not attempt target-container update %q: %s", update, log)
		}
	}
	if !strings.Contains(string(log), "exec -i") {
		t.Fatalf("command did not execute after successful target-container updates: %s", log)
	}
}

func TestRunSkipsOnlyTargetControllerReportedUnavailable(t *testing.T) {
	logPath := installPodmanStub(t)
	t.Setenv("SANDBOX_FAIL_UPDATE_CONTROLLER", "memory")
	t.Setenv("SANDBOX_UPDATE_ERROR", "Error: open /sys/fs/cgroup/user.slice/nexss/memory.max: no such file or directory")
	engine := &SandboxEngine{workspaceDir: t.TempDir(), goCacheDir: testSharedGoCachePath, defaultImage: "test-image", containerName: "engine-test"}
	result, err := engine.Run(t.Context(), "flow_profile", sandbox.Profile{}, sandbox.Command{Argv: []string{"true"}})
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	want := sandbox.CgroupLimitStatus{CPU: true, PIDs: true}
	if result.CgroupLimits != want {
		t.Fatalf("CgroupLimits = %+v, want %+v", result.CgroupLimits, want)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, update := range []string{"update --memory", "update --cpus", "update --pids-limit"} {
		if !strings.Contains(string(log), update) {
			t.Errorf("Podman did not attempt each requested controller (%q): %s", update, log)
		}
	}
	if !strings.Contains(string(log), "exec -i") {
		t.Fatalf("command did not execute after one explicitly unavailable controller: %s", log)
	}
}

func TestRunFailsClosedOnUnclassifiedControllerUpdateError(t *testing.T) {
	logPath := installPodmanStub(t)
	t.Setenv("SANDBOX_FAIL_UPDATE_CONTROLLER", "memory")
	t.Setenv("SANDBOX_UPDATE_ERROR", "permission denied")
	engine := &SandboxEngine{workspaceDir: t.TempDir(), goCacheDir: testSharedGoCachePath, defaultImage: "test-image", containerName: "engine-test"}
	if _, err := engine.Run(t.Context(), "session", sandbox.Profile{}, sandbox.Command{Argv: []string{"true"}}); err == nil || !strings.Contains(err.Error(), "update memory resource limit") || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("Run() error = %v, want unclassified update failure", err)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(log), "exec ") {
		t.Fatalf("command executed after an unclassified limit-update failure: %s", log)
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
	logPath := installPodmanStub(t)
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
	logPath := installPodmanStub(t)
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
	logPath := installPodmanStub(t)
	t.Setenv("SANDBOX_FORCE_CREATE", "1")
	ctx := t.Context()

	withoutOptIn, err := newTestSandboxEngine(Config{WorkspaceDir: t.TempDir(), DefaultImage: "test-image"})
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
	logPath := installPodmanStub(t)
	engine := &SandboxEngine{
		workspaceDir:  t.TempDir(),
		defaultImage:  "test-image",
		goCacheDir:    testSharedGoCachePath,
		containerName: "workspace-executable",
	}
	sessionID := "workspace-executable"
	workspaceDir := engine.getSession(sessionID).workspaceDir
	binary := filepath.Join(workspaceDir, "bin", "worker-agent")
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
		Argv: []string{"./bin/worker-agent", "--health"},
	})
	if err != nil {
		t.Fatalf("Run workspace executable: %v", err)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), "/workspace/bin/worker-agent --health") {
		t.Fatalf("Podman did not run the workspace executable from its mounted path: %s", log)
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
	logPath := installPodmanStub(t)
	t.Setenv("SANDBOX_FORCE_CREATE", "1")
	engine, err := newTestSandboxEngine(Config{WorkspaceDir: t.TempDir()})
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
	profile := sandbox.Profile{Image: "node:22-alpine", AllowedExecutables: []string{"node"}, MemoryMB: 256, CPUs: 0.5, PidsLimit: 32}
	if _, err := engine.Run(t.Context(), "image-session", profile, sandbox.Command{Argv: []string{"node", "--version"}}); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	log := string(logData)
	if !strings.Contains(log, " node:22-alpine infinity") {
		t.Fatalf("container was not started from profile.Image: %s", log)
	}
	if strings.Contains(log, "alpine:latest") {
		t.Fatalf("fallback image was used for a profile-selected image: %s", log)
	}
	if _, err := engine.Run(t.Context(), "image-session", sandbox.Profile{Image: "golang:1.26-alpine", AllowedExecutables: []string{"node"}}, sandbox.Command{Argv: []string{"node", "--version"}}); err == nil || !strings.Contains(err.Error(), "session image is fixed") {
		t.Fatalf("image mutation error = %v", err)
	}
}

func TestMaxSessionsAndListSessions(t *testing.T) {
	installPodmanStub(t)
	t.Setenv("SANDBOX_FORCE_CREATE", "1")
	engine, err := newTestSandboxEngine(Config{WorkspaceDir: t.TempDir(), MaxSessions: 2})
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
	logPath := installPodmanStub(t)
	t.Setenv("SANDBOX_FORCE_CREATE", "1")
	workspace := t.TempDir()
	marker := filepath.Join(workspace, "project.txt")
	if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	engine, err := newTestSandboxEngine(Config{WorkspaceDir: t.TempDir()})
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
