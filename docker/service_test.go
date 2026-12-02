package docker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexssp/sandbox"
)

func newManagedServiceTestEngine(t *testing.T) (engine *SandboxEngine, logPath string) {
	t.Helper()
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	logPath = filepath.Join(root, "docker.log")
	statePath := filepath.Join(root, "service-running")
	script := `#!/bin/sh
set -eu
command_name=$1
shift
{
  printf '%s' "$command_name"
  for argument do printf '\t%s' "$argument"; done
  printf '\n'
} >> "$DOCKER_LOG"
case "$command_name" in
  network)
    case "$1" in
      create) printf 'network-id\n' ;;
      rm)
        if [ "${DOCKER_FAIL_ONCE_TARGET:-}" = "network" ] && [ ! -f "${DOCKER_FAIL_ONCE_MARKER:-/nonexistent}" ]; then
          : > "$DOCKER_FAIL_ONCE_MARKER"
          printf 'injected network removal failure\n' >&2
          exit 42
        fi
        printf 'network-id\n'
        ;;
      *) printf 'unexpected network operation\n' >&2; exit 90 ;;
    esac
    ;;
  run)
    : > "$DOCKER_STATE"
    printf 'container-id\n'
    ;;
  inspect)
    if [ -f "$DOCKER_STATE" ]; then
      printf '%s\n' "${DOCKER_RUNNING:-true}"
    else
      printf 'false\n'
    fi
    ;;
  port)
    printf '%s\n' "${DOCKER_PORT_OUTPUT:-127.0.0.1:45678}"
    ;;
  rm)
    if [ "${DOCKER_FAIL_ONCE_TARGET:-}" = "container" ] && [ ! -f "${DOCKER_FAIL_ONCE_MARKER:-/nonexistent}" ]; then
      : > "$DOCKER_FAIL_ONCE_MARKER"
      printf 'injected container removal failure\n' >&2
      exit 42
    fi
    /bin/rm -f "$DOCKER_STATE"
    printf 'removed\n'
    ;;
  *)
    printf 'unexpected Docker command: %s\n' "$command_name" >&2
    exit 90
    ;;
esac
`
	dockerPath := filepath.Join(binDir, "docker")
	if err := os.WriteFile(dockerPath, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dockerPath, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("DOCKER_LOG", logPath)
	t.Setenv("DOCKER_STATE", statePath)
	t.Setenv("DOCKER_PORT_OUTPUT", "")
	t.Setenv("DOCKER_RUNNING", "")
	t.Setenv("DOCKER_FAIL_ONCE_TARGET", "")
	t.Setenv("DOCKER_FAIL_ONCE_MARKER", "")

	workspaceDir := filepath.Join(root, "workspace")
	engine = &SandboxEngine{
		workspaceDir:  workspaceDir,
		defaultImage:  "alpine:3.21",
		containerName: "test-sandbox-engine",
		services:      make(map[string]*managedService),
	}
	return engine, logPath
}

func managedServiceTestRequest(sessionID string) sandbox.ServiceStartRequest {
	profile := sandbox.Profile{
		Name: "preview-test", Image: "golang:1.27.4-alpine", NetworkMode: "none",
		Workspace: "/workspace", User: "1000:1000", ReadOnlyRootFS: true,
		MemoryMB: 512, CPUs: 1.5, PidsLimit: 64, MaxWallTime: time.Minute,
		MaxOutputBytes: 4096, MaxFileBytes: 1 << 20, MaxCommandArgs: 16, MaxCommandArgBytes: 4096,
		AllowedExecutables: []string{"go"}, AllowedEnvKeys: []string{"GOCACHE"},
	}
	profile.ApplyDefaults()
	return sandbox.ServiceStartRequest{
		SessionID: sessionID, Profile: profile,
		Command: sandbox.Command{Argv: []string{"go", "run", "."}, Dir: profile.Workspace, Env: []string{"GOCACHE=/tmp/gocache"}},
		Port:    8080,
	}
}

func TestManagedServiceEngineStartsInternalLoopbackServiceAndStopsIt(t *testing.T) {
	engine, logPath := newManagedServiceTestEngine(t)
	request := managedServiceTestRequest("service-test")
	info, err := engine.StartService(context.Background(), request)
	if err != nil {
		t.Fatalf("StartService: %v", err)
	}
	if info.ID == "" || info.Port != request.Port || info.HostPort != 45678 || !info.Running {
		t.Fatalf("StartService info = %+v", info)
	}

	calls := readManagedServiceDockerCalls(t, logPath)
	networkCall := managedServiceCall(calls, "network", "create")
	if networkCall == nil || !slices.Contains(networkCall, "--internal") || !slices.Contains(networkCall, "--driver") || managedServiceOption(networkCall, "--driver") != "bridge" {
		t.Fatalf("service network is not an internal bridge: %v", networkCall)
	}
	runCall := managedServiceCall(calls, "run")
	if runCall == nil {
		t.Fatalf("Docker run call missing: %v", calls)
	}
	if got := managedServiceOption(runCall, "--publish"); got != "127.0.0.1::8080/tcp" {
		t.Fatalf("service publish mapping = %q, want ephemeral loopback mapping", got)
	}
	networkName := managedServiceOption(runCall, "--network")
	if networkName == "" || networkName == "bridge" || !strings.HasPrefix(networkName, "nexss-sandbox-internal-") || networkName != networkCall[len(networkCall)-1] {
		t.Fatalf("service network = %q, want its dedicated internal bridge", networkName)
	}
	sessionWorkspace := engine.getSession(request.SessionID).workspaceDir
	if managedServiceOption(runCall, "--mount") != "type=bind,src="+sessionWorkspace+",dst=/workspace,readonly" {
		t.Fatalf("service workspace mount = %q", managedServiceOption(runCall, "--mount"))
	}
	for _, option := range []struct{ name, want string }{
		{name: "--memory", want: "512m"},
		{name: "--cpus", want: "1.5"},
		{name: "--pids-limit", want: "64"},
		{name: "--workdir", want: "/workspace"},
		{name: "--user", want: "1000:1000"},
		{name: "--tmpfs", want: "/tmp:rw,exec,nosuid,size=512m"},
	} {
		if got := managedServiceOption(runCall, option.name); got != option.want {
			t.Errorf("Docker %s = %q, want %q", option.name, got, option.want)
		}
	}
	if !slices.Contains(runCall, "--read-only") || !slices.Contains(runCall, "--security-opt") || !slices.Contains(runCall, "no-new-privileges") || !slices.Contains(runCall, "GOCACHE=/tmp/gocache") {
		t.Fatalf("service run omitted sandbox security settings: %v", runCall)
	}

	status, err := engine.ServiceStatus(context.Background(), info.ID)
	if err != nil || status != info {
		t.Fatalf("ServiceStatus = %+v, %v; want %+v", status, err, info)
	}
	if err := engine.StopService(context.Background(), info.ID); err != nil {
		t.Fatalf("StopService: %v", err)
	}
	if _, err := engine.ServiceStatus(context.Background(), info.ID); !errors.Is(err, sandbox.ErrUnknownService) {
		t.Fatalf("ServiceStatus after stop error = %v, want ErrUnknownService", err)
	}
	calls = readManagedServiceDockerCalls(t, logPath)
	if managedServiceCall(calls, "rm", "--force") == nil || managedServiceCall(calls, "network", "rm") == nil {
		t.Fatalf("StopService did not remove the container and network: %v", calls)
	}
}

func TestManagedServiceEngineRejectsUnsafeInputsBeforeDocker(t *testing.T) {
	engine, logPath := newManagedServiceTestEngine(t)
	request := managedServiceTestRequest("invalid-service")
	request.Port = 1023
	if _, err := engine.StartService(context.Background(), request); err == nil {
		t.Fatal("privileged service port was accepted")
	}
	request = managedServiceTestRequest("invalid-service")
	request.Command.Argv[0] = "sh"
	if _, err := engine.StartService(context.Background(), request); err == nil {
		t.Fatal("shell command was accepted")
	}
	request = managedServiceTestRequest("invalid-service")
	request.Profile.Workspace = "/workspace,dst=/host"
	request.Command.Dir = request.Profile.Workspace
	if _, err := engine.StartService(context.Background(), request); err == nil {
		t.Fatal("comma-injected mount destination was accepted")
	}
	if calls := readManagedServiceDockerCalls(t, logPath); len(calls) != 0 {
		t.Fatalf("invalid service requests reached Docker: %v", calls)
	}
}

func TestManagedServiceEngineCleansUpFailedStartup(t *testing.T) {
	for _, test := range []struct {
		name string
		port string
		run  string
		want string
	}{
		{name: "non-loopback-publish", port: "0.0.0.0:45678", run: "true", want: "not loopback-only"},
		{name: "exits-before-publish", port: "127.0.0.1:45678", run: "false", want: "exited before"},
	} {
		t.Run(test.name, func(t *testing.T) {
			engine, logPath := newManagedServiceTestEngine(t)
			t.Setenv("DOCKER_PORT_OUTPUT", test.port)
			t.Setenv("DOCKER_RUNNING", test.run)
			if _, err := engine.StartService(context.Background(), managedServiceTestRequest("failed-start")); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("StartService error = %v, want %q", err, test.want)
			}
			calls := readManagedServiceDockerCalls(t, logPath)
			if managedServiceCall(calls, "rm", "--force") == nil || managedServiceCall(calls, "network", "rm") == nil {
				t.Fatalf("failed start leaked a container or network: %v", calls)
			}
		})
	}
}

func TestManagedServiceEngineRetriesPartialFailedStartupCleanup(t *testing.T) {
	engine, logPath := newManagedServiceTestEngine(t)
	t.Setenv("DOCKER_PORT_OUTPUT", "0.0.0.0:45678")
	t.Setenv("DOCKER_RUNNING", "true")
	t.Setenv("DOCKER_FAIL_ONCE_TARGET", "container")
	t.Setenv("DOCKER_FAIL_ONCE_MARKER", filepath.Join(t.TempDir(), "failed-once"))
	if _, err := engine.StartService(context.Background(), managedServiceTestRequest("failed-start-retry")); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("StartService error = %v, want failed-start cleanup error", err)
	}

	engine.serviceMu.Lock()
	serviceCount := len(engine.services)
	var serviceID string
	for id := range engine.services {
		serviceID = id
	}
	engine.serviceMu.Unlock()
	if serviceCount != 1 || serviceID == "" {
		t.Fatalf("tracked services after failed cleanup = %d, ID %q; want one retryable service", serviceCount, serviceID)
	}
	if err := engine.StopService(context.Background(), serviceID); err != nil {
		t.Fatalf("retry failed-start cleanup: %v", err)
	}
	calls := readManagedServiceDockerCalls(t, logPath)
	if got := managedServiceCallCount(calls, "rm", "--force"); got != 2 {
		t.Errorf("container cleanup calls = %d, want 2: %v", got, calls)
	}
	if got := managedServiceCallCount(calls, "network", "rm"); got != 1 {
		t.Errorf("network cleanup calls = %d, want 1: %v", got, calls)
	}
}

func TestManagedServiceEngineSupportsMultipleSessions(t *testing.T) {
	engine, _ := newManagedServiceTestEngine(t)
	first, err := engine.StartService(context.Background(), managedServiceTestRequest("first-session"))
	if err != nil {
		t.Fatalf("StartService first session: %v", err)
	}
	second, err := engine.StartService(context.Background(), managedServiceTestRequest("second-session"))
	if err != nil {
		t.Fatalf("StartService second session: %v", err)
	}
	if first.ID == second.ID {
		t.Fatalf("service IDs are not unique: %q", first.ID)
	}
	if err := engine.StopService(context.Background(), first.ID); err != nil {
		t.Fatalf("StopService first session: %v", err)
	}
	if err := engine.StopService(context.Background(), second.ID); err != nil {
		t.Fatalf("StopService second session: %v", err)
	}
}

func TestManagedServiceEngineResetStopsServiceAndRemovesWorkspace(t *testing.T) {
	engine, logPath := newManagedServiceTestEngine(t)
	request := managedServiceTestRequest("reset-service")
	info, err := engine.StartService(context.Background(), request)
	if err != nil {
		t.Fatalf("StartService: %v", err)
	}
	workspace := engine.getSession(request.SessionID).workspaceDir
	if err := os.WriteFile(filepath.Join(workspace, "marker.txt"), []byte("data"), 0o600); err != nil {
		t.Fatalf("write session marker: %v", err)
	}
	if err := engine.Reset(context.Background(), request.SessionID); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if _, err := os.Stat(workspace); !os.IsNotExist(err) {
		t.Fatalf("session workspace still exists after Reset (stat err %v)", err)
	}
	if _, err := engine.ServiceStatus(context.Background(), info.ID); err == nil {
		t.Fatal("service remains registered after Reset")
	}
	calls := readManagedServiceDockerCalls(t, logPath)
	if managedServiceCall(calls, "rm", "--force") == nil || managedServiceCall(calls, "network", "rm") == nil {
		t.Fatalf("Reset did not clean up the service container and network: %v", calls)
	}
}

func TestManagedServiceEngineRetriesPartialCleanup(t *testing.T) {
	for _, target := range []string{"container", "network"} {
		t.Run(target, func(t *testing.T) {
			engine, logPath := newManagedServiceTestEngine(t)
			info, err := engine.StartService(context.Background(), managedServiceTestRequest("cleanup-retry"))
			if err != nil {
				t.Fatalf("StartService: %v", err)
			}
			t.Setenv("DOCKER_FAIL_ONCE_TARGET", target)
			t.Setenv("DOCKER_FAIL_ONCE_MARKER", filepath.Join(t.TempDir(), "failed-once"))
			if err := engine.StopService(context.Background(), info.ID); err == nil || !strings.Contains(err.Error(), "injected") {
				t.Fatalf("first StopService error = %v, want injected cleanup failure", err)
			}
			if err := engine.StopService(context.Background(), info.ID); err != nil {
				t.Fatalf("retry StopService: %v", err)
			}
			calls := readManagedServiceDockerCalls(t, logPath)
			wantContainerRemovals, wantNetworkRemovals := 1, 2
			if target == "container" {
				wantContainerRemovals, wantNetworkRemovals = 2, 1
			}
			if got := managedServiceCallCount(calls, "rm", "--force"); got != wantContainerRemovals {
				t.Errorf("container removal calls = %d, want %d: %v", got, wantContainerRemovals, calls)
			}
			if got := managedServiceCallCount(calls, "network", "rm"); got != wantNetworkRemovals {
				t.Errorf("network removal calls = %d, want %d: %v", got, wantNetworkRemovals, calls)
			}
			if _, err := engine.ServiceStatus(context.Background(), info.ID); !errors.Is(err, sandbox.ErrUnknownService) {
				t.Fatalf("ServiceStatus after successful retry error = %v, want ErrUnknownService", err)
			}
		})
	}
}

func TestManagedServiceEngineCloseStopsServiceAndIsIdempotent(t *testing.T) {
	engine, logPath := newManagedServiceTestEngine(t)
	info, err := engine.StartService(context.Background(), managedServiceTestRequest("close-service"))
	if err != nil {
		t.Fatalf("StartService: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := engine.CloseContext(ctx); err != nil {
		t.Fatalf("CloseContext: %v", err)
	}
	calls := readManagedServiceDockerCalls(t, logPath)
	if managedServiceCall(calls, "rm", "--force") == nil || managedServiceCall(calls, "network", "rm") == nil {
		t.Fatalf("CloseContext did not clean up the service container and network: %v", calls)
	}
	callCount := len(calls)
	if err := engine.CloseContext(ctx); err != nil {
		t.Fatalf("second CloseContext: %v", err)
	}
	if got := len(readManagedServiceDockerCalls(t, logPath)); got != callCount {
		t.Fatalf("second CloseContext repeated Docker cleanup: calls %d -> %d", callCount, got)
	}
	if _, err := engine.ServiceStatus(context.Background(), info.ID); err == nil {
		t.Fatal("closed engine still serves the preview status")
	}
}

func readManagedServiceDockerCalls(t *testing.T, path string) [][]string {
	t.Helper()
	contents, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var calls [][]string
	for line := range strings.SplitSeq(strings.TrimSpace(string(contents)), "\n") {
		if line != "" {
			calls = append(calls, strings.Split(line, "\t"))
		}
	}
	return calls
}

func managedServiceCall(calls [][]string, prefix ...string) []string {
	for _, call := range calls {
		if len(call) < len(prefix) {
			continue
		}
		matches := true
		for index := range prefix {
			if call[index] != prefix[index] {
				matches = false
				break
			}
		}
		if matches {
			return call
		}
	}
	return nil
}

func managedServiceCallCount(calls [][]string, prefix ...string) int {
	count := 0
	for _, call := range calls {
		if len(call) < len(prefix) {
			continue
		}
		matches := true
		for index := range prefix {
			if call[index] != prefix[index] {
				matches = false
				break
			}
		}
		if matches {
			count++
		}
	}
	return count
}

func managedServiceOption(args []string, option string) string {
	for index := 0; index+1 < len(args); index++ {
		if args[index] == option {
			return args[index+1]
		}
	}
	return ""
}
