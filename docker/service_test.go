package docker

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexssp/kernel/xerr"

	"github.com/nexssp/sandbox"
	"github.com/nexssp/sandbox/internal/gocache"
	"github.com/nexssp/sandbox/internal/gopolicy"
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
	      inspect) printf '%s\n' "$DOCKER_NETWORK_LABELS" ;;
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
		  exec)
		    if [ "${DOCKER_FAIL_GOCACHE_NO_SHELL:-}" = "1" ]; then
		      for argument do
		        case "$argument" in
		          *"/nexss-gocache"*)
		            printf 'OCI runtime exec failed: exec: "/bin/sh": stat /bin/sh: no such file or directory\n' >&2
		            exit 126
		            ;;
		        esac
		      done
		    fi
		    if [ "${DOCKER_FAIL_GOCACHE_VERIFY:-}" = "1" ]; then
		      for argument do
		        case "$argument" in
		          *"/nexss-gocache"*)
		          printf 'injected Go-cache access failure\n' >&2
		          exit 42
		          ;;
		        esac
		      done
		    fi
		    printf 'exec-ok\n'
		    ;;
		  inspect)
	    if [ "$1" = "--format={{.State.Running}}" ]; then
	      if [ -f "$DOCKER_STATE" ]; then
	        printf '%s\n' "${DOCKER_RUNNING:-true}"
	      else
	        printf 'false\n'
	      fi
	    elif [ "$1" = "--format={{json .Config.Labels}}" ]; then
	      printf '%s\n' "$DOCKER_CONTAINER_LABELS"
	    else
	      printf '%s\n' "${DOCKER_SERVICE_IP:-10.0.0.2}"
	    fi
	    ;;
	  info)
	    printf '%s\n' "${DOCKER_INFO:-linux|Test Linux|[\"name=seccomp,profile=builtin\"]}"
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
	t.Setenv("DOCKER_HOST", "unix:///var/run/docker.sock")
	t.Setenv("DOCKER_CONTEXT", "")
	t.Setenv("DOCKER_SERVICE_IP", "")
	t.Setenv("DOCKER_INFO", "")
	t.Setenv("DOCKER_RUNNING", "")
	t.Setenv("DOCKER_FAIL_ONCE_TARGET", "")
	t.Setenv("DOCKER_FAIL_ONCE_MARKER", "")
	t.Setenv("DOCKER_FAIL_GOCACHE_VERIFY", "")
	t.Setenv("DOCKER_FAIL_GOCACHE_NO_SHELL", "")
	t.Setenv("DOCKER_CONTAINER_LABELS", "{}")
	t.Setenv("DOCKER_NETWORK_LABELS", "{}")

	workspaceDir := filepath.Join(root, "workspace")
	engine = &SandboxEngine{
		workspaceDir:  workspaceDir,
		goCacheDir:    testSharedGoCachePath,
		defaultImage:  "alpine:3.21",
		containerName: "test-sandbox-engine",
		serviceHostOS: "linux",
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
		AllowedExecutables: []string{"go"},
	}
	profile.ApplyDefaults()
	return sandbox.ServiceStartRequest{
		SessionID: sessionID, Profile: profile,
		Command: sandbox.Command{Argv: []string{"go", "run", "."}, Dir: profile.Workspace},
		Port:    8080,
	}
}

func TestManagedServiceEngineStartsInternalLoopbackServiceAndStopsIt(t *testing.T) {
	engine, logPath := newManagedServiceTestEngine(t)
	request := managedServiceTestRequest("service-test")
	info, err := engine.StartService(t.Context(), request)
	if err != nil {
		t.Fatalf("StartService: %v", err)
	}
	if info.ID == "" || info.Port != request.Port || info.HostPort < 1 || info.HostPort > 65535 || !info.Running {
		t.Fatalf("StartService info = %+v", info)
	}
	service := engine.services[info.ID]
	if service == nil || service.proxy == nil || info.HostPort != service.proxy.hostPort || !strings.HasPrefix(service.proxy.listener.Addr().String(), "127.0.0.1:") {
		t.Fatalf("service proxy = %+v, host port %d", service, info.HostPort)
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
	if slices.Contains(runCall, "--publish") {
		t.Fatalf("internal-network service must not request Docker port publishing: %v", runCall)
	}
	networkName := managedServiceOption(runCall, "--network")
	if networkName == "" || networkName == "bridge" || !strings.HasPrefix(networkName, "nexss-sandbox-internal-") || networkName != networkCall[len(networkCall)-1] {
		t.Fatalf("service network = %q, want its dedicated internal bridge", networkName)
	}
	sessionWorkspace := engine.getSession(request.SessionID).workspaceDir
	cachePath := engine.goCacheDir
	if !slices.Contains(runCall, "type=bind,src="+cachePath+",dst="+gocache.ContainerPath) {
		t.Fatalf("service Go-cache mount missing shared Sandbox path %q: %v", cachePath, runCall)
	}
	if !slices.Contains(runCall, "type=bind,src="+sessionWorkspace+",dst=/workspace,readonly") {
		t.Fatalf("service workspace mount missing: %v", runCall)
	}
	if !slices.Contains(runCall, "GOCACHE="+gocache.ContainerPath) {
		t.Fatalf("service did not use fixed container GOCACHE: %v", runCall)
	}
	for _, env := range gopolicy.Environment() {
		if !slices.Contains(runCall, env) {
			t.Errorf("service did not use fixed Go module environment %q: %v", env, runCall)
		}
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
	if !slices.Contains(runCall, "--read-only") || !slices.Contains(runCall, "--security-opt") || !slices.Contains(runCall, "no-new-privileges") {
		t.Fatalf("service run omitted sandbox security settings: %v", runCall)
	}

	status, err := engine.ServiceStatus(t.Context(), info.ID)
	if err != nil || status != info {
		t.Fatalf("ServiceStatus = %+v, %v; want %+v", status, err, info)
	}
	if err := engine.StopService(t.Context(), info.ID); err != nil {
		t.Fatalf("StopService: %v", err)
	}
	if _, err := engine.ServiceStatus(t.Context(), info.ID); !errors.Is(err, sandbox.ErrUnknownService) {
		t.Fatalf("ServiceStatus after stop error = %v, want ErrUnknownService", err)
	}
	calls = readManagedServiceDockerCalls(t, logPath)
	if managedServiceCall(calls, "rm", "--force") == nil || managedServiceCall(calls, "network", "rm") == nil {
		t.Fatalf("StopService did not remove the container and network: %v", calls)
	}
}

func TestManagedServiceCanBeStoppedAfterEngineRestart(t *testing.T) {
	engine, logPath := newManagedServiceTestEngine(t)
	const id = "0123456789abcdef0123456789abcdef"
	labels := recoveredServiceLabels(engine.workspaceDir, id)
	t.Setenv("DOCKER_CONTAINER_LABELS", labels)
	t.Setenv("DOCKER_NETWORK_LABELS", labels)
	if err := engine.StopService(t.Context(), id); err != nil {
		t.Fatalf("StopService after engine restart: %v", err)
	}
	calls := readManagedServiceDockerCalls(t, logPath)
	if managedServiceCall(calls, "rm", "--force") == nil || managedServiceCall(calls, "network", "rm") == nil {
		t.Fatalf("recovered StopService did not remove owned resources: %v", calls)
	}
	if len(engine.services) != 0 {
		t.Fatalf("service map after recovered stop = %+v, want empty", engine.services)
	}
}

func TestManagedServiceRecoveryRefusesMismatchedResourceLabels(t *testing.T) {
	engine, logPath := newManagedServiceTestEngine(t)
	const id = "0123456789abcdef0123456789abcdef"
	labels := recoveredServiceLabels(engine.workspaceDir, "ffffffffffffffffffffffffffffffff")
	t.Setenv("DOCKER_CONTAINER_LABELS", labels)
	t.Setenv("DOCKER_NETWORK_LABELS", labels)
	if err := engine.StopService(t.Context(), id); err == nil {
		t.Fatal("StopService removed resources with mismatched service ownership labels")
	}
	if calls := readManagedServiceDockerCalls(t, logPath); managedServiceCall(calls, "rm", "--force") != nil || managedServiceCall(calls, "network", "rm") != nil {
		t.Fatalf("recovery attempted removal before validating ownership: %v", calls)
	}
	if len(engine.services) != 0 {
		t.Fatalf("mismatched service was retained in manager map: %+v", engine.services)
	}
}

func recoveredServiceLabels(workspace, id string) string {
	return `{"` + serviceOwnerLabel + `":"` + serviceOwnerID(workspace) + `","` + serviceIDLabel + `":"` + id + `","` + serviceWorkspaceLabel + `":"` + serviceWorkspaceID(workspace) + `"}`
}

func TestManagedServiceRejectsManagedGoEnvironmentOverrides(t *testing.T) {
	engine, logPath := newManagedServiceTestEngine(t)
	overrides := []string{"GOCACHE=/tmp/private-cache"}
	for _, env := range gopolicy.Environment() {
		key, _, _ := strings.Cut(env, "=")
		overrides = append(overrides, key+"=caller-value")
	}
	for _, env := range overrides {
		request := managedServiceTestRequest("service-managed-env-override")
		request.Command.Env = []string{env}
		if _, err := engine.StartService(t.Context(), request); xerr.KindFrom(err) != xerr.KindForbidden || !strings.Contains(err.Error(), "is Sandbox-managed") {
			t.Fatalf("StartService with %q error = %v, want managed-environment rejection", env, err)
		}
	}
	if calls := readManagedServiceDockerCalls(t, logPath); len(calls) != 0 {
		t.Fatalf("Docker was invoked despite rejected managed environment override: %v", calls)
	}
}

func TestManagedServiceContainerFailsClosedWithoutVerifiedCacheQuota(t *testing.T) {
	engine, logPath := newManagedServiceTestEngine(t)
	engine.goCacheDir = ""
	request := managedServiceTestRequest("service-cache-quota")
	service := &managedService{containerName: "service-cache-quota"}
	err := engine.createServiceContainer(t.Context(), service, filepath.Join(engine.workspaceDir, "session"), request.Profile, request.Command)
	if !errors.Is(err, gocache.ErrQuotaBackendUnavailable) {
		t.Fatalf("createServiceContainer error = %v, want unavailable quota backend", err)
	}
	if calls := readManagedServiceDockerCalls(t, logPath); len(calls) != 0 {
		t.Fatalf("Docker was invoked without verified cache quota: %v", calls)
	}
}

func TestManagedServiceRunsWorkspaceExecutableFromSessionWorkspace(t *testing.T) {
	engine, logPath := newManagedServiceTestEngine(t)
	defer engine.Close()
	request := managedServiceTestRequest("workspace-executable")
	request.Command = sandbox.Command{
		Argv: []string{"./bin/project-api", "--listen", "8080"},
		Dir:  request.Profile.Workspace,
	}
	binary := filepath.Join(engine.getSession(request.SessionID).workspaceDir, "bin", "project-api")
	if err := os.MkdirAll(filepath.Dir(binary), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binary, []byte("generated binary fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(binary, 0o755); err != nil {
		t.Fatal(err)
	}

	info, err := engine.StartService(t.Context(), request)
	if err != nil {
		t.Fatalf("StartService with workspace executable: %v", err)
	}
	defer engine.StopService(t.Context(), info.ID)
	runCall := managedServiceCall(readManagedServiceDockerCalls(t, logPath), "run")
	imageIndex := slices.Index(runCall, request.Profile.Image)
	if imageIndex < 0 || imageIndex+1 >= len(runCall) || runCall[imageIndex+1] != "/workspace/bin/project-api" {
		t.Fatalf("Docker service command did not map to the mounted workspace: %v", runCall)
	}
}

func TestManagedServiceRejectsWorkspaceExecutableSymlinkEscapeBeforeContainerStart(t *testing.T) {
	engine, logPath := newManagedServiceTestEngine(t)
	request := managedServiceTestRequest("workspace-escape")
	workspace := engine.getSession(request.SessionID).workspaceDir
	if err := os.MkdirAll(filepath.Join(workspace, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside-app")
	if err := os.WriteFile(outside, []byte("outside executable fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(workspace, "bin", "escape")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	request.Command = sandbox.Command{
		Argv: []string{"./bin/escape"},
		Dir:  request.Profile.Workspace,
	}
	if _, err := engine.StartService(t.Context(), request); err == nil {
		t.Fatal("service started with an executable symlink escaping its workspace")
	}
	calls := readManagedServiceDockerCalls(t, logPath)
	if managedServiceCall(calls, "network", "create") != nil || managedServiceCall(calls, "run") != nil {
		t.Fatalf("service escape reached container/network creation: %v", calls)
	}
}

func TestManagedServiceEngineRejectsUnsupportedDockerTargets(t *testing.T) {
	tests := []struct {
		name       string
		host       string
		info       string
		want       string
		wantDocker int
	}{
		{name: "remote endpoint", host: "tcp://remote.example:2376", want: "require a local Docker daemon"},
		{name: "rootless daemon", host: "unix:///var/run/docker.sock", info: `linux|Ubuntu|["name=rootless"]`, want: "rootless Docker", wantDocker: 1},
		{name: "Docker Desktop", host: "unix:///var/run/docker.sock", info: `linux|Docker Desktop|[]`, want: "Docker Desktop", wantDocker: 1},
		{name: "non-Linux daemon", host: "unix:///var/run/docker.sock", info: `windows|Windows Server|[]`, want: "Linux Docker daemon", wantDocker: 1},
		{name: "incomplete metadata", host: "unix:///var/run/docker.sock", info: `linux|Ubuntu`, want: "incomplete service-proxy compatibility information", wantDocker: 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			engine, logPath := newManagedServiceTestEngine(t)
			t.Setenv("DOCKER_HOST", test.host)
			t.Setenv("DOCKER_INFO", test.info)
			if _, err := engine.StartService(t.Context(), managedServiceTestRequest("unsupported-runtime")); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("StartService error = %v, want %q", err, test.want)
			}
			if got := len(readManagedServiceDockerCalls(t, logPath)); got != test.wantDocker {
				t.Fatalf("Docker calls = %d, want %d", got, test.wantDocker)
			}
		})
	}
}

func TestServiceProxyRuntimeRejectsNonLinuxHost(t *testing.T) {
	_, logPath := newManagedServiceTestEngine(t)
	if err := validateServiceProxyRuntime(t.Context(), "darwin"); err == nil || !strings.Contains(err.Error(), "host OS") {
		t.Fatalf("compatibility check error = %v, want non-Linux host rejection", err)
	}
	if got := len(readManagedServiceDockerCalls(t, logPath)); got != 0 {
		t.Fatalf("non-Linux host reached Docker %d times, want 0", got)
	}
}

func TestManagedServiceEngineRejectsUnsafeInputsBeforeDocker(t *testing.T) {
	engine, logPath := newManagedServiceTestEngine(t)
	request := managedServiceTestRequest("invalid-service")
	request.Port = 1023
	if _, err := engine.StartService(t.Context(), request); err == nil {
		t.Fatal("privileged service port was accepted")
	}
	request = managedServiceTestRequest("invalid-service")
	request.Command.Argv[0] = "sh"
	if _, err := engine.StartService(t.Context(), request); err == nil {
		t.Fatal("shell command was accepted")
	}
	request = managedServiceTestRequest("invalid-service")
	request.Profile.Workspace = "/workspace,dst=/host"
	request.Command.Dir = request.Profile.Workspace
	if _, err := engine.StartService(t.Context(), request); err == nil {
		t.Fatal("comma-injected mount destination was accepted")
	}
	if calls := readManagedServiceDockerCalls(t, logPath); len(calls) != 0 {
		t.Fatalf("invalid service requests reached Docker: %v", calls)
	}
}

func TestManagedServiceEngineCleansUpFailedStartup(t *testing.T) {
	for _, test := range []struct {
		name    string
		ip      string
		running string
		want    string
	}{
		{name: "invalid-container-ip", ip: "not-an-ip", running: "true", want: "invalid private service container IP"},
		{name: "public-container-ip", ip: "203.0.113.2", running: "true", want: "invalid private service container IP"},
		{name: "exits-before-proxy", ip: "10.0.0.2", running: "false", want: "exited before"},
	} {
		t.Run(test.name, func(t *testing.T) {
			engine, logPath := newManagedServiceTestEngine(t)
			t.Setenv("DOCKER_SERVICE_IP", test.ip)
			t.Setenv("DOCKER_RUNNING", test.running)
			if _, err := engine.StartService(t.Context(), managedServiceTestRequest("failed-start")); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("StartService error = %v, want %q", err, test.want)
			}
			calls := readManagedServiceDockerCalls(t, logPath)
			if managedServiceCall(calls, "rm", "--force") == nil || managedServiceCall(calls, "network", "rm") == nil {
				t.Fatalf("failed start leaked a container or network: %v", calls)
			}
		})
	}
}

func TestManagedServiceEngineRemovesContainerAfterGoCacheVerificationFailure(t *testing.T) {
	engine, logPath := newManagedServiceTestEngine(t)
	t.Setenv("DOCKER_FAIL_GOCACHE_VERIFY", "1")
	statePath := os.Getenv("DOCKER_STATE")
	if _, err := engine.StartService(t.Context(), managedServiceTestRequest("cache-verify-failed")); err == nil || !strings.Contains(err.Error(), "verify sandbox service Go-cache access") || !strings.Contains(err.Error(), "injected Go-cache access failure") {
		t.Fatalf("StartService error = %v, want cache-access verification failure", err)
	}
	calls := readManagedServiceDockerCalls(t, logPath)
	if managedServiceCall(calls, "run") == nil || managedServiceCall(calls, "exec") == nil || managedServiceCall(calls, "rm", "--force") == nil || managedServiceCall(calls, "network", "rm") == nil {
		t.Fatalf("verification failure did not remove both newly started resources: %v", calls)
	}
	if len(engine.services) != 0 {
		t.Fatalf("service map retains fully cleaned failed startup: %+v", engine.services)
	}
	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) { // #nosec G703 -- statePath is assigned from t.TempDir in newManagedServiceTestEngine.
		t.Fatalf("preview-service container state remains after cleanup: stat error %v", err)
	}
}

func TestManagedServiceEngineCleansUpWhenImageLacksGoCacheProbeShell(t *testing.T) {
	engine, logPath := newManagedServiceTestEngine(t)
	t.Setenv("DOCKER_FAIL_GOCACHE_NO_SHELL", "1")
	if _, err := engine.StartService(t.Context(), managedServiceTestRequest("cache-probe-no-shell")); err == nil || !strings.Contains(err.Error(), "image must include /bin/sh with a working POSIX test builtin") {
		t.Fatalf("StartService error = %v, want actionable no-shell Go-cache probe failure", err)
	}
	calls := readManagedServiceDockerCalls(t, logPath)
	if managedServiceCall(calls, "exec") == nil || managedServiceCall(calls, "rm", "--force") == nil || managedServiceCall(calls, "network", "rm") == nil {
		t.Fatalf("no-shell verification failure did not remove both newly started resources: %v", calls)
	}
	if len(engine.services) != 0 {
		t.Fatalf("service map retains fully cleaned no-shell startup: %+v", engine.services)
	}
}

func TestManagedServiceEngineRetainsFailedVerificationCleanupForRetry(t *testing.T) {
	engine, logPath := newManagedServiceTestEngine(t)
	t.Setenv("DOCKER_FAIL_GOCACHE_VERIFY", "1")
	t.Setenv("DOCKER_FAIL_ONCE_TARGET", "container")
	t.Setenv("DOCKER_FAIL_ONCE_MARKER", filepath.Join(t.TempDir(), "failed-once"))
	statePath := os.Getenv("DOCKER_STATE")
	if _, err := engine.StartService(t.Context(), managedServiceTestRequest("cache-verify-retry")); err == nil || !strings.Contains(err.Error(), "injected container removal failure") {
		t.Fatalf("StartService error = %v, want verification plus cleanup failure", err)
	}
	if len(engine.services) != 1 {
		t.Fatalf("failed service cleanup is not retained for retry: %+v", engine.services)
	}
	var serviceID string
	var service *managedService
	for serviceID, service = range engine.services {
		break
	}
	if service == nil || service.containerRemoved || !service.networkRemoved || service.lease == nil {
		t.Fatalf("service ownership after failed verification cleanup = %+v", service)
	}
	if err := engine.StopService(t.Context(), serviceID); err != nil {
		t.Fatalf("retry failed verification cleanup: %v", err)
	}
	if len(engine.services) != 0 {
		t.Fatalf("service remains tracked after successful cleanup retry: %+v", engine.services)
	}
	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) { // #nosec G703 -- statePath is assigned from t.TempDir in newManagedServiceTestEngine.
		t.Fatalf("preview-service container state remains after retry: stat error %v", err)
	}
	calls := readManagedServiceDockerCalls(t, logPath)
	if got := managedServiceCallCount(calls, "rm", "--force"); got != 2 {
		t.Fatalf("preview-service container cleanup calls = %d, want failed cleanup and retry: %v", got, calls)
	}
	if got := managedServiceCallCount(calls, "network", "rm"); got != 1 {
		t.Fatalf("preview-service network cleanup calls = %d, want 1: %v", got, calls)
	}
}

func TestManagedServiceEngineRetriesPartialFailedStartupCleanup(t *testing.T) {
	engine, logPath := newManagedServiceTestEngine(t)
	t.Setenv("DOCKER_SERVICE_IP", "not-an-ip")
	t.Setenv("DOCKER_RUNNING", "true")
	t.Setenv("DOCKER_FAIL_ONCE_TARGET", "container")
	t.Setenv("DOCKER_FAIL_ONCE_MARKER", filepath.Join(t.TempDir(), "failed-once"))
	if _, err := engine.StartService(t.Context(), managedServiceTestRequest("failed-start-retry")); err == nil || !strings.Contains(err.Error(), "injected") {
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
	if err := engine.StopService(t.Context(), serviceID); err != nil {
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
	first, err := engine.StartService(t.Context(), managedServiceTestRequest("first-session"))
	if err != nil {
		t.Fatalf("StartService first session: %v", err)
	}
	second, err := engine.StartService(t.Context(), managedServiceTestRequest("second-session"))
	if err != nil {
		t.Fatalf("StartService second session: %v", err)
	}
	if first.ID == second.ID {
		t.Fatalf("service IDs are not unique: %q", first.ID)
	}
	if err := engine.StopService(t.Context(), first.ID); err != nil {
		t.Fatalf("StopService first session: %v", err)
	}
	if err := engine.StopService(t.Context(), second.ID); err != nil {
		t.Fatalf("StopService second session: %v", err)
	}
}

func TestManagedServiceEngineResetStopsServiceAndRemovesWorkspace(t *testing.T) {
	engine, logPath := newManagedServiceTestEngine(t)
	request := managedServiceTestRequest("reset-service")
	info, err := engine.StartService(t.Context(), request)
	if err != nil {
		t.Fatalf("StartService: %v", err)
	}
	workspace := engine.getSession(request.SessionID).workspaceDir
	if err := os.WriteFile(filepath.Join(workspace, "marker.txt"), []byte("data"), 0o600); err != nil {
		t.Fatalf("write session marker: %v", err)
	}
	if err := engine.Reset(t.Context(), request.SessionID); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if _, err := os.Stat(workspace); !os.IsNotExist(err) {
		t.Fatalf("session workspace still exists after Reset (stat err %v)", err)
	}
	if _, err := engine.ServiceStatus(t.Context(), info.ID); err == nil {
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
			info, err := engine.StartService(t.Context(), managedServiceTestRequest("cleanup-retry"))
			if err != nil {
				t.Fatalf("StartService: %v", err)
			}
			t.Setenv("DOCKER_FAIL_ONCE_TARGET", target)
			t.Setenv("DOCKER_FAIL_ONCE_MARKER", filepath.Join(t.TempDir(), "failed-once"))
			if err := engine.StopService(t.Context(), info.ID); err == nil || !strings.Contains(err.Error(), "injected") {
				t.Fatalf("first StopService error = %v, want injected cleanup failure", err)
			}
			if err := engine.StopService(t.Context(), info.ID); err != nil {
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
			if _, err := engine.ServiceStatus(t.Context(), info.ID); !errors.Is(err, sandbox.ErrUnknownService) {
				t.Fatalf("ServiceStatus after successful retry error = %v, want ErrUnknownService", err)
			}
		})
	}
}

func TestManagedServiceEngineCloseStopsServiceAndIsIdempotent(t *testing.T) {
	engine, logPath := newManagedServiceTestEngine(t)
	info, err := engine.StartService(t.Context(), managedServiceTestRequest("close-service"))
	if err != nil {
		t.Fatalf("StartService: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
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
	if _, err := engine.ServiceStatus(t.Context(), info.ID); err == nil {
		t.Fatal("closed engine still serves the preview status")
	}
}

func TestManagedServiceEngineCloseClosesProxyWhenContainerRemovalFails(t *testing.T) {
	engine, _ := newManagedServiceTestEngine(t)
	info, err := engine.StartService(t.Context(), managedServiceTestRequest("close-failure"))
	if err != nil {
		t.Fatalf("StartService: %v", err)
	}
	service := engine.services[info.ID]
	t.Cleanup(func() {
		if service.lease != nil {
			_ = service.lease.Close()
		}
	})
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(info.HostPort))
	dialer := net.Dialer{Timeout: 200 * time.Millisecond}
	connection, err := dialer.DialContext(t.Context(), "tcp", address)
	if err != nil {
		t.Fatalf("proxy did not listen before shutdown: %v", err)
	}
	_ = connection.Close()

	t.Setenv("DOCKER_FAIL_ONCE_TARGET", "container")
	t.Setenv("DOCKER_FAIL_ONCE_MARKER", filepath.Join(t.TempDir(), "failed-once"))
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := engine.CloseContext(ctx); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("CloseContext error = %v, want injected container-removal failure", err)
	}
	if service.proxy != nil {
		t.Fatal("engine shutdown retained the service proxy after Docker removal failed")
	}
	if postCloseConn, err := dialer.DialContext(t.Context(), "tcp", address); err == nil {
		_ = postCloseConn.Close()
		t.Fatal("proxy accepted a connection after failed shutdown")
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
