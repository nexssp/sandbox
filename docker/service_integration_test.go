package docker

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"
)

func TestManagedServiceDockerBridgeProxyIntegration(t *testing.T) {
	if os.Getenv("SANDBOX_DOCKER_SERVICE_INTEGRATION") != "1" {
		t.Skip("set SANDBOX_DOCKER_SERVICE_INTEGRATION=1 to use a real Docker daemon")
	}
	if runtime.GOOS != "linux" {
		t.Skip("real-Docker service integration requires Linux")
	}

	engine := &SandboxEngine{
		workspaceDir:  t.TempDir(),
		defaultImage:  "golang:1.27.4-alpine",
		containerName: "service-proxy-integration-" + strconv.FormatInt(time.Now().UnixNano(), 10),
		services:      make(map[string]*managedService),
	}
	closeEngine := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := engine.CloseContext(ctx); err != nil {
			t.Errorf("close integration engine: %v", err)
		}
	}
	t.Cleanup(closeEngine)

	request := managedServiceTestRequest("docker-proxy-integration")
	session := engine.getSession(request.SessionID)
	if err := os.MkdirAll(session.workspaceDir, 0o755); err != nil {
		t.Fatalf("create integration workspace: %v", err)
	}
	program := `package main

import (
	"fmt"
	"net/http"
)

func main() {
	http.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "internal bridge reached")
	})
	_ = http.ListenAndServe(":8080", nil)
}
`
	if err := os.WriteFile(filepath.Join(session.workspaceDir, "main.go"), []byte(program), 0o600); err != nil {
		t.Fatalf("write integration service: %v", err)
	}
	binaryPath := filepath.Join(session.workspaceDir, "service")
	buildCtx, cancelBuild := context.WithTimeout(t.Context(), 90*time.Second)
	build := exec.CommandContext(buildCtx, "go", "build", "-o", binaryPath, filepath.Join(session.workspaceDir, "main.go"))
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	buildOutput, buildErr := build.CombinedOutput()
	cancelBuild()
	if buildErr != nil {
		t.Fatalf("build static integration service: %v\n%s", buildErr, buildOutput)
	}
	request.Profile.User = strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
	request.Profile.AllowedExecutables = []string{"service"}
	request.Profile.AllowedEnvKeys = append(request.Profile.AllowedEnvKeys, "PATH")
	request.Command.Argv = []string{"service"}
	request.Command.Env = []string{"PATH=/workspace"}

	startCtx, cancelStart := context.WithTimeout(t.Context(), 90*time.Second)
	info, err := engine.StartService(startCtx, request)
	cancelStart()
	if err != nil {
		t.Fatalf("start real-Docker service: %v", err)
	}
	endpoint := "http://127.0.0.1:" + strconv.Itoa(info.HostPort) + "/"
	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(20 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		httpRequest, requestErr := http.NewRequestWithContext(t.Context(), http.MethodGet, endpoint, http.NoBody)
		if requestErr != nil {
			t.Fatalf("create integration HTTP request: %v", requestErr)
		}
		response, requestErr := client.Do(httpRequest)
		if requestErr == nil {
			body, readErr := io.ReadAll(response.Body)
			closeErr := response.Body.Close()
			switch {
			case readErr != nil:
				lastErr = readErr
			case closeErr != nil:
				lastErr = closeErr
			case response.StatusCode != http.StatusOK || string(body) != "internal bridge reached":
				t.Fatalf("real-Docker proxy response = %d %q", response.StatusCode, body)
			default:
				return
			}
		} else {
			lastErr = requestErr
		}
		time.Sleep(100 * time.Millisecond)
	}
	dialer := net.Dialer{Timeout: time.Second}
	direct, directErr := dialer.DialContext(t.Context(), "tcp", engine.services[info.ID].proxy.target)
	if direct != nil {
		_ = direct.Close()
	}
	logs, _ := runServiceDocker(t.Context(), "logs", engine.services[info.ID].containerName)
	t.Fatalf("host could not reach service through the internal bridge proxy %s: %v; direct target %s dial: %v; container logs: %s", endpoint, lastErr, engine.services[info.ID].proxy.target, directErr, logs)
}
