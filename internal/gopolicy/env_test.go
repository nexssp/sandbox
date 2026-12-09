//go:build linux

package gopolicy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func TestEnvironmentIsManagerOwned(t *testing.T) {
	want := []string{
		"GOMODCACHE=/dev/null",
		"GOPROXY=off",
		"GOSUMDB=off",
		"GOTOOLCHAIN=local",
		"GOFLAGS=-mod=vendor",
	}
	got := Environment()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("Environment() = %q, want %q", got, want)
	}
	got[0] = "GOMODCACHE=/tmp"
	if Environment()[0] != want[0] {
		t.Fatal("Environment() exposed mutable manager policy")
	}
}

func TestRejectOverrideRejectsEveryManagedVariable(t *testing.T) {
	for _, entry := range []string{
		"GOMODCACHE=/tmp/module-cache",
		"goproxy=https://proxy.example",
		"GOSUMDB=sum.golang.org",
		"GOTOOLCHAIN=auto",
		"GOFLAGS=-mod=mod",
		"GOMODCACHE",
	} {
		t.Run(entry, func(t *testing.T) {
			if err := RejectOverride([]string{entry}); err == nil {
				t.Fatalf("RejectOverride(%q) = nil, want rejection", entry)
			}
		})
	}
	if err := RejectOverride([]string{"APP_ENV=preview", "PATH=/bin"}); err != nil {
		t.Fatalf("RejectOverride accepted Go policy keys only; ordinary env error = %v", err)
	}
}

func TestStandardLibraryBuildSucceedsWithoutVendorOffline(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, filepath.Join(dir, "go.mod"), "module example.com/stdlib\n\ngo 1.27.4\n")
	writeFixtureFile(t, filepath.Join(dir, "main.go"), "package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(\"stdlib\") }\n")

	output, err := runGo(t, dir, Environment(), "build", "-o", filepath.Join(dir, "app"), ".")
	if err != nil {
		t.Fatalf("standard-library-only build failed: %v\n%s", err, output)
	}
}

func TestVendoredBuildSucceedsOffline(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, filepath.Join(dir, "go.mod"), "module example.com/app\n\ngo 1.27.4\n\nrequire example.com/dep v1.0.0\n")
	writeFixtureFile(t, filepath.Join(dir, "vendor", "modules.txt"), "# example.com/dep v1.0.0\n## explicit; go 1.27.4\nexample.com/dep\n")
	writeFixtureFile(t, filepath.Join(dir, "vendor", "example.com", "dep", "dep.go"), "package dep\n\nfunc Value() string { return \"vendored\" }\n")
	writeFixtureFile(t, filepath.Join(dir, "main.go"), "package main\n\nimport \"example.com/dep\"\n\nfunc main() { println(dep.Value()) }\n")

	output, err := runGo(t, dir, Environment(), "build", "-o", filepath.Join(dir, "app"), ".")
	if err != nil {
		t.Fatalf("vendored build failed: %v\n%s", err, output)
	}
	if _, err := os.Stat(filepath.Join(dir, "app")); err != nil {
		t.Fatalf("vendored build did not create its output: %v", err)
	}
}

func TestMissingDependencyFailsWithoutNetwork(t *testing.T) {
	var proxyRequests atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyRequests.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer proxy.Close()

	dir := t.TempDir()
	writeFixtureFile(t, filepath.Join(dir, "go.mod"), "module example.com/app\n\ngo 1.27.4\n\nrequire example.invalid/nexss-unvendored v1.0.0\n")
	writeFixtureFile(t, filepath.Join(dir, "vendor", "modules.txt"), "")
	writeFixtureFile(t, filepath.Join(dir, "main.go"), "package main\n\nimport _ \"example.invalid/nexss-unvendored/pkg\"\n\nfunc main() {}\n")

	baseEnv := append(os.Environ(), "GOPROXY="+proxy.URL)
	policyEnv := applyTestEnvironment(baseEnv)
	output, err := runGoWithEnv(t, dir, policyEnv, "build", ".")
	if err == nil {
		t.Fatalf("build with an unvendored dependency succeeded; output: %s", output)
	}
	if proxyRequests.Load() != 0 {
		t.Fatalf("unvendored build reached the module proxy %d times", proxyRequests.Load())
	}

	output, err = runGoWithEnv(t, dir, policyEnv, "build", "-mod=mod", ".")
	if err == nil {
		t.Fatalf("explicit -mod=mod unexpectedly resolved the missing dependency; output: %s", output)
	}
	if !strings.Contains(string(output), "/dev/null") && !strings.Contains(string(output), "GOPROXY=off") {
		t.Fatalf("explicit module mode did not fail on the no-cache/offline policy: %s", output)
	}
	if proxyRequests.Load() != 0 {
		t.Fatalf("explicit -mod=mod reached the module proxy %d times", proxyRequests.Load())
	}

	output, err = runGoWithEnv(t, dir, policyEnv, "install", "example.invalid/nexss-unvendored/cmd/tool@v1.2.3")
	if err == nil {
		t.Fatalf("versioned go install unexpectedly resolved an unvendored dependency; output: %s", output)
	}
	if proxyRequests.Load() != 0 {
		t.Fatalf("versioned go install reached the module proxy %d times", proxyRequests.Load())
	}
}

func runGo(t *testing.T, dir string, policy []string, args ...string) ([]byte, error) {
	t.Helper()
	return runGoWithEnv(t, dir, applyTestEnvironment(append(os.Environ(), policy...)), args...)
}

func runGoWithEnv(t *testing.T, dir string, env []string, args ...string) ([]byte, error) {
	t.Helper()
	tool := filepath.Join(runtime.GOROOT(), "bin", "go") //nolint:staticcheck // Use the actual toolchain, not the host Go shim.
	if _, err := os.Stat(tool); err != nil {
		t.Fatalf("find Go toolchain binary %q: %v", tool, err)
	}
	command := exec.CommandContext(t.Context(), tool, args...)
	command.Dir = dir
	command.Env = env
	return command.CombinedOutput()
}

func applyTestEnvironment(env []string) []string {
	filtered := make([]string, 0, len(env)+len(managedEnvironment))
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		if isManagedKey(key) || strings.EqualFold(key, "GOWORK") {
			continue
		}
		filtered = append(filtered, entry)
	}
	filtered = append(filtered, Environment()...)
	return append(filtered, "GOWORK=off")
}

func isManagedKey(key string) bool {
	for _, entry := range managedEnvironment {
		managedKey, _, _ := strings.Cut(entry, "=")
		if strings.EqualFold(key, managedKey) {
			return true
		}
	}
	return false
}

func writeFixtureFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(fmt.Errorf("write fixture %s: %w", path, err))
	}
}
