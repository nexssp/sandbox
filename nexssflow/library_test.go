package nexssflow

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/nexssp/flow/compiler"
	"github.com/nexssp/flow/native"
	"github.com/nexssp/flow/runner"
	"github.com/nexssp/kernel/xctx"
	"github.com/nexssp/kernel/xerr"

	"github.com/nexssp/sandbox"
)

type flowGoCacheTestBackend struct{}

func (*flowGoCacheTestBackend) ApplyAndVerify(context.Context, string, sandbox.GoCacheQuotaLimits) (sandbox.GoCacheQuotaStatus, error) {
	return sandbox.GoCacheQuotaStatus{}, nil
}

func TestBundle_MockEngine(t *testing.T) {
	t.Parallel()

	bundle := Bundle(map[string]string{"engine": "mock"})

	if bundle.ID != "sandbox" {
		t.Fatalf("bundle ID = %q, want %q", bundle.ID, "sandbox")
	}
	if len(bundle.Libraries) != 1 {
		t.Fatalf("libraries: want 1, got %d", len(bundle.Libraries))
	}
	if bundle.Libraries[0].Name != "sandbox" {
		t.Fatalf("library name = %q", bundle.Libraries[0].Name)
	}
	if len(bundle.Directives) != 1 || bundle.Directives[0].Name != "sandbox" {
		t.Fatalf("directives = %+v", bundle.Directives)
	}
	if bundle.Materialize == nil {
		t.Fatal("materialize hook is nil")
	}
	if bundle.SelfTest == nil {
		t.Fatal("selftest hook is nil")
	}
}

func TestBundleWorkspaceStateRootWorksWithoutHomeOrXDG(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	stateRoot := t.TempDir()
	workspaceRoot := t.TempDir()
	bundle := Bundle(map[string]string{
		"engine":               "mock",
		"workspace":            workspaceRoot,
		"workspace_state_root": stateRoot,
		"enforce_policy":       "false",
	})
	defer shutdownBundle(t, bundle.Shutdowns)
	create := workspaceActionByName(t, bundle.Libraries[0].Actions, "sandbox.workspace.create")
	ctx := xctx.WithTenantID(t.Context(), "tenant-a")
	ctx = xctx.WithUserID(ctx, "user-a")
	ctx = xctx.WithExecutionID(ctx, "run-a")
	if _, err := create.DoAny(ctx, map[string]any{"scope": "session"}); err != nil {
		t.Fatal(err)
	}
	records, err := filepath.Glob(filepath.Join(stateRoot, "nexss", "sandbox", "run-workspaces", "*", "*.json"))
	if err != nil || len(records) != 1 {
		t.Fatalf("workspace record paths = %v, err = %v; want one record below explicit root", records, err)
	}
	if _, err := os.Stat(records[0]); err != nil {
		t.Fatalf("workspace record missing below explicit root: %v", err)
	}
}

func TestBundle_RegistersExampleCapabilities(t *testing.T) {
	t.Parallel()

	bundles := append(native.Bundles(), Bundle(map[string]string{
		"engine":         "mock",
		"enforce_policy": "false",
	}))
	cfg, err := runner.BuildConfig(bundles)
	if err != nil {
		t.Fatalf("build canonical Flow config: %v", err)
	}

	tests := []struct {
		name       string
		source     string
		capability string
	}{
		{
			name:       "sandbox.exec",
			capability: "sandbox.exec",
			source:     `{ command: "echo", args: ["hello"] } -> sandbox.exec`,
		},
		{
			name:       "sandbox.builder",
			capability: "sandbox.builder",
			source: `@sandbox builder { image: "golang:1.26-alpine" }

{ command: "go", args: ["build", "./..."] } -> sandbox.builder`,
		},
		{
			name:       "sandbox.capabilities",
			capability: "sandbox.capabilities",
			source:     `{} -> sandbox.capabilities`,
		},
		{
			name:       "sandbox.builder.capabilities",
			capability: "sandbox.builder.capabilities",
			source: `@sandbox builder { image: "alpine:latest", allowed_executables: "uname" }

{} -> sandbox.builder.capabilities`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			compiled, err := runner.Compile(t.Context(), cfg, tt.source, tt.name+".nflow")
			if err != nil {
				t.Fatalf("compile through canonical Sandbox bundle: %v", err)
			}
			if _, ok := compiled.Resolver.Action(tt.capability); !ok {
				t.Fatalf("capability %q not registered by canonical Sandbox bootstrap", tt.capability)
			}
		})
	}
}

func TestMaterialize_MountsNamedSandboxes(t *testing.T) {
	t.Parallel()

	bundle := Bundle(map[string]string{"engine": "mock"})
	resolver, err := compiler.NewDynamicResolver()
	if err != nil {
		t.Fatal(err)
	}

	// Mount the bundle's base library so sandbox.exec resolves.
	for _, lib := range bundle.Libraries {
		if err := resolver.Mount(lib); err != nil {
			t.Fatalf("mount base lib: %v", err)
		}
	}

	meta := map[string]any{
		"sandboxes": []SandboxDecl{
			{Name: "builder", Image: "golang:1.26-alpine"},
		},
	}

	if err := bundle.Materialize(compiler.MaterializeReq{
		Ctx:      context.Background(),
		Meta:     meta,
		Resolver: resolver,
	}); err != nil {
		t.Fatalf("materialize: %v", err)
	}
	if _, ok := resolver.Action("sandbox.builder"); !ok {
		t.Fatal("sandbox.builder not mounted")
	}
}

func TestMaterialize_SkipsWhenEmpty(t *testing.T) {
	t.Parallel()

	bundle := Bundle(map[string]string{"engine": "mock"})
	resolver, _ := compiler.NewDynamicResolver()

	if err := bundle.Materialize(compiler.MaterializeReq{
		Ctx:      context.Background(),
		Meta:     map[string]any{},
		Resolver: resolver,
	}); err != nil {
		t.Fatalf("empty meta: %v", err)
	}
}

func TestBundle_RejectsUnknownEngine(t *testing.T) {
	t.Parallel()

	defer func() {
		if recover() == nil {
			t.Fatal("expected panic on unknown engine")
		}
	}()
	Bundle(map[string]string{"engine": "quantum"})
}

func TestBundle_NegativeStaleContainerAgeIsClassified(t *testing.T) {
	global := GlobalOptions{Engine: "docker", StaleContainerAge: -1}
	engine, err := buildEngine(global, nil)
	if got := xerr.KindFrom(err); got != xerr.KindBadRequest {
		t.Fatalf("error kind = %q, want %q (err %v)", got, xerr.KindBadRequest, err)
	}
	if engine != nil {
		t.Fatal("buildEngine returned an engine for invalid stale-container age")
	}

	// Bundle factories cannot return an error, so classified configuration
	// failures are retained by the action-boundary engine instead of panicking.
	bundle := Bundle(map[string]string{"engine": "docker", "stale_container_age": "-1s"})
	if bundle.ID != ID || len(bundle.Libraries) != 1 {
		t.Fatalf("invalid-config bundle was not constructed safely: %+v", bundle)
	}
}

func TestHandleSandbox_RejectsMissingImage(t *testing.T) {
	t.Parallel()

	req := compiler.DirectiveReq{
		Lines: []string{`@sandbox builder { memory_mb: 2048 }`},
		I:     0,
		Out:   map[string]any{},
		File:  "test.nflow",
	}
	if _, err := handleSandbox(t.Context(), req); err == nil {
		t.Fatal("expected error for missing image")
	}
}

func TestHandleSandbox_RejectsUnknownAttribute(t *testing.T) {
	t.Parallel()

	req := compiler.DirectiveReq{
		Lines: []string{`@sandbox builder { image: "x", turbo: true }`},
		I:     0,
		Out:   map[string]any{},
		File:  "test.nflow",
	}
	if _, err := handleSandbox(t.Context(), req); err == nil {
		t.Fatal("expected error for unknown attribute")
	}
}

func TestParseSandboxDeclaration_RejectsReservedNames(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"default", "exec", "capabilities"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := parseSandboxDeclaration(name, map[string]string{"image": "alpine:latest"}, compiler.Position{File: "test.nflow", Line: 1}); err == nil {
				t.Fatalf("parseSandboxDeclaration(%q) succeeded, want reserved-name error", name)
			}
		})
	}
}

func TestHandleSandbox_AcceptExtendedAttributes(t *testing.T) {
	t.Parallel()

	req := compiler.DirectiveReq{
		Lines: []string{`@sandbox builder { image: "x", memory_mb: 2048, cpus: 2.0, pids_limit: 128, network_mode: "bridge", user: "1000:1000", workspace: "/ws", allowed_executables: "go, git", allowed_env_keys: "GOCACHE, APP_ENV" }`},
		I:     0,
		Out:   map[string]any{},
		File:  "test.nflow",
	}
	res, err := handleSandbox(t.Context(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Next == 0 {
		t.Fatal("expected next line index > 0")
	}
	decls, _ := req.Out["sandboxes"].([]SandboxDecl)
	if len(decls) != 1 {
		t.Fatalf("decls: want 1, got %d", len(decls))
	}
	d := decls[0]
	if d.MemoryMB != 2048 || d.CPUs != 2.0 || d.PidsLimit != 128 ||
		d.NetworkMode != "bridge" || d.User != "1000:1000" || d.Workspace != "/ws" {
		t.Fatalf("decl not parsed correctly: %+v", d)
	}
	if len(d.AllowedExecutables) != 2 || d.AllowedExecutables[0] != "go" || d.AllowedExecutables[1] != "git" {
		t.Fatalf("allowed_executables not parsed: %v", d.AllowedExecutables)
	}
	if len(d.AllowedEnvKeys) != 2 || d.AllowedEnvKeys[0] != "GOCACHE" || d.AllowedEnvKeys[1] != "APP_ENV" {
		t.Fatalf("allowed_env_keys not parsed: %v", d.AllowedEnvKeys)
	}
}

func TestBundle_DecodeOptions(t *testing.T) {
	t.Parallel()

	// Verifies that the @require options block maps cleanly to
	// GlobalOptions, including the cache_max_mb default.
	bundle := Bundle(map[string]string{
		"engine":               "mock",
		"workspace":            ".sandbox_test",
		"image":                "alpine:latest",
		"allowed_executables":  "go, git",
		"cache_max_mb":         "1024",
		"gocache_root":         "/srv/nexss-sandbox/gocache",
		"gocache_max_bytes":    "2147483648",
		"gocache_max_inodes":   "200000",
		"no_cache":             "true",
		"allow_local_fallback": "true",
	})
	if bundle.ID != "sandbox" {
		t.Fatalf("ID = %q", bundle.ID)
	}
	options, err := compiler.Decode[GlobalOptions](map[string]string{
		"gocache_root":       "/srv/nexss-sandbox/gocache",
		"gocache_max_bytes":  "2147483648",
		"gocache_max_inodes": "200000",
	})
	if err != nil {
		t.Fatalf("decode explicit Go-cache options: %v", err)
	}
	if options.GoCacheRoot != "/srv/nexss-sandbox/gocache" || options.GoCacheMaxBytes != 2147483648 || options.GoCacheMaxInodes != 200000 {
		t.Fatalf("decoded Go-cache options = %+v", options)
	}
}

func TestAllowBridgeNetworkIsExplicitAndContainerOnly(t *testing.T) {
	options, err := compiler.Decode[GlobalOptions](map[string]string{
		"allow_bridge_network": "true",
	})
	if err != nil {
		t.Fatalf("decode bridge opt-in: %v", err)
	}
	if !options.AllowBridgeNetwork {
		t.Fatal("allow_bridge_network did not decode as true")
	}
	if options.Engine != "docker" {
		t.Fatalf("default engine = %q, want docker", options.Engine)
	}

	if _, err := buildEngine(GlobalOptions{Engine: "inprocess", AllowBridgeNetwork: true}, nil); xerr.KindFrom(err) != xerr.KindBadRequest {
		t.Fatalf("in-process bridge opt-in error kind = %q, want bad request (err %v)", xerr.KindFrom(err), err)
	}
}

func TestFlowBundlesUseSameHostOwnedGoCacheTuple(t *testing.T) {
	options := GlobalOptions{
		GoCacheRoot: "/srv/nexss-sandbox/gocache", GoCacheMaxBytes: 2 << 30,
		GoCacheMaxInodes: 200_000,
	}
	backend := &flowGoCacheTestBackend{}
	first := sharedGoCacheConfig(options, backend)
	second := sharedGoCacheConfig(options, backend)
	if first != second {
		t.Fatalf("reusing host-owned Flow options/backend produced different cache configs: first=%+v second=%+v", first, second)
	}
	if first.QuotaBackend != backend {
		t.Fatalf("Flow config backend = %T, want the host-owned backend instance %T", first.QuotaBackend, backend)
	}
}
