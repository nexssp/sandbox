package nexssflow

import (
	"context"
	"encoding/json"
	"io/fs"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/nexssp/flow/compiler"
	"github.com/nexssp/flow/native"
	"github.com/nexssp/flow/runner"
	"github.com/nexssp/kernel/action"
	"github.com/nexssp/kernel/xctx"
	"github.com/nexssp/kernel/xerr"
)

func TestWorkspaceActionSchemasAreTypedForEveryAction(t *testing.T) {
	bundle := Bundle(map[string]string{
		"engine":         "mock",
		"workspace":      t.TempDir(),
		"enforce_policy": "false",
	})
	defer shutdownBundle(t, bundle.Shutdowns)

	expected := map[string]struct {
		request  []string
		response []string
	}{
		"sandbox.workspace.resolve": {[]string{"workspace_id", "scope", "group_id"}, []string{"handle", "status"}},
		"sandbox.workspace.create":  {[]string{"scope", "group_id"}, []string{"handle", "scope", "status", "fence"}},
		"sandbox.workspace.claim":   {[]string{"handle"}, []string{"handle", "fence"}},
		"sandbox.workspace.write":   {[]string{"handle", "fence", "path", "content"}, []string{"handle", "fence", "path", "written"}},
		"sandbox.workspace.read":    {[]string{"handle", "fence", "path"}, []string{"handle", "fence", "path", "content"}},
		"sandbox.workspace.run":     {[]string{"handle", "fence", "command", "args", "env", "stdin", "timeout_seconds"}, []string{"handle", "fence", "exit_code", "stdout", "stderr", "duration", "truncated", "passed", "cgroup_limits"}},
		"sandbox.workspace.finish":  {[]string{"handle", "fence", "outcome"}, []string{"handle", "fence", "status"}},
		"sandbox.workspace.cleanup": {[]string{"handle", "fence"}, []string{"handle", "fence", "status"}},
		"sandbox.workspace.recover": {nil, []string{"quarantined", "cleaned", "busy"}},
	}
	seen := make(map[string]bool)
	for _, act := range bundle.Libraries[0].Actions {
		name := act.Describe().Name
		want, workspaceAction := expected[name]
		if !workspaceAction {
			continue
		}
		seen[name] = true
		typed, ok := act.(action.TypedPayload)
		if !ok {
			t.Errorf("%s has no typed request/response schema", name)
			continue
		}
		if got := payloadJSONFields(typed.ReqPayload()); !slices.Equal(got, sortedCopy(want.request)) {
			t.Errorf("%s request fields = %v, want %v", name, got, sortedCopy(want.request))
		}
		if got := payloadJSONFields(typed.ResPayload()); !slices.Equal(got, sortedCopy(want.response)) {
			t.Errorf("%s response fields = %v, want %v", name, got, sortedCopy(want.response))
		}
	}
	if len(seen) != len(expected) {
		t.Fatalf("workspace actions found = %d, want %d; found %v", len(seen), len(expected), seen)
	}
}

func TestWorkspaceActionsRequireTrustedIdentityAndPermitInheritedChild(t *testing.T) {
	bundle := Bundle(map[string]string{
		"engine":         "mock",
		"workspace":      t.TempDir(),
		"enforce_policy": "false",
	})
	defer shutdownBundle(t, bundle.Shutdowns)
	actions := bundle.Libraries[0].Actions
	create := workspaceActionByName(t, actions, "sandbox.workspace.create")
	claim := workspaceActionByName(t, actions, "sandbox.workspace.claim")
	finish := workspaceActionByName(t, actions, "sandbox.workspace.finish")

	ctx := xctx.WithTenantID(t.Context(), "tenant-a")
	ctx = xctx.WithUserID(ctx, "user-a")
	ctx = xctx.WithExecutionID(ctx, "root-run")
	createdValue, err := create.DoAny(ctx, map[string]any{"scope": "session"})
	if err != nil {
		t.Fatalf("create action: %v", err)
	}
	created, ok := createdValue.(workspaceCreateResponse)
	if !ok || !strings.HasPrefix(created.Handle, "ws1_") {
		t.Fatalf("create output = %#v, want typed response with opaque handle", createdValue)
	}

	outsider := xctx.WithTenantID(context.Background(), "tenant-a")
	outsider = xctx.WithUserID(outsider, "user-a")
	outsider = xctx.WithExecutionID(outsider, "other-root")
	if _, err := claim.DoAny(outsider, workspaceClaimRequest{Handle: created.Handle}); xerr.KindFrom(err) != xerr.KindForbidden {
		t.Fatalf("other run claim error = %v, want forbidden", err)
	}
	child := xctx.WithExecutionID(ctx, "child-action")
	claimedValue, err := claim.DoAny(child, workspaceClaimRequest{Handle: created.Handle})
	if err != nil {
		t.Fatalf("child claim action: %v", err)
	}
	claimed, ok := claimedValue.(workspaceClaimResponse)
	if !ok || claimed.Fence == 0 {
		t.Fatalf("claim output = %#v, want typed response with fence", claimedValue)
	}
	if _, err := finish.DoAny(child, workspaceFinishRequest{Handle: created.Handle, Fence: claimed.Fence, Outcome: "completed"}); err != nil {
		t.Fatalf("finish action: %v", err)
	}
}

func TestWorkspaceResolveActionSelectsStableOpaqueHandle(t *testing.T) {
	bundle := Bundle(map[string]string{
		"engine":         "mock",
		"workspace":      t.TempDir(),
		"enforce_policy": "false",
	})
	defer shutdownBundle(t, bundle.Shutdowns)
	actions := bundle.Libraries[0].Actions
	resolve := workspaceActionByName(t, actions, "sandbox.workspace.resolve")
	claim := workspaceActionByName(t, actions, "sandbox.workspace.claim")
	write := workspaceActionByName(t, actions, "sandbox.workspace.write")
	run := workspaceActionByName(t, actions, "sandbox.workspace.run")
	finish := workspaceActionByName(t, actions, "sandbox.workspace.finish")
	ctx := xctx.WithTenantID(t.Context(), "tenant-a")
	ctx = xctx.WithUserID(ctx, "user-a")
	ctx = xctx.WithExecutionID(ctx, "run-a")
	workspaceID := "agent:opaque/id-1"

	resolvedValue, err := resolve.DoAny(ctx, map[string]any{"workspace_id": workspaceID})
	if err != nil {
		t.Fatalf("resolve action: %v", err)
	}
	resolved, ok := resolvedValue.(workspaceResolveResponse)
	if !ok || !strings.HasPrefix(resolved.Handle, "ws2_") || resolved.Status == "" {
		t.Fatalf("resolve output = %#v, want stable opaque handle and status", resolvedValue)
	}
	responseJSON, err := json.Marshal(resolvedValue)
	if err != nil {
		t.Fatalf("marshal resolver response: %v", err)
	}
	if strings.Contains(string(responseJSON), workspaceID) {
		t.Fatal("resolver response echoed the workspace selector seed")
	}
	claimedValue, err := claim.DoAny(ctx, workspaceClaimRequest{Handle: resolved.Handle})
	if err != nil {
		t.Fatalf("claim resolved workspace: %v", err)
	}
	claimed, ok := claimedValue.(workspaceClaimResponse)
	if !ok || claimed.Fence == 0 {
		t.Fatalf("claim output = %#v, want typed response with fence", claimedValue)
	}
	if _, err := write.DoAny(ctx, workspaceWriteRequest{Handle: resolved.Handle, Fence: claimed.Fence, Path: "marker.txt", Content: "from resolved workspace"}); err != nil {
		t.Fatalf("write resolved workspace: %v", err)
	}
	runValue, err := run.DoAny(ctx, workspaceRunRequest{Handle: resolved.Handle, Fence: claimed.Fence, Command: "cat", Args: []string{"marker.txt"}})
	if err != nil {
		t.Fatalf("run in resolved workspace: %v", err)
	}
	runResult, ok := runValue.(workspaceRunResponse)
	if !ok || runResult.Handle != resolved.Handle || runResult.Fence != claimed.Fence || !runResult.Passed || runResult.Stdout != "from resolved workspace" {
		t.Fatalf("run output = %#v, want resolved handle/fence and file from that engine session", runValue)
	}
	if _, err := finish.DoAny(ctx, workspaceFinishRequest{Handle: resolved.Handle, Fence: claimed.Fence, Outcome: "completed"}); err != nil {
		t.Fatalf("finish resolved workspace: %v", err)
	}
}

func TestWorkspaceLifecycleAcceptanceFixtureExecutesWithTrustedIdentity(t *testing.T) {
	fixture, err := fs.ReadFile(fixturesFS, "nflows/workspace_lifecycle.nflow")
	if err != nil {
		t.Fatalf("read lifecycle acceptance fixture: %v", err)
	}
	var sourceLines []string
	for line := range strings.SplitSeq(string(fixture), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "@require ") {
			continue
		}
		sourceLines = append(sourceLines, line)
	}
	source := strings.Join(sourceLines, "\n")

	bundle := Bundle(map[string]string{"engine": "mock", "workspace": t.TempDir(), "enforce_policy": "false"})
	defer shutdownBundle(t, bundle.Shutdowns)
	config, err := runner.BuildConfig(append(native.Bundles(), bundle))
	if err != nil {
		t.Fatalf("build lifecycle fixture config: %v", err)
	}
	ctx := xctx.WithTenantID(t.Context(), "fixture-tenant")
	ctx = xctx.WithUserID(ctx, "fixture-user")
	ctx = xctx.WithExecutionID(ctx, "fixture-run")
	ctx = xctx.WithPermissions(ctx, []string{"sandbox.workspace.recover"})
	execution, err := runner.Execute(ctx, config, source, "workspace_lifecycle.nflow", nil)
	if err != nil {
		t.Fatalf("execute full workspace lifecycle fixture: %v", err)
	}
	result, ok := execution.Output.(map[string]any)
	if !ok {
		t.Fatalf("lifecycle fixture output type = %T, want projection map", execution.Output)
	}
	if _, exists := result["workspace_id"]; exists {
		t.Error("lifecycle output exposed the workspace selector seed")
	}
	outputJSON, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal lifecycle output: %v", err)
	}
	if strings.Contains(string(outputJSON), "agent:opaque/id-1") {
		t.Error("lifecycle output echoed the workspace selector seed")
	}
	if handle, ok := result["handle"].(string); !ok || !strings.HasPrefix(handle, "ws2_") {
		t.Errorf("lifecycle handle = %#v, want opaque handle", result["handle"])
	}
	if result["fence"] != uint64(1) {
		t.Errorf("lifecycle fence = %#v, want 1", result["fence"])
	}
	if result["content"] != "hello from a run workspace" {
		t.Errorf("read-back content = %#v", result["content"])
	}
	if result["run_stdout"] != result["content"] {
		t.Errorf("run stdout = %#v, want content written to the resolved workspace", result["run_stdout"])
	}
	if result["run_passed"] != true || result["finish_status"] != "completed" {
		t.Errorf("run/finish result = %#v / %#v", result["run_passed"], result["finish_status"])
	}
	if result["cleanup_status"] != "cleaned" || result["cleanup_again_status"] != "cleaned" {
		t.Errorf("cleanup results = %#v / %#v", result["cleanup_status"], result["cleanup_again_status"])
	}
	if result["recovery_quarantined"] != 0 {
		t.Errorf("recovery result = %#v, want no quarantined workspaces", result["recovery_quarantined"])
	}
}

func shutdownBundle(t *testing.T, shutdowns []compiler.ShutdownFunc) {
	t.Helper()
	for _, shutdown := range shutdowns {
		if err := shutdown(context.Background()); err != nil {
			t.Errorf("shutdown: %v", err)
		}
	}
}

func workspaceActionByName(t *testing.T, actions []action.AnyAction, name string) action.AnyAction {
	t.Helper()
	for _, act := range actions {
		if act.Describe().Name == name {
			return act
		}
	}
	t.Fatalf("workspace action %q not found", name)
	return nil
}

func payloadJSONFields(payload any) []string {
	typeOf := reflect.TypeOf(payload)
	for typeOf != nil && typeOf.Kind() == reflect.Pointer {
		typeOf = typeOf.Elem()
	}
	if typeOf == nil || typeOf.Kind() != reflect.Struct {
		return nil
	}
	fields := make([]string, 0, typeOf.NumField())
	for field := range typeOf.Fields() {
		tag := field.Tag.Get("json")
		name, _, _ := strings.Cut(tag, ",")
		if name == "" {
			name = strings.ToLower(field.Name[:1]) + field.Name[1:]
		}
		if name != "-" {
			fields = append(fields, name)
		}
	}
	return sortedCopy(fields)
}

func sortedCopy(values []string) []string {
	copied := append([]string(nil), values...)
	slices.Sort(copied)
	return copied
}
