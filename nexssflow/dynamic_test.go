package nexssflow

import (
	"context"
	"strings"
	"testing"

	"github.com/nexssp/flow/compiler"

	"github.com/nexssp/sandbox"
)

func dynamicTestGlobal() GlobalOptions {
	return GlobalOptions{
		DynamicImages:             true,
		AllowedImages:             "node:*,alpine:*",
		AllowImageTags:            true,
		DynamicAllowedExecutables: "node,go,sh",
		DynamicMaxMemoryMB:        2048,
		DynamicMaxCPUs:            2,
		DynamicMaxPids:            128,
	}
}

func TestDynamicExecRunsRuntimeImageWithinPolicy(t *testing.T) {
	t.Parallel()
	engine := &noIOEngine{result: sandbox.ExecutionResult{Stdout: "v22.0.0"}}
	act := buildDynamicExec(engine, sandbox.PermissivePolicy{}, dynamicTestGlobal(), nil, sandbox.OutputCallbacks{})
	out, err := act.DoAny(context.Background(), map[string]any{
		"command":   "node",
		"args":      []any{"-v"},
		"image":     "node:22-alpine",
		"memory_mb": 512,
	})
	if err != nil {
		t.Fatalf("dynamic exec: %v", err)
	}
	if engine.profile.Image != "node:22-alpine" {
		t.Fatalf("profile image = %q", engine.profile.Image)
	}
	if engine.profile.MemoryMB != 512 {
		t.Fatalf("profile memory = %d", engine.profile.MemoryMB)
	}
	if len(engine.command.Argv) != 2 || engine.command.Argv[1] != "-v" {
		t.Fatalf("command argv = %#v", engine.command.Argv)
	}
	outMap, ok := out.(map[string]any)
	if !ok || outMap["stdout"] != "v22.0.0" {
		t.Fatalf("stdout = %#v", out)
	}
}

func TestDynamicExecPolicy(t *testing.T) {
	t.Parallel()
	engine := &noIOEngine{}
	act := buildDynamicExec(engine, sandbox.PermissivePolicy{}, dynamicTestGlobal(), nil, sandbox.OutputCallbacks{})
	cases := []struct {
		name string
		req  map[string]any
		want string
	}{
		{"disallowed image", map[string]any{"command": "node", "image": "python:3"}, "not allowed"},
		{"missing image", map[string]any{"command": "node"}, "image is required"},
		{"bad image", map[string]any{"command": "node", "image": "node:22 alpine"}, "invalid image"},
		{"memory cap", map[string]any{"command": "node", "image": "node:22", "memory_mb": 4096}, "memory_mb exceeds"},
		{"cpu cap", map[string]any{"command": "node", "image": "node:22", "cpus": 8}, "cpus exceeds"},
		{"pids cap", map[string]any{"command": "node", "image": "node:22", "pids_limit": 500}, "pids_limit exceeds"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := act.DoAny(context.Background(), tc.req)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want contains %q", err, tc.want)
			}
		})
	}
}

func TestDynamicExecDisabledAndDigestPolicy(t *testing.T) {
	t.Parallel()
	global := dynamicTestGlobal()
	global.DynamicImages = false
	policy := runtimeImagePolicyFromGlobal(global)
	if err := policy.Validate(DynamicRunReq{Image: "node:22"}); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("disabled policy error = %v", err)
	}
	global.DynamicImages = true
	global.AllowedImages = "*"
	global.RequireImageDigest = true
	policy = runtimeImagePolicyFromGlobal(global)
	if err := policy.Validate(DynamicRunReq{Image: "node:22"}); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("digest policy error = %v", err)
	}
	validDigest := "node@sha256:" + strings.Repeat("a", 64)
	if err := policy.Validate(DynamicRunReq{Image: validDigest}); err != nil {
		t.Fatalf("digest-pinned policy: %v", err)
	}
	if err := policy.Validate(DynamicRunReq{Image: "node@sha256:abcdef"}); err == nil {
		t.Fatal("short digest was accepted")
	}
}

func TestDynamicPolicyFailsClosedOnEmptyAllowlistAndDefaults(t *testing.T) {
	t.Parallel()
	global := dynamicTestGlobal()
	global.AllowedImages = ""
	policy := runtimeImagePolicyFromGlobal(global)
	if err := policy.Validate(DynamicRunReq{Image: "node:22"}); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("empty allowlist error = %v", err)
	}
	global = dynamicTestGlobal()
	global.DynamicMaxMemoryMB = 512
	global.DynamicMaxCPUs = 0.5
	global.DynamicMaxPids = 32
	policy = runtimeImagePolicyFromGlobal(global)
	if err := policy.Validate(DynamicRunReq{Image: "node:22"}); err == nil || !strings.Contains(err.Error(), "memory_mb exceeds") {
		t.Fatalf("default memory ceiling error = %v", err)
	}
}

func TestDynamicExecRejectsNonContainerEngine(t *testing.T) {
	t.Parallel()
	act := buildDynamicExec(sandbox.NewMockSandbox(), sandbox.PermissivePolicy{}, dynamicTestGlobal(), nil, sandbox.OutputCallbacks{})
	if _, err := act.DoAny(context.Background(), map[string]any{"command": "node", "image": "node:22"}); err == nil || !strings.Contains(err.Error(), "Docker or Podman") {
		t.Fatalf("non-container engine error = %v", err)
	}
}

func TestDynamicSessionStablePerImage(t *testing.T) {
	t.Parallel()
	profile := sandbox.Profile{Image: "node:22-alpine", NetworkMode: "none", Workspace: "/workspace", User: "1000:1000"}
	first := dynamicSessionID(profile)
	if second := dynamicSessionID(profile); first != second {
		t.Fatalf("session ids differ for same image: %q %q", first, second)
	}
	otherProfile := profile
	otherProfile.Image = "golang:1.26-alpine"
	if other := dynamicSessionID(otherProfile); first == other {
		t.Fatalf("session ids collide for different images: %q", first)
	}
	otherProfile = profile
	otherProfile.NetworkMode = "bridge"
	if other := dynamicSessionID(otherProfile); first == other {
		t.Fatalf("session ids collide for different network modes: %q", first)
	}
}

func TestGoCacheModeFlowOption(t *testing.T) {
	t.Parallel()
	options, err := compiler.Decode[GlobalOptions](map[string]string{
		"gocache_mode": "folder",
		"gocache_root": "/tmp/nexss-sandbox-cache",
	})
	if err != nil {
		t.Fatalf("decode global options: %v", err)
	}
	config := sharedGoCacheConfig(options, nil)
	if config.Mode != sandbox.GoCacheModeFolder {
		t.Fatalf("gocache mode = %q, want folder", config.Mode)
	}
}
