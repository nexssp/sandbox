package nexssflow

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/nexssp/sandbox"
)

type noIOEngine struct {
	calls       int
	deadline    time.Time
	hasDeadline bool
	command     sandbox.Command
	profile     sandbox.Profile
	result      sandbox.ExecutionResult
}

func (e *noIOEngine) Name() string { return "docker-sandbox-engine" }

func (e *noIOEngine) Run(ctx context.Context, _ string, profile sandbox.Profile, command sandbox.Command) (sandbox.ExecutionResult, error) {
	e.calls++
	e.deadline, e.hasDeadline = ctx.Deadline()
	e.command = command
	e.profile = profile
	return e.result, nil
}

func (e *noIOEngine) WriteFile(context.Context, string, sandbox.Profile, string, []byte) error {
	e.calls++
	return nil
}

func (e *noIOEngine) ReadFile(context.Context, string, sandbox.Profile, string) ([]byte, error) {
	e.calls++
	return nil, nil
}

func (e *noIOEngine) Reset(context.Context, string) error {
	e.calls++
	return nil
}

func (e *noIOEngine) Close() error { return nil }

type outputCallbackEngine struct {
	*noIOEngine
}

func (e *outputCallbackEngine) RunWithOutputCallbacks(
	ctx context.Context,
	sessionID string,
	profile sandbox.Profile,
	command sandbox.Command,
	callbacks sandbox.OutputCallbacks,
) (sandbox.ExecutionResult, error) {
	if callbacks.Stdout != nil {
		callbacks.Stdout(sessionID, []byte("live stdout"))
	}
	if callbacks.Stderr != nil {
		callbacks.Stderr(sessionID, []byte("live stderr"))
	}
	return e.Run(ctx, sessionID, profile, command)
}

func strictTestProfile() sandbox.Profile {
	profile := sandbox.Profile{
		Name:               "strict",
		Image:              "alpine:latest",
		MemoryMB:           512,
		CPUs:               1,
		PidsLimit:          64,
		NetworkMode:        "none",
		ReadOnlyRootFS:     true,
		AllowedExecutables: []string{"go"},
		MaxWallTime:        time.Minute,
		MaxOutputBytes:     1 << 20,
		MaxFileBytes:       1 << 20,
	}
	profile.ApplyDefaults()
	return profile
}

func TestRunAndMergeEnforcesProfileWallTimeAndReportsTruncation(t *testing.T) {
	t.Parallel()

	engine := &noIOEngine{result: sandbox.ExecutionResult{
		ExitCode: 0, Truncated: true,
		CgroupLimits: sandbox.CgroupLimitStatus{Memory: true, PIDs: true},
	}}
	profile := strictTestProfile()
	profile.MaxWallTime = 200 * time.Millisecond
	out, err := runAndMerge(t.Context(), engine, sandbox.StaticPolicy{}, profile, map[string]any{
		"command":         "go",
		"timeout_seconds": 30,
	})
	if err != nil {
		t.Fatalf("runAndMerge: %v", err)
	}
	if !engine.hasDeadline {
		t.Fatal("engine context has no deadline")
	}
	remaining := time.Until(engine.deadline)
	if remaining <= 0 || remaining > profile.MaxWallTime {
		t.Fatalf("remaining deadline = %v, want positive and <= profile cap %v", remaining, profile.MaxWallTime)
	}
	if out["truncated"] != true {
		t.Fatalf("truncated = %#v, want true", out["truncated"])
	}
	limits, ok := out["cgroup_limits"].(map[string]any)
	if !ok || limits["cpu"] != false || limits["memory"] != true || limits["pids"] != true {
		t.Fatalf("cgroup_limits = %#v, want cpu=false memory=true pids=true", out["cgroup_limits"])
	}
}

func TestGenericExecForwardsOutputCallbacks(t *testing.T) {
	engine := &outputCallbackEngine{noIOEngine: &noIOEngine{result: sandbox.ExecutionResult{Stdout: "final stdout"}}}
	var stdout, stderr string
	var stdoutSession, stderrSession string
	callbacks := sandbox.OutputCallbacks{
		Stdout: func(sessionID string, chunk []byte) {
			stdoutSession = sessionID
			stdout += string(chunk)
		},
		Stderr: func(sessionID string, chunk []byte) {
			stderrSession = sessionID
			stderr += string(chunk)
		},
	}
	action := buildGenericExec(engine, sandbox.PermissivePolicy{}, GlobalOptions{AllowedExecutables: "go"}, nil, callbacks)
	result, err := action.DoAny(t.Context(), map[string]any{"command": "go"})
	if err != nil {
		t.Fatalf("sandbox.exec: %v", err)
	}
	if stdout != "live stdout" || stderr != "live stderr" {
		t.Fatalf("streamed output = stdout %q, stderr %q", stdout, stderr)
	}
	if stdoutSession != "flow_default" || stderrSession != "flow_default" {
		t.Fatalf("callback session IDs = stdout %q, stderr %q; want flow_default", stdoutSession, stderrSession)
	}
	out, ok := result.(map[string]any)
	if !ok || out["stdout"] != "final stdout" {
		t.Fatalf("action result = %#v, want final stdout result", result)
	}
}

func TestRunAndMergeRejectsCallbacksForLegacyEngineBeforeIO(t *testing.T) {
	engine := &noIOEngine{}
	_, err := runAndMergeWithFileResolverAndCallbacks(t.Context(), engine, sandbox.PermissivePolicy{}, strictTestProfile(), nil, sandbox.OutputCallbacks{
		Stdout: func(string, []byte) {},
	}, map[string]any{"command": "go"})
	if err == nil || !strings.Contains(err.Error(), "does not support live output callbacks") {
		t.Fatalf("callback error = %v, want unsupported-engine error", err)
	}
	if engine.calls != 0 {
		t.Fatalf("engine calls = %d, want 0", engine.calls)
	}
}

func TestCapabilitiesProbeIsFixedAndBounded(t *testing.T) {
	t.Parallel()

	engine := &noIOEngine{result: sandbox.ExecutionResult{Stdout: "Linux x86_64\n"}}
	profile := strictTestProfile()
	profile.Name = "probe"
	profile.AllowedExecutables = []string{"go", "uname"}
	profile.MaxOutputBytes = 8
	profile.MaxWallTime = 30 * time.Second

	probe := buildCapabilities(engine, sandbox.StaticPolicy{Engine: "docker"}, profile, "sandbox.probe.capabilities")
	result, err := probe.DoAny(t.Context(), map[string]any{})
	if err != nil {
		t.Fatalf("capability probe: %v", err)
	}
	out, ok := result.(map[string]any)
	if !ok {
		t.Fatalf("result type = %T, want map[string]any", result)
	}
	if got, _ := out["machine"].(string); got != "Linux x8" {
		t.Fatalf("machine = %q, want bounded uname output", got)
	}
	if out["truncated"] != true {
		t.Fatalf("truncated = %#v, want true", out["truncated"])
	}
	if len(engine.command.Argv) != 2 || engine.command.Argv[0] != "uname" || engine.command.Argv[1] != "-sm" {
		t.Fatalf("probe argv = %q, want fixed uname -sm", engine.command.Argv)
	}
	if engine.profile.MaxOutputBytes != profile.MaxOutputBytes || engine.profile.MaxWallTime > capabilityProbeMaxTime {
		t.Fatalf("probe profile limits = output %d, wall %s; want <= request bounds", engine.profile.MaxOutputBytes, engine.profile.MaxWallTime)
	}
	if !engine.hasDeadline || time.Until(engine.deadline) > capabilityProbeMaxTime {
		t.Fatalf("probe deadline = %v, want <= %s", engine.deadline, capabilityProbeMaxTime)
	}

	if _, err := probe.DoAny(t.Context(), map[string]any{"command": "sh"}); err == nil {
		t.Fatal("probe accepted arbitrary command input")
	}
	if engine.calls != 1 {
		t.Fatalf("engine calls = %d after rejected input, want 1", engine.calls)
	}
}

func TestCapabilitiesProbeHandlesZeroBoundsAndNonzeroExit(t *testing.T) {
	t.Parallel()

	profile := sandbox.Profile{Name: "probe", AllowedExecutables: []string{"uname"}}
	engine := &noIOEngine{result: sandbox.ExecutionResult{Stdout: "Linux x86_64\n"}}
	probe := buildCapabilities(engine, sandbox.PermissivePolicy{}, profile, "sandbox.probe.capabilities")
	if _, err := probe.DoAny(t.Context(), map[string]any{}); err != nil {
		t.Fatalf("capability probe with zero bounds: %v", err)
	}
	if engine.profile.MaxOutputBytes != capabilityProbeMaxOutput || engine.profile.MaxWallTime != capabilityProbeMaxTime {
		t.Fatalf("zero-bound probe profile = output %d, wall %s; want output %d and wall %s", engine.profile.MaxOutputBytes, engine.profile.MaxWallTime, capabilityProbeMaxOutput, capabilityProbeMaxTime)
	}
	if !engine.hasDeadline || time.Until(engine.deadline) <= 0 {
		t.Fatalf("zero-bound probe deadline = %v, want positive deadline", engine.deadline)
	}

	engine = &noIOEngine{result: sandbox.ExecutionResult{ExitCode: 127, Stderr: "uname: not found\n"}}
	probe = buildCapabilities(engine, sandbox.PermissivePolicy{}, profile, "sandbox.probe.capabilities")
	if _, err := probe.DoAny(t.Context(), map[string]any{}); err == nil || !strings.Contains(err.Error(), "127") || !strings.Contains(err.Error(), "uname: not found") {
		t.Fatalf("nonzero probe exit error = %v, want exit code and trimmed stderr", err)
	}
}

func TestRunAndMergePolicyPreflightPrecedesEngineIO(t *testing.T) {
	t.Parallel()

	t.Run("invalid profile", func(t *testing.T) {
		t.Parallel()
		engine := &noIOEngine{}
		profile := strictTestProfile()
		profile.Image = ""

		_, err := runAndMerge(t.Context(), engine, sandbox.StaticPolicy{}, profile, map[string]any{
			"command": "go",
		})
		if err == nil || !strings.Contains(err.Error(), "image is required") {
			t.Fatalf("error = %v, want invalid-profile error", err)
		}
		if engine.calls != 0 {
			t.Fatalf("engine calls = %d, want 0", engine.calls)
		}
	})

	t.Run("disallowed command", func(t *testing.T) {
		t.Parallel()
		engine := &noIOEngine{}

		_, err := runAndMerge(t.Context(), engine, sandbox.StaticPolicy{}, strictTestProfile(), map[string]any{
			"command": "rm",
			"files": map[string]any{
				"hello.txt": map[string]any{"Provider": "test", "ID": "blob"},
			},
		})
		if err == nil || !strings.Contains(err.Error(), "not on the profile allowlist") {
			t.Fatalf("error = %v, want command-allowlist error", err)
		}
		if engine.calls != 0 {
			t.Fatalf("engine calls = %d, want 0", engine.calls)
		}
	})

	t.Run("invalid later file", func(t *testing.T) {
		t.Parallel()
		engine := &noIOEngine{}

		_, err := runAndMergeWithFileResolver(scopedFileContext(), engine, sandbox.StaticPolicy{}, strictTestProfile(), &testFileResolver{}, map[string]any{
			"command": "go",
			"files": map[string]any{
				"valid.txt": map[string]any{"Provider": "test", "ID": "good"},
				"../escape": map[string]any{"Provider": "test", "ID": "bad"},
			},
		})
		if err == nil || !strings.Contains(err.Error(), "escapes the workspace") {
			t.Fatalf("error = %v, want invalid-write-path error", err)
		}
		if engine.calls != 0 {
			t.Fatalf("engine calls = %d, want 0", engine.calls)
		}
	})
}
