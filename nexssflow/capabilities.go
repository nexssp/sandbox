package nexssflow

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nexssp/kernel/action"
	"github.com/nexssp/kernel/xerr"

	"github.com/nexssp/sandbox"
)

const (
	capabilityProbeMaxOutput = 512
	capabilityProbeMaxTime   = 5 * time.Second
)

// buildCapabilities creates a command-free Flow action. It executes only the
// fixed uname invocation, and only when that executable is already allowlisted
// by the selected profile.
func buildCapabilities(engine sandbox.Engine, policy sandbox.Policy, profile sandbox.Profile, actionName string) action.AnyAction {
	return action.New(actionName, func(ctx context.Context, req map[string]any) (map[string]any, error) {
		if len(req) != 0 {
			return nil, xerr.BadRequest("sandbox.capabilities: input is not accepted")
		}
		if engine.Name() != "docker-sandbox-engine" && engine.Name() != "podman-sandbox-engine" {
			if startupErr, ok := engine.(startupErrorEngine); ok {
				return nil, startupErr.err
			}
			return nil, xerr.BadRequest("sandbox.capabilities: container engine required")
		}
		if err := policy.ValidateProfile(profile); err != nil {
			return nil, err
		}

		command := sandbox.Command{Argv: []string{"uname", "-sm"}}
		if !slices.Contains(profile.AllowedExecutables, "uname") {
			return nil, xerr.Forbidden("sandbox.capabilities: executable \"uname\" is not on the profile allowlist")
		}
		if err := policy.ValidateCommand(profile, command); err != nil {
			return nil, err
		}

		probeProfile := profile
		if probeProfile.MaxOutputBytes <= 0 || probeProfile.MaxOutputBytes > capabilityProbeMaxOutput {
			probeProfile.MaxOutputBytes = capabilityProbeMaxOutput
		}
		if probeProfile.MaxWallTime <= 0 || probeProfile.MaxWallTime > capabilityProbeMaxTime {
			probeProfile.MaxWallTime = capabilityProbeMaxTime
		}
		probeCtx, cancel := context.WithTimeout(ctx, probeProfile.MaxWallTime)
		defer cancel()

		result, err := engine.Run(probeCtx, "flow_"+profile.Name, probeProfile, command)
		if err != nil {
			return nil, err
		}
		if result.ExitCode != 0 {
			message := fmt.Sprintf("sandbox.capabilities: uname -sm exited with status %d", result.ExitCode)
			if stderr := strings.TrimSpace(result.Stderr); stderr != "" {
				message += ": " + stderr
			}
			return nil, xerr.Internal(message)
		}
		machine := result.Stdout
		truncated := result.Truncated
		if len(machine) > probeProfile.MaxOutputBytes {
			machine = machine[:probeProfile.MaxOutputBytes]
			truncated = true
		}

		return map[string]any{
			"machine":   strings.TrimSpace(machine),
			"truncated": truncated,
			"profile": map[string]any{
				"name":         profile.Name,
				"image":        profile.Image,
				"memory_mb":    profile.MemoryMB,
				"cpus":         profile.CPUs,
				"pids_limit":   profile.PidsLimit,
				"network_mode": profile.NetworkMode,
				"workspace":    profile.Workspace,
			},
		}, nil
	}).
		Description("Fixed OS/machine probe and selected sandbox profile; accepts no command input").
		Tag("sandbox", "capabilities").
		Build()
}
