package nexssflow

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"path"
	"path/filepath"
	"strings"

	"github.com/nexssp/kernel/action"
	"github.com/nexssp/kernel/xerr"
	"github.com/nexssp/kernel/xfile"

	"github.com/nexssp/sandbox"
)

// DynamicRunReq is the runtime-data profile for sandbox.exec_dynamic. The
// image and bounded resource overrides are request data, not compile-time
// Flow declarations. The host policy in GlobalOptions remains authoritative.
type DynamicRunReq struct {
	RunReq
	Image         string  `json:"image" validate:"required"`
	MemoryMB      int     `json:"memory_mb,omitempty"`
	CPUs          float64 `json:"cpus,omitempty"`
	PidsLimit     int     `json:"pids_limit,omitempty"`
	WorkspaceRoot string  `json:"workspace_root,omitempty"`
}

// RuntimeImagePolicy validates caller-selected images and bounded overrides.
type RuntimeImagePolicy struct {
	AllowDynamicImages    bool
	AllowedImages         []string
	AllowImageTags        bool
	RequireImageDigest    bool
	MaxMemoryMB           int
	MaxCPUs               float64
	MaxPids               int
	DefaultMemoryMB       int
	DefaultCPUs           float64
	DefaultPids           int
	AllowedWorkspaceRoots []string
}

func runtimeImagePolicyFromGlobal(global GlobalOptions) RuntimeImagePolicy {
	patterns := []string{}
	for value := range strings.SplitSeq(global.AllowedImages, ",") {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			patterns = append(patterns, trimmed)
		}
	}
	base := genericProfile(global)
	workspaceRoots := []string{}
	for value := range strings.SplitSeq(global.AllowedWorkspaceRoots, ",") {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			workspaceRoots = append(workspaceRoots, trimmed)
		}
	}
	return RuntimeImagePolicy{
		AllowDynamicImages:    global.DynamicImages,
		AllowedImages:         patterns,
		AllowImageTags:        global.AllowImageTags,
		RequireImageDigest:    global.RequireImageDigest,
		MaxMemoryMB:           global.DynamicMaxMemoryMB,
		MaxCPUs:               global.DynamicMaxCPUs,
		MaxPids:               global.DynamicMaxPids,
		DefaultMemoryMB:       base.MemoryMB,
		DefaultCPUs:           base.CPUs,
		DefaultPids:           base.PidsLimit,
		AllowedWorkspaceRoots: workspaceRoots,
	}
}

// Validate rejects runtime image selections that the host did not opt into or
// that exceed the host's resource/tag policy.
func (p RuntimeImagePolicy) Validate(req DynamicRunReq) error {
	if !p.AllowDynamicImages {
		return xerr.Forbidden("sandbox.exec_dynamic: dynamic images are disabled on this host; enable dynamic_images or use a compile-time @sandbox profile")
	}
	if err := p.validateImage(req.Image); err != nil {
		return err
	}
	return p.validateLimits(req)
}

func (p RuntimeImagePolicy) validateImage(image string) error {
	image = strings.TrimSpace(image)
	if image == "" {
		return xerr.BadRequest("sandbox.exec_dynamic: image is required")
	}
	if err := sandbox.ValidateImageReference(image); err != nil {
		return xerr.BadRequest("sandbox.exec_dynamic: " + err.Error())
	}
	if !p.imageAllowed(image) {
		return xerr.Forbidden("sandbox.exec_dynamic: image " + image + " is not allowed by the host image policy")
	}
	hasDigest := imageHasPinnedDigest(image)
	if p.RequireImageDigest && !hasDigest {
		return xerr.BadRequest("sandbox.exec_dynamic: image must pin an @sha256 digest on this host")
	}
	if !p.AllowImageTags && !hasDigest {
		return xerr.BadRequest("sandbox.exec_dynamic: mutable image tags are disabled on this host; use an @sha256 digest")
	}
	return nil
}

func (p RuntimeImagePolicy) validateLimits(req DynamicRunReq) error {
	if req.MemoryMB < 0 || req.CPUs < 0 || math.IsNaN(req.CPUs) || math.IsInf(req.CPUs, 0) || req.PidsLimit < 0 {
		return xerr.BadRequest("sandbox.exec_dynamic: resource overrides must be finite and non-negative")
	}
	if p.MaxMemoryMB <= 0 || p.MaxCPUs <= 0 || p.MaxPids <= 0 || math.IsNaN(p.MaxCPUs) || math.IsInf(p.MaxCPUs, 0) {
		return xerr.BadRequest("sandbox.exec_dynamic: host dynamic image limits must be positive")
	}
	memoryMB := req.MemoryMB
	if memoryMB == 0 {
		memoryMB = p.DefaultMemoryMB
	}
	cpus := req.CPUs
	if cpus == 0 {
		cpus = p.DefaultCPUs
	}
	pids := req.PidsLimit
	if pids == 0 {
		pids = p.DefaultPids
	}
	if memoryMB > p.MaxMemoryMB {
		return xerr.BadRequest("sandbox.exec_dynamic: memory_mb exceeds the host maximum")
	}
	if cpus > p.MaxCPUs {
		return xerr.BadRequest("sandbox.exec_dynamic: cpus exceeds the host maximum")
	}
	if pids > p.MaxPids {
		return xerr.BadRequest("sandbox.exec_dynamic: pids_limit exceeds the host maximum")
	}
	return nil
}

func (p RuntimeImagePolicy) ResolveWorkspace(requested string) (string, error) {
	if strings.TrimSpace(requested) == "" {
		return "", nil
	}
	if !filepath.IsAbs(requested) {
		return "", xerr.BadRequest("sandbox.exec_dynamic: workspace_root must be absolute")
	}
	resolved, err := sandbox.CanonicalHostWorkspaceRoot(requested)
	if err != nil {
		return "", xerr.BadRequest("sandbox.exec_dynamic: " + err.Error())
	}
	if len(p.AllowedWorkspaceRoots) == 0 {
		return "", xerr.Forbidden("sandbox.exec_dynamic: runtime workspace selection is disabled on this host; set allowed_workspace_roots")
	}
	for _, root := range p.AllowedWorkspaceRoots {
		if root == "*" {
			return resolved, nil
		}
		if !filepath.IsAbs(root) {
			return "", xerr.BadRequest("sandbox.exec_dynamic: allowed_workspace_roots entries must be absolute")
		}
		rootAbs, rootErr := sandbox.CanonicalHostWorkspaceRoot(root)
		if rootErr != nil {
			return "", xerr.BadRequest("sandbox.exec_dynamic: " + rootErr.Error())
		}
		relative, relErr := filepath.Rel(rootAbs, resolved)
		if relErr == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) && !filepath.IsAbs(relative) {
			return resolved, nil
		}
	}
	return "", xerr.Forbidden("sandbox.exec_dynamic: workspace_root is outside the host allowed workspace roots")
}

func (p RuntimeImagePolicy) imageAllowed(image string) bool {
	if len(p.AllowedImages) == 0 {
		return false
	}
	for _, pattern := range p.AllowedImages {
		if pattern == image {
			return true
		}
		if matched, err := path.Match(pattern, image); err == nil && matched {
			return true
		}
	}
	return false
}

func imageHasPinnedDigest(image string) bool {
	_, digest, found := strings.CutLast(image, "@")
	if !found {
		return false
	}
	return validSHA256Digest(digest)
}

func dynamicProfile(global GlobalOptions, req DynamicRunReq) sandbox.Profile {
	profile := genericProfile(global)
	profile.Name = "dynamic"
	profile.Image = strings.TrimSpace(req.Image)
	if req.MemoryMB > 0 {
		profile.MemoryMB = req.MemoryMB
	}
	if req.CPUs > 0 {
		profile.CPUs = req.CPUs
	}
	if req.PidsLimit > 0 {
		profile.PidsLimit = req.PidsLimit
	}
	if trimmed := strings.TrimSpace(global.DynamicAllowedExecutables); trimmed != "" {
		profile.AllowedExecutables = splitAllowedExecutables(trimmed)
	}
	profile.ApplyDefaults()
	return profile
}

func dynamicSessionID(profile sandbox.Profile, workspaceRoot string) string {
	identity := strings.Join([]string{profile.Image, profile.NetworkMode, profile.Workspace, profile.User, workspaceRoot}, "\x00")
	sum := sha256.Sum256([]byte(identity))
	return "flow_dynamic_" + hex.EncodeToString(sum[:16])
}

func buildDynamicExec(engine sandbox.Engine, policy sandbox.Policy, global GlobalOptions, resolver xfile.Resolver, callbacks sandbox.OutputCallbacks) action.AnyAction {
	runtimePolicy := runtimeImagePolicyFromGlobal(global)
	return action.New("sandbox.exec_dynamic", func(ctx context.Context, req map[string]any) (map[string]any, error) {
		if engine.Name() != "docker-sandbox-engine" && engine.Name() != "podman-sandbox-engine" {
			return nil, xerr.Forbidden("sandbox.exec_dynamic: requires a Docker or Podman engine")
		}
		if startupErr, ok := engine.(startupErrorEngine); ok {
			return nil, startupErr.err
		}
		var typed DynamicRunReq
		if err := action.Assign(&typed, req); err != nil {
			return nil, xerr.BadRequest("sandbox.exec_dynamic: invalid input", err)
		}
		if err := runtimePolicy.Validate(typed); err != nil {
			return nil, err
		}
		profile := dynamicProfile(global, typed)
		workspaceRoot, err := runtimePolicy.ResolveWorkspace(typed.WorkspaceRoot)
		if err != nil {
			return nil, err
		}
		sessionID := dynamicSessionID(profile, workspaceRoot)
		if workspaceRoot != "" {
			configurer, ok := engine.(sandbox.SessionWorkspaceConfigurer)
			if !ok {
				return nil, xerr.BadRequest("sandbox.exec_dynamic: selected engine does not support runtime workspaces")
			}
			if configErr := configurer.ConfigureSessionWorkspace(sessionID, workspaceRoot); configErr != nil {
				return nil, configErr
			}
		}
		return runAndMergeWithSession(ctx, engine, policy, profile, resolver, callbacks, sessionID, req)
	}).
		Description("Run a command in a runtime-selected Docker/Podman image within the host image policy").
		Tag("sandbox", "exec", "dynamic").
		Build()
}
