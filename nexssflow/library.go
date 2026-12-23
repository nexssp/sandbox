package nexssflow

import (
	"embed"
	"time"

	"github.com/nexssp/flow/compiler"
	"github.com/nexssp/kernel/action"
	"github.com/nexssp/kernel/xerr"
	"github.com/nexssp/kernel/xfile"

	"github.com/nexssp/sandbox"
	"github.com/nexssp/sandbox/docker"
	"github.com/nexssp/sandbox/podman"
)

//go:embed nflows/*.nflow
var fixturesFS embed.FS

const (
	ID                = "sandbox"
	defaultEngineName = "docker"
)

func init() {
	compiler.Register(ID, Bundle)
}

type GlobalOptions struct {
	Engine             string        `nflow:"engine"       default:"docker"`
	Workspace          string        `nflow:"workspace"    default:".sandbox"`
	WorkspaceStateRoot string        `nflow:"workspace_state_root"`
	Image              string        `nflow:"image"`
	AllowedExecutables string        `nflow:"allowed_executables"`
	AllowedEnvKeys     string        `nflow:"allowed_env_keys"`
	CacheDir           string        `nflow:"cache_dir"`
	CacheMaxMB         int64         `nflow:"cache_max_mb" default:"5120"`
	GoCacheRoot        string        `nflow:"gocache_root"`
	GoCacheMaxBytes    int64         `nflow:"gocache_max_bytes"`
	GoCacheMaxInodes   int64         `nflow:"gocache_max_inodes"`
	GoCacheMode        string        `nflow:"gocache_mode" default:"quota"`
	NoCache            bool          `nflow:"no_cache"`
	StaleContainerAge  time.Duration `nflow:"stale_container_age" default:"24h"`
	MaxSandboxes       int           `nflow:"max_sandboxes" default:"3"`

	// Deprecated: retained for configuration compatibility and ignored. The
	// docker/podman engines fail closed when their runtime is unavailable.
	AllowLocalFallback bool `nflow:"allow_local_fallback"`

	// EnforcePolicy enables the static policy. Default true.
	EnforcePolicy bool `nflow:"enforce_policy" default:"true"`

	// AllowBridgeNetwork opts into unrestricted bridge egress on Docker/Podman.
	AllowBridgeNetwork bool `nflow:"allow_bridge_network"`

	// Dynamic images are runtime request data. They are disabled by default;
	// a host opting in controls patterns and resource ceilings here.
	DynamicImages             bool    `nflow:"dynamic_images"`
	AllowedImages             string  `nflow:"allowed_images"`
	AllowImageTags            bool    `nflow:"allow_image_tags" default:"true"`
	RequireImageDigest        bool    `nflow:"require_image_digest"`
	DynamicAllowedExecutables string  `nflow:"dynamic_allowed_executables"`
	DynamicMaxMemoryMB        int     `nflow:"dynamic_max_memory_mb" default:"4096"`
	DynamicMaxCPUs            float64 `nflow:"dynamic_max_cpus" default:"4"`
	DynamicMaxPids            int     `nflow:"dynamic_max_pids" default:"512"`
	AllowedWorkspaceRoots     string  `nflow:"allowed_workspace_roots"`
}

// BlobRef is the Flow-facing name for a provider-neutral xfile.Ref.
type BlobRef = xfile.Ref

// RunReq is the input schema for generic and named sandbox execution. Command
// may be a bare allowlisted executable or a path such as "./bin/app" relative
// to the session workspace; engines verify workspace executables at runtime.
type RunReq struct {
	Command string             `json:"command" validate:"required"`
	Args    []string           `json:"args,omitempty"`
	Env     []string           `json:"env,omitempty"`
	Stdin   string             `json:"stdin,omitempty"`
	Files   map[string]BlobRef `json:"files,omitempty"`
	Timeout int                `json:"timeout_seconds,omitempty"`
}

// Bundle builds the standard Sandbox Flow bundle. File references use a resolver
// from the action context when available; without one, file-reference requests fail.
func Bundle(raw map[string]string) compiler.Bundle {
	return BundleWithFileResolver(raw, nil)
}

// BundleWithFileResolver builds a Sandbox Flow bundle whose file references
// are resolved by the explicitly supplied provider. If resolver is nil, the
// action uses a resolver carried by its context when available; otherwise
// file-reference requests fail. The resolver receives the request context so it
// can authorize using kernel/xctx scope.
func BundleWithFileResolver(raw map[string]string, resolver xfile.Resolver) compiler.Bundle {
	return bundleWithOutputCallbacks(raw, resolver, sandbox.OutputCallbacks{})
}

// BundleWithOutputCallbacks builds a Sandbox Flow bundle that forwards live
// stdout/stderr chunks from engines implementing sandbox.StreamingEngine. If
// either callback is non-nil and the selected engine lacks that interface,
// execution actions return an error. A nil resolver falls back to one carried by
// the action context; file-reference requests fail if neither provides a resolver.
// The supplied callbacks are reused across actions and runs; calls may overlap
// across streams and concurrent executions, so shared state must be synchronized.
func BundleWithOutputCallbacks(raw map[string]string, resolver xfile.Resolver, callbacks sandbox.OutputCallbacks) compiler.Bundle {
	return bundleWithOutputCallbacks(raw, resolver, callbacks)
}

// BundleWithGoCacheBackend builds a bundle with the host-provided, trusted
// quota backend required by Docker and Podman. The Flow options must include
// gocache_root, gocache_max_bytes, and gocache_max_inodes; without this backend,
// container engines fail closed during startup. Flow options are per bundle, so
// a host manager that creates multiple bundles/engines must pass the same cache
// root, limits, and backend to each one to share a single store. Bundles are not
// coordinated by a process-global cache singleton.
func BundleWithGoCacheBackend(raw map[string]string, backend sandbox.GoCacheQuotaBackend) compiler.Bundle {
	return bundleWithOptionsAndBackend(raw, nil, sandbox.OutputCallbacks{}, backend)
}

func bundleWithOutputCallbacks(raw map[string]string, resolver xfile.Resolver, callbacks sandbox.OutputCallbacks) compiler.Bundle {
	return bundleWithOptionsAndBackend(raw, resolver, callbacks, nil)
}

func bundleWithOptionsAndBackend(raw map[string]string, resolver xfile.Resolver, callbacks sandbox.OutputCallbacks, backend sandbox.GoCacheQuotaBackend) compiler.Bundle {
	global, err := compiler.Decode[GlobalOptions](raw)
	if err != nil {
		panic("sandbox bundle: " + err.Error())
	}

	engine, err := buildEngine(global, backend)
	if err != nil {
		kind := xerr.KindFrom(err)
		if kind != xerr.KindUnavailable && kind != xerr.KindBadRequest {
			panic("sandbox bundle: " + err.Error())
		}
		engineName := global.Engine
		if engineName == "" {
			engineName = defaultEngineName
		}
		engineError := err
		if kind == xerr.KindUnavailable {
			engineError = unavailableStartupError(engineName, err)
		}
		engine = startupErrorEngine{
			name: engineName + "-sandbox-engine",
			err:  engineError,
		}
	}

	engineName := global.Engine
	if engineName == "" {
		engineName = defaultEngineName
	}
	var policy sandbox.Policy = sandbox.StaticPolicy{
		AllowBridgeNetwork: global.AllowBridgeNetwork,
		Engine:             engineName,
	}
	if !global.EnforcePolicy {
		policy = sandbox.PermissivePolicy{}
	}
	workspaceManager, workspaceErr := sandbox.NewRunWorkspaceManagerWithStateRoot(global.Workspace, global.WorkspaceStateRoot, engine, policy)

	execAction := buildGenericExec(engine, policy, global, resolver, callbacks)
	dynamicExecAction := buildDynamicExec(engine, policy, global, resolver, callbacks)
	capabilityAction := buildCapabilities(engine, policy, genericProfile(global), "sandbox.capabilities")
	workspaceActions := buildRunWorkspaceActions(workspaceManager, workspaceErr, genericProfile(global))
	sessionActions := buildSessionActions(engine)

	lib := action.Library{
		Name:        ID,
		Description: "Sandboxed execution and run-scoped workspace lifecycle via Docker, Podman, in-process, or mock engines",
		Actions:     append(append([]action.AnyAction{execAction, dynamicExecAction, capabilityAction}, sessionActions...), workspaceActions...),
	}
	shutdowns := []compiler.ShutdownFunc{}
	if workspaceManager != nil {
		shutdowns = append(shutdowns, runWorkspaceShutdown(workspaceManager))
	}
	shutdowns = append(shutdowns, engineShutdown(engine))

	return compiler.Bundle{
		ID:          ID,
		Libraries:   []action.Library{lib},
		Directives:  []compiler.Directive{newSandboxDirective()},
		Materialize: materialize(engine, policy, resolver, callbacks),
		Shutdowns:   shutdowns,
		SelfTest:    selftest,
		Fixtures:    fixturesFS,
	}
}

func buildEngine(global GlobalOptions, backend sandbox.GoCacheQuotaBackend) (sandbox.Engine, error) {
	if global.AllowBridgeNetwork && global.Engine != "" && global.Engine != defaultEngineName && global.Engine != "podman" {
		return nil, xerr.BadRequest("sandbox: allow_bridge_network requires the docker or podman engine")
	}

	switch global.Engine {
	case "", defaultEngineName:
		engine, err := docker.NewSandboxEngine(docker.Config{
			WorkspaceDir:       global.Workspace,
			DefaultImage:       global.Image,
			GoCache:            sharedGoCacheConfig(global, backend),
			CacheDir:           global.CacheDir,
			CacheMaxBytes:      global.CacheMaxMB << 20,
			DisableCache:       global.NoCache,
			StaleContainerAge:  global.StaleContainerAge,
			AllowBridgeNetwork: global.AllowBridgeNetwork,
			MaxSessions:        global.MaxSandboxes,
		})
		if err != nil {
			return nil, err
		}
		return engine, nil
	case "podman":
		engine, err := podman.NewSandboxEngine(podman.Config{
			WorkspaceDir:       global.Workspace,
			DefaultImage:       global.Image,
			GoCache:            sharedGoCacheConfig(global, backend),
			StaleContainerAge:  global.StaleContainerAge,
			AllowBridgeNetwork: global.AllowBridgeNetwork,
			MaxSessions:        global.MaxSandboxes,
		})
		if err != nil {
			return nil, err
		}
		return engine, nil
	case "inprocess":
		return sandbox.NewInProcessEngine(global.Workspace), nil
	case "mock":
		return sandbox.NewMockSandbox(), nil
	default:
		return nil, errUnknownEngine(global.Engine)
	}
}

func sharedGoCacheConfig(global GlobalOptions, backend sandbox.GoCacheQuotaBackend) sandbox.GoCacheConfig {
	return sandbox.GoCacheConfig{
		Root: global.GoCacheRoot, Mode: sandbox.GoCacheMode(global.GoCacheMode),
		MaxBytes:  global.GoCacheMaxBytes,
		MaxInodes: global.GoCacheMaxInodes, QuotaBackend: backend,
	}
}
