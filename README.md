# Nexss Sandbox

<small>Nexss Flow 🌀 ready</small>

<!-- project-status -->

[![CI](https://github.com/nexssp/sandbox/actions/workflows/ci.yml/badge.svg)](https://github.com/nexssp/sandbox/actions/workflows/ci.yml)
[![Latest tag](https://img.shields.io/github/v/tag/nexssp/sandbox?sort=semver&label=latest%20tag)](https://github.com/nexssp/sandbox/tags)
[![Go Reference](https://pkg.go.dev/badge/github.com/nexssp/sandbox.svg)](https://pkg.go.dev/github.com/nexssp/sandbox)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

<!-- /project-status -->

Nexss Sandbox provides a Go `sandbox.Engine` contract for command execution, workspace file access, and reset/close lifecycle. Docker, Podman, in-process, and mock engines implement the same interface; their isolation properties differ.

> **Important:** `StaticPolicy` validates profiles, commands, environment keys, and file writes; it is not an operating-system security boundary. The `inprocess` engine executes commands directly on the host and is for trusted use only. Docker and Podman now isolate containers and host workspaces by session and fail rather than running commands on the host when the runtime is unavailable. Their runtime-backed isolation has not been verified here, so do not treat this package as hardened isolation for untrusted code.

## Architecture

```
Go host / Nexss Flow
          │
          ▼
  sandbox.Engine contract
  ├── docker      container-backed workspace
  ├── podman      Podman-backed workspace
  ├── inprocess   direct host execution; trusted use only
  └── mock        deterministic test double
          │
          ├── command execution and bounded results
          └── workspace file operations and session lifecycle
```

## Install

Requires **Go 1.26.9 or newer**.

```
go get github.com/nexssp/sandbox@latest
```

The repository depends on Nexss Flow and Nexss Kernel for its Flow bundle and action integration.

## Engines

| Engine | Intended use | Notes |
| --- | --- | --- |
| `docker` | Container-backed command execution | Uses one long-lived container and workspace per session. |
| `podman` | Podman-backed execution | Supports rootless setups; uses one long-lived container and workspace per session. |
| `inprocess` | Trusted local command execution | Runs programs on the host; profile resource limits do not isolate the process. |
| `mock` | Unit tests and deterministic test fixtures | A pure-Go fake; it recognizes a small set of commands such as `ls`, `cat`, `go`, and `gofmt`. |

### Container lifecycle

In the Flow CLI, the runner host closes the bundle-owned engine after the outer invocation finishes. Other hosts must adopt the bundle and run its shutdown lifecycle for the same cleanup guarantee. Docker and Podman `Close` remove the engine's containers but preserve the mounted workspace; `Reset` remains the explicit destructive operation. If a process crashes before `Close`, the next engine startup checks only Sandbox-labeled containers for the same workspace, host, and user, and only when the runtime uses a local Unix socket or named pipe. TCP/HTTP(S) endpoints—including loopback, which may be a tunnel to a remote daemon—and unrecognized endpoints are not pruned automatically. A container is removed only after the configured age (24 hours by default) and after acquiring its OS-level lease; active containers, containers with uncertain ownership, and legacy unlabeled containers are left alone. The workspace is never removed by this fallback.

Set `stale_container_age` in the Sandbox `@require` options to a Go duration such as `"48h"`; zero selects the 24-hour default, and negative values are rejected by the Docker and Podman engine configuration.

### Persistent shared Go cache

Docker and Podman require an explicit `sandbox.GoCacheConfig`: an absolute, pre-existing `Root`, positive `MaxBytes` and `MaxInodes`, and a trusted `GoCacheQuotaBackend`. The root must be Sandbox-owned and on a separately provisioned, quota-capable filesystem distinct from the filesystem containing the active host `GOCACHE`. The trusted host provisioner must attest both that separation and the requested byte/inode hard limits; Sandbox also rejects canonical path overlap and same-directory identities, including exact bind-mounted aliases. These path checks cannot prove every possible bind-mount relationship, so the dedicated-filesystem attestation is a required precondition, not an optional defense. No cache directory, loopback filesystem, tmpfs, or host-cache fallback is created. If the filesystem cannot verify both quotas and separation, engine startup fails closed.

Production blocker: this host has no real quota provider or dedicated quota-capable filesystem provisioned for this cache. Do not enable this cache in production until both are provisioned and the trusted host backend verifies them; until then, startup remains fail-closed.

The host supplies the privileged quota backend. Its `ApplyAndVerify` implementation must configure and verify both hard limits for the exact existing directory without leaving a partial limit applied; it must not create or mount a loopback filesystem. The host manager must reuse the same `Root`, `MaxBytes`, `MaxInodes`, and trusted backend for every Docker/Podman engine it owns; the same root is how those engines share the single Sandbox-wide store. `nexssflow.GlobalOptions` are per bundle, so every bundle created by one manager must receive the same cache root and limits together with the same backend. Independent configurations are not centrally detected or rejected, and this library intentionally has no process-global cache singleton. Changing the root or backend requires stopping the manager and its owned containers/services, provisioning the new root, and recreating the engines. This API applies changed limits at engine startup only, so limit changes also require an engine restart. `/nexss-gocache` is fixed inside containers, and `GOCACHE` is Sandbox-managed: it is injected for commands and preview services, so do not list it in `allowed_env_keys` or pass caller overrides. The same host root is mounted by command containers and Docker preview services.

`nexssflow.GlobalOptions` exposes `gocache_root`, `gocache_max_bytes`, and `gocache_max_inodes` with no defaults. A host embedding Flow must construct the bundle with `BundleWithGoCacheBackend` and its trusted provisioner; when it creates multiple bundles, it must supply the same values and backend to each. The ordinary registered bundle has no privileged backend and therefore keeps Docker/Podman startup fail-closed. Configured container images must provide `/bin/sh` with a working POSIX `test` builtin so Sandbox can verify cache read/write/search access as the configured container user. Images without that probe support fail closed with an actionable error and the newly started container/service is cleaned up. `cache_max_mb` configures Docker image-layer caching and is unrelated to Go's build cache.

### Offline Go modules

Docker and Podman commands and Docker-managed preview services receive manager-owned Go settings: `GOMODCACHE=/dev/null`, `GOPROXY=off`, `GOSUMDB=off`, `GOTOOLCHAIN=local`, and `GOFLAGS=-mod=vendor`. Callers cannot override these settings. Container builds must use the standard library or dependencies already present in `vendor`; missing or unvendored dependencies fail closed without module downloads. Flags such as `-mod=mod` and versioned `go install` cannot enable dependency resolution under this policy. Host and in-process execution are unchanged.

## Go API

The common `sandbox.Engine` contract covers command execution, workspace file operations, and session lifecycle. `Profile.ApplyDefaults` supplies request limits and execution defaults; direct callers should explicitly validate requests with a policy before running them. For example:

```go
import (
    "context"
    "fmt"

    "github.com/nexssp/sandbox"
    "github.com/nexssp/sandbox/docker"
)

func runTests(ctx context.Context, quotaBackend sandbox.GoCacheQuotaBackend) error {
    engine, err := docker.NewSandboxEngine(docker.Config{
        WorkspaceDir: ".sandbox",
        DefaultImage: "golang:1.26-alpine",
        GoCache: sandbox.GoCacheConfig{
            Root: "/var/lib/nexss-sandbox/gocache",
            MaxBytes: 5 << 30,
            MaxInodes: 500_000,
            QuotaBackend: quotaBackend,
        },
    })
    if err != nil {
        return err
    }
    defer engine.Close()

    profile := sandbox.Profile{
        Name:               "builder",
        Image:              "golang:1.26-alpine",
        MemoryMB:           2048,
        CPUs:               2.0,
        PidsLimit:          512,
        NetworkMode:        "none",
        ReadOnlyRootFS:     true,
        AllowedExecutables: []string{"go", "git", "gofmt"},
    }
    profile.ApplyDefaults()

    policy := sandbox.StaticPolicy{}
    if err := policy.ValidateProfile(profile); err != nil {
        return err
    }
    command := sandbox.Command{Argv: []string{"go", "test", "./..."}}
    if err := policy.ValidateCommand(profile, command); err != nil {
        return err
    }

    result, err := engine.Run(ctx, "session-1", profile, command)
    if err != nil {
        return err
    }
    if result.ExitCode != 0 {
        return fmt.Errorf("go test failed with exit code %d: %s", result.ExitCode, result.Stderr)
    }
    return nil
}
```

`ExecutionResult` reports `ExitCode`, `Stdout`, `Stderr`, `Duration`, whether output was `Truncated`, and `CgroupLimits`. The `cgroup_limits` object has `cpu`, `memory`, and `pids` booleans; each reports whether that limit was actually applied for the execution. The Flow `sandbox.exec` action also returns `passed` and a string `duration`. An engine's `Run` method does not itself apply `StaticPolicy`; the Flow action validates its requests, while direct Go callers are responsible for applying policy checks.

## Nexss Flow 🌀 integration

The `nexssflow` bundle provides the generic `sandbox.exec` action and the `@sandbox NAME { ... }` directive for named profiles (for example, `sandbox.builder`). `sandbox.exec` uses the profile configured in `@require`; named actions use their own declared profile. The default static policy requires a profile image and executable allowlist. Bundle options also select the engine, workspace, cache, environment allowlist, and policy behavior.

The `as <alias>` form of `@require` is supported. This Docker example shows the generic action and a named profile; it requires an available Docker runtime. Keep the named profile image aligned with the global image because each session's long-lived container uses the configured default image and does not switch images per profile.

```
@require github.com/nexssp/sandbox/nexssflow as sb {
  engine: "docker",
  workspace: ".sandbox",
  image: "golang:1.26-alpine",
  gocache_root: "/var/lib/nexss-sandbox/gocache",
  gocache_max_bytes: 5368709120,
  gocache_max_inodes: 500000,
  stale_container_age: "24h",
  allowed_executables: "go, git, gofmt"
}

@sandbox builder {
  image: "golang:1.26-alpine",
  memory_mb: 2048,
  cpus: 2.0,
  allowed_executables: "go, git, gofmt"
}

{ command: "go", args: ["test", "./..."] } -> sb.builder
{ command: "go", args: ["test"] } -> sb.exec
```

This compact integration example uses the deterministic mock engine. It exercises both the named and generic actions without starting a container or running a host command:

```
@require github.com/nexssp/sandbox/nexssflow as sb {
  engine: "mock",
  workspace: ".sandbox_flow",
  enforce_policy: "false"
}
@sandbox builder { image: "golang:1.26-alpine", memory_mb: 2048, cpus: 2.0 }

{ command: "go", args: ["test", "./..."] } -> sb.builder
{ command: "go", args: ["test"] } -> sb.exec
```

The result includes `exit_code`, `stdout`, `stderr`, `duration`, `truncated`, `cgroup_limits`, and `passed`. `cgroup_limits` contains `cpu`, `memory`, and `pids` booleans; a `false` value means that requested resource limit was not enforced. With the default policy enabled, the global `@require` profile used by `sb.exec` must also set `image` and `allowed_executables`. `enforce_policy: "false"` is shown only to keep the mock fixture minimal; do not disable policy for untrusted inputs. The `mock` engine is a deterministic test double, not a command-execution sandbox.

### Running project-built executables

To run a binary built into a session workspace, use its workspace-relative path as `command`, for example `{ command: "./bin/project-api", args: ["--version"] } -> sb.exec`. No language-specific or server-specific allowlist entry is needed. `StaticPolicy` accepts only canonical relative executable paths; before execution, Docker, Podman, and InProcess use `os.Root` to verify that the target resolves inside that session workspace to a regular file. Unix-like hosts also require an execute permission bit. Windows does not expose Unix execute bits through `os.FileMode`: InProcess accepts only `.exe` or `.com` workspace binaries, while Docker and Podman leave final launchability to the container after checking file type and workspace confinement. Absolute paths used as workspace executables, `..` traversal, and symlinks escaping the workspace are rejected. Bare command names such as `go` remain subject to the profile's existing `allowed_executables` list. Docker `ExecAdvanced` and `StartService` apply the same check to relative workspace paths; `ExecAdvanced` retains its legacy support for container-absolute commands outside `/workspace`. Arguments remain separate argv entries and are not interpolated into a shell command. Custom execution engines that launch path-like executables must call `sandbox.ValidateWorkspaceExecutable`; the deterministic mock rejects workspace binaries because it cannot verify or execute them. This check does not make the trusted-only InProcess engine an isolation boundary.

### Workspace files and typed references

Host-side workspace reads and writes use `WorkspaceFS` backed by Go's `os.Root`, confining paths and installing writes atomically. Docker and Podman give each session its own container and workspace directory. The default session uses `<workspace>` directly for backward compatibility; named sessions live under `<workspace>/.sessions/<sha256(sessionID)>`. `Reset` removes only the selected session's container and workspace. For the default session, `Reset("")` removes everything under the base workspace directory. Flow `sandbox.exec` accepts `files` as a map from workspace-relative destination paths to typed `xfile.Ref` values (`nexssflow.BlobRef` is an alias); it does not take inline file contents as file references. Provider and object IDs are opaque and are never interpreted as local paths.

### Persistent run-workspace selectors

`RunWorkspaceManager.Resolve` and the Flow action `sandbox.workspace.resolve` map a trusted, stable `workspace_id` to the existing persistent workspace record and Engine session. The ID is domain-separated and hashed together with its authorized namespace—tenant plus user for user scope, or tenant plus group for group scope—into a stable opaque `ws2_` lifecycle handle; no path is derived from it and no second workspace store is created. Use distinct IDs for separate Agents. The default scope is `user`, so a later run for the same tenant/user can resume that selector's session without reusing the prior execution ID. The host must keep the ID stable for the intended Agent; Kernel context supplies tenant/user authorization, but Sandbox cannot infer Agent identity or persist the host's Agent-to-ID mapping.

```nflow
{ workspace_id: "trusted-agent-workspace-id" } -> sandbox.workspace.resolve
```

For explicit sharing, pass the same real ID with `scope: "group"` and a real `group_id`; every caller must carry `sandbox.workspace.group:<group-id>`. User- and group-scoped selectors are separate namespaces, even when their raw IDs match. `workspace_id` selects a workspace but is not authorization, so it must come from trusted host input rather than model-controlled data. The resolved lifecycle handle is then used by the existing claim/read/write/run/finish actions. Claims retain the manager's host-local OS lease and fencing counter: this prevents concurrent writers among managers on the same host, but is not a distributed lock for independent hosts.

File references remain fail-closed unless the host explicitly supplies an authorized `xfile.Resolver`. Storage's `BlobStore` implements that resolver contract; the host can add the provider binding to its Flow bundle set before building the runner configuration:

```go
storageFiles := storageflow.WithBlobStoreFileResolver(
    compiler.Bundle{ID: "app.storage-files"},
    ref.Provider, // provider from a trusted Storage-generated reference
    blobs,
)
bundles = append(bundles, storageFiles) // bundles also includes Sandbox and normal app bundles
cfg, err := runner.BuildConfig(bundles)
```

The standard `@require` Sandbox bundle remains unchanged and does not discover or enable Storage automatically. This explicit provider-scoped binding makes the selected BlobStore available to Sandbox's existing request-context resolver; each `Open` is still authorized by Storage using the authenticated caller and tenant. A reference is not a capability. The binding applies to references for the provider, not just one object, so avoid registering multiple stores with the same provider unless their resolution order is intentional. Without a binding, file references continue to fail closed with unavailable.

Sandbox validates the destination path and resolver identity, checks any expected version, size, and SHA-256 digest, enforces `MaxFileBytes`, stages and verifies resolved content, and only then installs it into the execution workspace. Keep the static profile/command policy enabled for untrusted inputs and use a real isolated engine; the in-process engine is not an isolation boundary.

Runnable ecosystem examples now live in the [Nexss examples repository](https://github.com/nexssp/examples).

## Policy and enforcement boundary

`StaticPolicy` is the default policy used by the Flow bundle. It rejects:

- Profiles without a name, image, positive resource and request bounds, or an executable allowlist; profiles use `NetworkMode: "none"` by default and a read-only root filesystem. The only network opt-in is `bridge`, enabled by the host's `allow_bridge_network: "true"` `@require` option and only for Docker or Podman.

- Commands with no argv, too many arguments, a bare executable outside the profile allowlist, an absolute or traversal workspace path, NUL bytes, or an argument longer than `MaxCommandArgBytes`. A canonical relative executable path is accepted by the static policy, then checked by the runtime engine against the session workspace before launch.

- Environment entries that are malformed, contain NUL bytes, or use a key not listed in `AllowedEnvKeys`.

- File writes with an empty or absolute path, a `..` path component, a negative size, or a payload larger than `MaxFileBytes`.

`PermissivePolicy` disables these checks. In Flow, `enforce_policy: "false"` selects it; use that only with trusted, hermetic fixtures whose inputs have already been vetted. Direct Go callers must invoke the policy checks themselves if they need request validation.

> **Bridge networking is unrestricted.** `allow_bridge_network: "true"` is an explicit host-level opt-in, and a named profile must separately set `network_mode: "bridge"`. It creates a persistent Docker/Podman bridge-connected container with ordinary outbound connectivity; this implementation does **not** enforce hostname allowlists or filter destinations, protocols, or ports. The opt-in is therefore not suitable where policy requires host-allowlisted egress. Use `network_mode: "none"` unless unrestricted bridge access is an accepted risk, and enforce any required egress allowlist outside Sandbox (for example, with a verified network policy/proxy) before enabling it. Container sessions keep their initial network mode and cannot switch modes in place. `inprocess` and `mock` are not eligible for this opt-in.

```nflow
@require github.com/nexssp/sandbox/nexssflow { engine: "docker", image: "golang:1.26-alpine", allow_bridge_network: "true" }
@sandbox builder { image: "golang:1.26-alpine", network_mode: "bridge", allowed_executables: "git,go,uname" }

{ command: "git", args: ["clone", "https://github.com/nexssp/sandbox.git"] } -> sandbox.builder
```

The boolean is a host bundle option; omitting it leaves the runtime unable to create a bridge-connected profile. The profile still passes through the normal executable, environment, argument, workspace, and resource policy checks.

The fixed `sandbox.capabilities` action (or `sandbox.<profile>.capabilities` for a named profile) has no input fields. It runs only `uname -sm` inside a Docker/Podman container, requires `uname` in the selected profile's executable allowlist, and returns the machine string plus the declared image/resource/network profile. Its execution deadline is at most 5 seconds and its captured probe output at most 512 bytes, further capped by the profile's own bounds. This is container/kernel metadata, not a host inventory or a guarantee of runtime enforcement.

> **Enforcement boundary:** Policy checks validate requests; they do not isolate command execution. The host-side `ReadFile` and `WriteFile` operations use `WorkspaceFS` backed by Go's `os.Root`, rejecting lexical and symlink escapes and installing writes atomically. The Flow `sandbox.exec` action applies `MaxWallTime` to each run and caps a requested timeout at the profile limit. Docker's normal `Engine.Run` bounds captured stdout and stderr independently by `MaxOutputBytes`; that bound does not cover Docker `ExecAdvanced` or Podman's output capture. Docker and Podman mount each session's host workspace read-write and do not switch the container image for each named profile. At container creation, both engines explicitly replace the image's configured `ENTRYPOINT` with a minimal idle process (`tail -f /dev/null` for Docker; `sleep infinity` for Podman), so image entrypoint code cannot run before command-time limit updates. This startup process is not itself subject to the requested per-command cgroup limits. Resource-update failures abort commands except for explicitly recognized unsupported limits. Docker proceeds without CPU, memory, or PID limits only when the daemon reports both `CgroupDriver=none` and the `name=rootless` security option. Podman attempts each requested limit against the target container; a controller-specific missing-cgroup diagnostic is reported as unenforced while other limits are still attempted, and unrecognized update errors abort the command. Check `cgroup_limits` on each result: a `false` controller value means the limit is not enforced, so treat that execution as resource-unbounded for that limit. The legacy `AllowLocalFallback` option is ignored. Runtime-backed isolation has not been verified here; do not use `inprocess` for untrusted commands or treat Docker/Podman as hardened isolation until tested against real runtimes and remaining enforcement gaps are closed.

## Profile defaults

`Profile.ApplyDefaults()` fills in defaults for fields used by the engines. Explicit resource values in your profile override the corresponding positive-valued defaults; `ReadOnlyRootFS` is set to `true`.

| Field | Default |
| --- | --- |
| `MemoryMB` | `1024` |
| `CPUs` | `1.0` |
| `NetworkMode` | `"none"` |
| `User` | Current effective `<uid>:<gid>` (or `1000:1000` when unavailable) |
| `Workspace` | `"/workspace"` |
| `PidsLimit` | `64` |
| `MaxWallTime` | `2m` |
| `MaxOutputBytes` | `1 MiB` |
| `MaxFileBytes` | `5 MiB` |
| `MaxCommandArgs` | `64` |
| `MaxCommandArgBytes` | `32 KiB` |
| `ReadOnlyRootFS` | `true` |

These are request/profile defaults, not proof that a backend enforces those restrictions as an OS-level boundary.

## Engine contract

Every engine implements the common lifecycle and workspace interface:

```go
type Engine interface {
    Name() string
    Run(ctx context.Context, sessionID string, profile Profile, command Command) (ExecutionResult, error)
    WriteFile(ctx context.Context, sessionID string, profile Profile, relativePath string, content []byte) error
    ReadFile(ctx context.Context, sessionID string, profile Profile, relativePath string) ([]byte, error)
    Reset(ctx context.Context, sessionID string) error
    Close() error
}
```

`Provider` is an optional extension for filesystem introspection (`Stat`, `ListDir`, `OpenStream`) and long-lived background processes (`SpawnBackground`). The bundled engines do not implement this cross-engine interface today; use engine-specific APIs where available.

## Packages

| Package | Purpose |
| --- | --- |
| [`sandbox`](.) | Engine, profile, command/result types, policies, mock and in-process engines, and confined workspace operations. |
| [`docker`](docker/) | Docker engine and workspace cache support. |
| [`podman`](podman/) | Podman engine adapter. |
| [`nexssflow`](nexssflow/) | Flow bundle, named sandbox directive, execution action, and embedded fixtures. |

## Development

Install [Task](https://taskfile.dev), then run the repository's test task or CI gate:

```
task test
task test -- ./docker
task ci
```

`task test` runs the short test suite; pass a package after `--` to limit it. `task ci` runs lint and uncached race tests, as defined in `Taskfile.yml`. The tests use fakes or harmless local fixtures and do not require a model or container daemon. Passing tests does not verify Docker or Podman isolation against a real runtime.

## Related projects

- [Nexss Flow](https://github.com/nexssp/flow) — Flow language and runtime.

- [Nexss Kernel](https://github.com/nexssp/kernel) — typed actions and request context.

- [Nexss Storage](https://github.com/nexssp/storage) — storage adapters that can provide scoped file references.
