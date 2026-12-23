package docker

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nexssp/kernel/xerr"

	"github.com/nexssp/sandbox"
	"github.com/nexssp/sandbox/internal/gocache"
	"github.com/nexssp/sandbox/internal/gopolicy"
	"github.com/nexssp/sandbox/internal/runtimecleanup"
	"github.com/nexssp/sandbox/internal/streaming"
)

const (
	defaultOutputLimit = 1 << 20
	defaultSessionKey  = "default"
	dockerProbeTimeout = 5 * time.Second
)

type ExecCommandReq struct {
	Command   string   `json:"command"`
	Args      []string `json:"args"`
	Ephemeral bool     `json:"ephemeral,omitempty"`
	Detach    bool     `json:"detach,omitempty"`
	Ports     []string `json:"ports,omitempty"`
	Image     string   `json:"image,omitempty"`
	Network   bool     `json:"network,omitempty"`
}

type ContainerInspectInfo struct {
	Name         string                    `json:"name"`
	Status       string                    `json:"status"`
	Image        string                    `json:"image"`
	Mount        string                    `json:"mount"`
	Processes    []string                  `json:"processes"`
	CPUs         string                    `json:"cpus"`
	Memory       string                    `json:"memory"`
	PIDs         string                    `json:"pids"`
	CgroupLimits sandbox.CgroupLimitStatus `json:"cgroup_limits"`
}

// ExecRecord describes a single stage of a sandboxed docker exec.
// It is emitted to the optional event handler during streaming and at
// completion.
type ExecRecord struct {
	Command   string        `json:"command"`
	Args      []string      `json:"args"`
	ExitCode  int           `json:"exit_code"`
	Stdout    string        `json:"stdout"`
	Stderr    string        `json:"stderr"`
	Duration  time.Duration `json:"duration"`
	Image     string        `json:"image"`
	Container string        `json:"container"`
	Started   bool          `json:"started"`
	Stream    string        `json:"stream,omitempty"`
	Line      string        `json:"line,omitempty"`
}

type Config struct {
	WorkspaceDir string
	DefaultImage string
	// GoCache must use the host manager's shared root and quota policy across all
	// Docker/Podman engines it owns; independent engine configs are not coordinated.
	GoCache sandbox.GoCacheConfig
	// AllowBridgeNetwork explicitly permits unrestricted bridge egress. The
	// engine's empty-ID default session is initialized with network mode "none";
	// use a non-empty session ID when a bridge-connected session is required.
	AllowBridgeNetwork bool
	// EgressAllowHosts enables an allowlist-only HTTP(S) egress proxy for
	// sessions using network mode "allowlist". Only Docker is supported.
	EgressAllowHosts []string
	EgressAllowPorts []int
	// EgressProxyImage is the Linux image providing /egress-proxy. It must be
	// prebuilt by the host (see cmd/egress-proxy/Dockerfile); the sandbox
	// library never embeds or ships compiled helper binaries.
	EgressProxyImage string
	// Deprecated: retained for source compatibility and ignored. Docker-backed
	// execution never falls back to running commands on the host.
	AllowLocalFallback bool
	EventHandler       func(ExecRecord)

	CacheDir          string        // empty = default under WorkspaceDir
	CacheMaxBytes     int64         // <=0 = 5 GiB
	DisableCache      bool          // skip docker commit/save caching
	StaleContainerAge time.Duration // zero = 24 hours; negative is invalid
	MaxSessions       int           // <=0 means unlimited
}

// SandboxEngine is the docker-backed implementation of sandbox.Engine.
type SandboxEngine struct {
	lifecycleMu        sync.RWMutex
	closed             bool
	mu                 sync.RWMutex
	workspaceDir       string
	goCacheDir         string
	defaultImage       string
	allowBridgeNetwork bool
	egressAllowHosts   []string
	egressAllowPorts   []int
	egressProxyImage   string
	egressMu           sync.Mutex
	egress             *dockerEgress
	containerName      string
	runCount           int
	activeServers      []string
	serviceMu          sync.Mutex
	// serviceHostOS overrides runtime.GOOS for managed-service tests; empty uses the actual host OS.
	serviceHostOS  string
	services       map[string]*managedService
	eventHandler   func(ExecRecord)
	cache          *CacheManager
	sessions       map[string]*sandboxSession
	maxSessions    int
	activeSessions int

	resourceLimitProbeMu      sync.Mutex
	resourceLimitProbeCached  bool
	resourceLimitsUnsupported bool
}

type sandboxSession struct {
	mu                  sync.Mutex
	containerName       string
	workspaceDir        string
	networkMode         string
	image               string
	workspaceOverridden bool
	externalWorkspace   bool
	containerCreated    bool
	cgroupLimits        sandbox.CgroupLimitStatus
	resourceMemoryMB    int
	resourceCPUs        float64
	resourcePIDs        int
	limitsConfigured    bool
	lease               *runtimecleanup.Lease
}

func NewSandboxEngine(cfg Config) (*SandboxEngine, error) {
	return newSandboxEngine(cfg, func(ctx context.Context) (string, error) {
		return sandbox.PrepareGoCache(ctx, cfg.GoCache)
	})
}

//nolint:gocyclo // engine startup validates config, prepares caches and prunes owned resources
func newSandboxEngine(cfg Config, prepareGoCache func(context.Context) (string, error)) (*SandboxEngine, error) {
	if cfg.StaleContainerAge < 0 {
		return nil, xerr.BadRequest("stale container age must not be negative")
	}
	if cfg.StaleContainerAge == 0 {
		cfg.StaleContainerAge = runtimecleanup.DefaultStaleContainerAge
	}
	if len(cfg.EgressAllowHosts) > 0 {
		if err := validateEgressOptions(cfg.EgressAllowHosts, cfg.EgressAllowPorts); err != nil {
			return nil, xerr.BadRequest("docker: invalid egress allowlist", err)
		}
		if strings.TrimSpace(cfg.EgressProxyImage) == "" {
			return nil, xerr.BadRequest("docker: allowlist egress requires EgressProxyImage")
		}
		if err := sandbox.ValidateImageReference(cfg.EgressProxyImage); err != nil {
			return nil, xerr.BadRequest("docker: invalid egress proxy image", err)
		}
	}
	if cfg.WorkspaceDir == "" {
		cfg.WorkspaceDir = "workspace"
	}

	absWorkDir, err := filepath.Abs(cfg.WorkspaceDir)
	if err != nil {
		return nil, fmt.Errorf("resolve workspace dir: %w", err)
	}

	if err := os.MkdirAll(absWorkDir, 0o755); err != nil {
		return nil, fmt.Errorf("create workspace dir: %w", err)
	}

	configuredImage := cfg.DefaultImage != ""
	if !configuredImage {
		configuredImage = os.Getenv("SANDBOX_IMAGE") != ""
	}
	image := cfg.DefaultImage
	if image == "" {
		image = os.Getenv("SANDBOX_IMAGE")
	}

	if image == "" {
		image = "golang:1.25-alpine"
	}

	probeCtx, cancelProbe := context.WithTimeout(context.Background(), dockerProbeTimeout)
	if _, err := exec.CommandContext(probeCtx, "docker", "version").Output(); err != nil {
		cancelProbe()
		return nil, xerr.Unavailable("docker daemon is unreachable; host fallback is disabled", err)
	}
	if err := gocache.ValidateLocalRuntime(probeCtx, "docker"); err != nil {
		cancelProbe()
		return nil, xerr.Unavailable("docker shared Go cache requires a local daemon", err)
	}
	goCacheDir, cacheErr := prepareGoCache(probeCtx)
	if cacheErr != nil {
		cancelProbe()
		return nil, xerr.Unavailable("prepare Sandbox shared Go cache", cacheErr)
	}
	cancelProbe()
	cleanupCtx, cancelCleanup := context.WithTimeout(context.Background(), dockerProbeTimeout)
	if err := runtimecleanup.PruneStale(cleanupCtx, "docker", absWorkDir, cfg.StaleContainerAge); err != nil {
		slog.Warn("docker: stale-container cleanup failed; continuing startup", "error", err)
	}
	if err := pruneOrphanEgressNetworks(cleanupCtx, absWorkDir, cfg.StaleContainerAge); err != nil {
		slog.Warn("docker: egress network cleanup failed; continuing startup", "error", err)
	}
	cancelCleanup()

	var b [4]byte

	_, _ = rand.Read(b[:])
	containerName := fmt.Sprintf("nexss-sandbox-%s-%d", hex.EncodeToString(b[:]), time.Now().UnixNano())

	engine := &SandboxEngine{
		workspaceDir:       absWorkDir,
		goCacheDir:         goCacheDir,
		defaultImage:       image,
		allowBridgeNetwork: cfg.AllowBridgeNetwork,
		egressAllowHosts:   cfg.EgressAllowHosts,
		egressAllowPorts:   cfg.EgressAllowPorts,
		egressProxyImage:   cfg.EgressProxyImage,
		containerName:      containerName,
		eventHandler:       cfg.EventHandler,
		activeServers:      make([]string, 0),
		services:           make(map[string]*managedService),
		sessions:           make(map[string]*sandboxSession),
		maxSessions:        cfg.MaxSessions,
	}

	if !cfg.DisableCache {
		cacheDir := cfg.CacheDir
		if cacheDir == "" {
			cacheDir = filepath.Join(absWorkDir, ".jumalu_cache")
		}

		maxBytes := cfg.CacheMaxBytes
		if maxBytes <= 0 {
			maxBytes = 5 << 30 // 5 GiB
		}

		cm, cacheErr := NewCacheManager(cacheDir, maxBytes, true)
		if cacheErr == nil {
			engine.cache = cm
		}
	}

	if configuredImage {
		defaultSession := engine.getSession("")
		defaultSession.mu.Lock()
		ensureErr := engine.ensureWorkspaceContainer(context.Background(), defaultSession, "none", image)
		defaultSession.mu.Unlock()
		if ensureErr != nil {
			closeErr := engine.Close()
			return nil, errors.Join(fmt.Errorf("failed starting sandbox container: %w", ensureErr), closeErr)
		}
	}

	return engine, nil
}

// NewDockerSandboxEngine is retained for compatibility. New code should
// call NewSandboxEngine.
//
// Deprecated: use NewSandboxEngine.
func NewDockerSandboxEngine(cfg Config) (*SandboxEngine, error) {
	return NewSandboxEngine(cfg)
}

func (d *SandboxEngine) Name() string { return "docker-sandbox-engine" }

func (d *SandboxEngine) reserveSessionSlot() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.maxSessions > 0 && d.activeSessions >= d.maxSessions {
		return xerr.BadRequest(fmt.Sprintf("docker: maximum active sandboxes (%d) reached; stop a session first", d.maxSessions))
	}
	d.activeSessions++
	return nil
}

func (d *SandboxEngine) releaseSessionSlot() {
	d.mu.Lock()
	if d.activeSessions > 0 {
		d.activeSessions--
	}
	d.mu.Unlock()
}

// ListSessions implements sandbox.SessionLister for host sandbox UIs.
func (d *SandboxEngine) ListSessions() []sandbox.SessionInfo {
	type entry struct {
		id      string
		session *sandboxSession
	}
	d.mu.RLock()
	entries := make([]entry, 0, len(d.sessions))
	for id, session := range d.sessions {
		entries = append(entries, entry{id: id, session: session})
	}
	d.mu.RUnlock()
	infos := make([]sandbox.SessionInfo, 0, len(entries))
	for _, item := range entries {
		item.session.mu.Lock()
		image := item.session.image
		if image == "" {
			image = d.defaultImage
		}
		networkMode := item.session.networkMode
		if networkMode == "" {
			networkMode = "none"
		}
		id := item.id
		if id == defaultSessionKey {
			id = ""
		}
		infos = append(infos, sandbox.SessionInfo{
			SessionID: id, Container: item.session.containerName, Image: image,
			NetworkMode: networkMode, Workspace: item.session.workspaceDir,
			Active: item.session.containerCreated,
		})
		item.session.mu.Unlock()
	}
	slices.SortFunc(infos, func(left, right sandbox.SessionInfo) int {
		return strings.Compare(left.SessionID, right.SessionID)
	})
	return infos
}

// ConfigureSessionWorkspace binds a session to an existing host workspace
// before its container is created. Reset removes the container but preserves
// this external directory.
func (d *SandboxEngine) ConfigureSessionWorkspace(sessionID, workspaceRoot string) error {
	if workspaceRoot == "" {
		return nil
	}
	release, startErr := d.beginOperation()
	if startErr != nil {
		return startErr
	}
	defer release()
	abs, err := sandbox.CanonicalHostWorkspaceRoot(workspaceRoot)
	if err != nil {
		return fmt.Errorf("docker: %w", err)
	}
	session := d.getSession(sessionID)
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.containerCreated && session.workspaceDir != abs {
		return xerr.BadRequest(fmt.Sprintf("docker: session workspace is fixed at %q, requested %q", session.workspaceDir, abs))
	}
	if session.workspaceOverridden && session.workspaceDir != abs {
		return xerr.BadRequest(fmt.Sprintf("docker: session workspace is fixed at %q, requested %q", session.workspaceDir, abs))
	}
	session.workspaceDir = abs
	session.workspaceOverridden = true
	session.externalWorkspace = true
	return nil
}

func (d *SandboxEngine) Cache() *CacheManager { return d.cache }

func (d *SandboxEngine) beginOperation() (func(), error) {
	d.lifecycleMu.RLock()
	if d.closed {
		d.lifecycleMu.RUnlock()
		return nil, xerr.Shutdown("docker sandbox engine is closed")
	}
	return d.lifecycleMu.RUnlock, nil
}

func (d *SandboxEngine) CommitToCache(ctx context.Context, tool, recipe string) error {
	release, startErr := d.beginOperation()
	if startErr != nil {
		return startErr
	}
	defer release()

	if d.cache == nil || !d.cache.Enabled() {
		return nil
	}

	key := RecipeKey(tool, recipe)
	if d.cache.Has(key) {
		return nil
	}

	_, commitErr := d.cache.CommitAndSave(ctx, d.containerName, key, tool, recipe)
	return commitErr
}

func (d *SandboxEngine) resolveBaseImage(ctx context.Context) string {
	if d.cache == nil || !d.cache.Enabled() {
		return d.defaultImage
	}

	latest, ok := d.cache.Latest()
	if !ok {
		return d.defaultImage
	}

	loadCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	img, err := d.cache.LoadFromDisk(loadCtx, latest.Key)
	if err != nil {
		return d.defaultImage
	}

	return img
}

func sessionIDKey(sessionID string) string {
	if sessionID == "" {
		return defaultSessionKey
	}
	return sessionID
}

func sessionDigest(sessionID string) string {
	sum := sha256.Sum256([]byte(sessionIDKey(sessionID)))
	return hex.EncodeToString(sum[:])
}

func (d *SandboxEngine) getSession(sessionID string) *sandboxSession {
	key := sessionIDKey(sessionID)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sessions == nil {
		d.sessions = make(map[string]*sandboxSession)
	}
	if session, ok := d.sessions[key]; ok {
		return session
	}
	containerName := d.containerName
	if key != defaultSessionKey {
		containerName += "-" + sessionDigest(key)
	}
	workspaceDir := filepath.Join(d.workspaceDir, ".sessions", sessionDigest(key))
	if key == defaultSessionKey {
		workspaceDir = d.workspaceDir
	}
	session := &sandboxSession{
		containerName: containerName,
		workspaceDir:  workspaceDir,
	}
	d.sessions[key] = session
	return session
}

func (d *SandboxEngine) sessionImage(ctx context.Context, session *sandboxSession, requestedImage string) (string, error) {
	requestedImage = strings.TrimSpace(requestedImage)
	if requestedImage != "" {
		if err := sandbox.ValidateImageReference(requestedImage); err != nil {
			return "", fmt.Errorf("docker: %w", err)
		}
		if session.image != "" && session.image != requestedImage {
			return "", xerr.BadRequest(fmt.Sprintf("docker: session image is fixed at %q, requested %q", session.image, requestedImage))
		}
		return requestedImage, nil
	}
	if session.image != "" {
		return session.image, nil
	}
	return d.resolveBaseImage(ctx), nil
}

//nolint:gocyclo // container setup handles network policy, image, cache and resource options together
func (d *SandboxEngine) ensureWorkspaceContainer(ctx context.Context, session *sandboxSession, networkMode, requestedImage string) error {
	goCacheDir := d.goCacheDir
	if goCacheDir == "" {
		return fmt.Errorf("prepare Sandbox shared Go cache: %w", gocache.ErrQuotaBackendUnavailable)
	}
	if networkMode != "none" && networkMode != "bridge" && networkMode != "allowlist" {
		return xerr.BadRequest("docker: network mode must be none, bridge or allowlist")
	}
	if networkMode == "bridge" && !d.allowBridgeNetwork {
		return xerr.BadRequest("docker: bridge network requires allow_bridge_network enabled")
	}
	if networkMode == "allowlist" && len(d.egressAllowHosts) == 0 {
		return xerr.BadRequest("docker: allowlist network mode requires configured allow hosts")
	}
	if session.networkMode != "" && session.networkMode != networkMode {
		return xerr.BadRequest(fmt.Sprintf("docker: session network mode is fixed at %q, requested %q", session.networkMode, networkMode))
	}
	image, imageErr := d.sessionImage(ctx, session, requestedImage)
	if imageErr != nil {
		return imageErr
	}
	networkArg := networkMode
	proxyEnv := []string{}
	if networkMode == "allowlist" {
		egress, egressErr := d.ensureEgress(ctx)
		if egressErr != nil {
			return egressErr
		}
		networkArg = egress.networkName
		proxyURL := "http://egress:3128"
		proxyEnv = []string{
			"HTTP_PROXY=" + proxyURL, "HTTPS_PROXY=" + proxyURL, "ALL_PROXY=" + proxyURL,
			"http_proxy=" + proxyURL, "https_proxy=" + proxyURL, "all_proxy=" + proxyURL,
			"NO_PROXY=localhost,127.0.0.1,::1", "no_proxy=localhost,127.0.0.1,::1",
		}
	}
	reserved := false
	if !session.containerCreated {
		if err := d.reserveSessionSlot(); err != nil {
			return err
		}
		reserved = true
		defer func() {
			if reserved {
				d.releaseSessionSlot()
			}
		}()
	}
	if session.lease == nil {
		lease, err := runtimecleanup.Acquire(session.containerName)
		if err != nil {
			return fmt.Errorf("acquire container lease %q: %w", session.containerName, err)
		}
		session.lease = lease
	}
	if err := os.MkdirAll(session.workspaceDir, 0o755); err != nil {
		return fmt.Errorf("create session workspace: %w", err)
	}

	// #nosec G204 -- containerName is generated internally from an engine nonce and a session hash.
	checkCmd := exec.CommandContext(ctx, "docker", "ps", "--filter", "name="+session.containerName, "--format", "{{.Names}}")
	out, checkErr := checkCmd.Output()
	if checkErr != nil {
		slog.Debug("docker: ps check failed", "err", checkErr)
	}
	if slices.Contains(strings.Fields(string(out)), session.containerName) {
		session.containerCreated = true
		reserved = false
		session.networkMode = networkMode
		session.image = image
		return nil
	}

	// #nosec G204 -- containerName is generated internally from an engine nonce and a session hash.
	if err := exec.CommandContext(ctx, "docker", "start", session.containerName).Run(); err == nil {
		session.containerCreated = true
		reserved = false
		session.networkMode = networkMode
		session.image = image
		return nil
	}

	// #nosec G204 -- containerName is generated internally from an engine nonce and a session hash.
	if rmErr := exec.CommandContext(ctx, "docker", "rm", "-f", session.containerName).Run(); rmErr != nil {
		slog.Debug("docker: pre-run cleanup failed", "err", rmErr)
	}

	baseImage := image
	labels, err := runtimecleanup.LabelArgs(d.workspaceDir, session.containerName)
	if err != nil {
		return fmt.Errorf("prepare container ownership labels: %w", err)
	}

	runArgs := []string{
		"run", "-d",
		"--name", session.containerName,
	}
	runArgs = append(runArgs, labels...)
	runArgs = append(runArgs,
		"--network", networkArg,
		"--read-only",
		"--security-opt", "no-new-privileges",
		"-e", "GOCACHE="+gocache.ContainerPath,
		"-e", "TMPDIR=/tmp",
		"-e", "DEBIAN_FRONTEND=noninteractive",
		"-e", "DEBCONF_NOWARNINGS=yes",
		"--tmpfs", "/tmp:rw,exec,nosuid,size=512m",
		"--mount", fmt.Sprintf("type=bind,src=%s,dst=%s", goCacheDir, gocache.ContainerPath),
		"--mount", fmt.Sprintf("type=bind,src=%s,dst=/workspace", session.workspaceDir),
		"-w", "/workspace",
		"--entrypoint", "tail",
		baseImage,
		"-f", "/dev/null",
	)
	if len(proxyEnv) > 0 {
		// Insert environment variables before the image argument. docker run
		// accepts options only before the image name.
		imageIndex := len(runArgs) - 3
		insert := []string{}
		for _, entry := range proxyEnv {
			insert = append(insert, "-e", entry)
		}
		runArgs = append(runArgs[:imageIndex], append(insert, runArgs[imageIndex:]...)...)
	}

	// #nosec G702 -- image is validated by sandbox.ValidateImageReference and argv is passed without a shell.
	if out, err := exec.CommandContext(ctx, "docker", runArgs...).CombinedOutput(); err != nil {
		return fmt.Errorf("docker run: %w: %s", err, string(out))
	}
	session.containerCreated = true
	reserved = false
	session.networkMode = networkMode
	session.image = image

	return nil
}

func (d *SandboxEngine) cleanupAfterGoCacheAccessFailure(ctx context.Context, session *sandboxSession, accessErr error) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dockerProbeTimeout)
	defer cancel()
	// #nosec G204 -- containerName is generated internally from an engine nonce and a session hash.
	if err := exec.CommandContext(cleanupCtx, "docker", "rm", "-f", session.containerName).Run(); err != nil {
		return errors.Join(accessErr, fmt.Errorf("remove container after Go-cache access verification failure: %w", err))
	}
	session.containerCreated = false
	d.releaseSessionSlot()
	session.networkMode = ""
	session.image = ""
	session.cgroupLimits = sandbox.CgroupLimitStatus{}
	session.resourceMemoryMB = 0
	session.resourceCPUs = 0
	session.resourcePIDs = 0
	session.limitsConfigured = false
	if session.lease != nil {
		if err := session.lease.Close(); err != nil {
			return errors.Join(accessErr, fmt.Errorf("release container lease after Go-cache access verification failure: %w", err))
		}
		session.lease = nil
	}
	return accessErr
}

func (d *SandboxEngine) emit(rec ExecRecord) {
	if d.eventHandler != nil {
		d.eventHandler(rec)
	}
}

func (d *SandboxEngine) runStreaming(
	cmd *exec.Cmd,
	rec ExecRecord,
	maxOutputBytes int,
	sessionID string,
	callbacks sandbox.OutputCallbacks,
) (exitCode int, stdout, stderr string, dur time.Duration, truncated bool) {
	start := time.Now()

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return 1, "", err.Error(), 0, false
	}

	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return 1, "", err.Error(), 0, false
	}

	if err := cmd.Start(); err != nil {
		return 1, "", err.Error(), 0, false
	}

	stdoutBuf := streaming.NewCapture(maxOutputBytes)
	stderrBuf := streaming.NewCapture(maxOutputBytes)
	var wg sync.WaitGroup
	var stdoutTruncated, stderrTruncated bool

	var stdoutCallback, stderrCallback func([]byte)
	if callbacks.Stdout != nil {
		stdoutCallback = func(chunk []byte) { callbacks.Stdout(sessionID, chunk) }
	}
	if callbacks.Stderr != nil {
		stderrCallback = func(chunk []byte) { callbacks.Stderr(sessionID, chunk) }
	}

	var stdoutLineCallback, stderrLineCallback func(string)
	if d.eventHandler != nil {
		stdoutLineCallback = func(line string) {
			r := rec
			r.Stream = "stdout"
			r.Line = line
			d.emit(r)
		}
		stderrLineCallback = func(line string) {
			r := rec
			r.Stream = "stderr"
			r.Line = line
			d.emit(r)
		}
	}

	wg.Add(2)
	go func() {
		defer wg.Done()
		drainTruncated, drainErr := streaming.Drain(stdoutPipe, stdoutBuf, maxOutputBytes, sandbox.MaxOutputChunkBytes, stdoutCallback, stdoutLineCallback)
		stdoutTruncated = drainTruncated
		if drainErr != nil {
			slog.Debug("docker: stdout drain failed", "err", drainErr)
		}
	}()
	go func() {
		defer wg.Done()
		drainTruncated, drainErr := streaming.Drain(stderrPipe, stderrBuf, maxOutputBytes, sandbox.MaxOutputChunkBytes, stderrCallback, stderrLineCallback)
		stderrTruncated = drainTruncated
		if drainErr != nil {
			slog.Debug("docker: stderr drain failed", "err", drainErr)
		}
	}()

	wg.Wait()
	runErr := cmd.Wait()
	dur = time.Since(start)

	if runErr != nil {
		exitErr := &exec.ExitError{}
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = 1
		}
	}

	return exitCode, stdoutBuf.String(), stderrBuf.String(), dur,
		stdoutTruncated || stderrTruncated || stdoutBuf.WasTruncated() || stderrBuf.WasTruncated()
}

func resolveAdvancedExecutable(workspaceDir, command string) (string, error) {
	if strings.IndexByte(command, 0) >= 0 {
		return "", xerr.BadRequest("docker: executable contains a NUL byte")
	}

	if path.IsAbs(command) {
		// Keep ExecAdvanced's legacy container-absolute commands, but require
		// workspace executables to use a relative path that can be confined.
		cleanCommand := path.Clean(command)
		workspaceRelative := strings.TrimLeft(command, "/")
		if cleanCommand == "/workspace" || strings.HasPrefix(cleanCommand, "/workspace/") ||
			workspaceRelative == "workspace" || strings.HasPrefix(workspaceRelative, "workspace/") {
			return "", xerr.Forbidden("docker: workspace executable paths must be relative")
		}
		return command, nil
	}

	relativeExecutable, workspaceExecutable, err := sandbox.ValidateWorkspaceExecutable(workspaceDir, command)
	if err != nil {
		return "", err
	}
	if workspaceExecutable {
		return path.Join("/workspace", relativeExecutable), nil
	}
	return command, nil
}

func (d *SandboxEngine) ExecAdvanced(ctx context.Context, req ExecCommandReq) (sandbox.ExecutionResult, error) {
	release, startErr := d.beginOperation()
	if startErr != nil {
		return sandbox.ExecutionResult{}, startErr
	}
	defer release()

	session := d.getSession("")
	session.mu.Lock()
	defer session.mu.Unlock()
	executable, err := resolveAdvancedExecutable(session.workspaceDir, req.Command)
	if err != nil {
		return sandbox.ExecutionResult{}, err
	}
	profile := sandbox.Profile{}
	profile.ApplyDefaults()
	if ensureErr := d.ensureWorkspaceContainer(ctx, session, "none", ""); ensureErr != nil {
		return sandbox.ExecutionResult{}, ensureErr
	}
	cgroupLimits, limitErr := d.applyResourceLimits(ctx, session.containerName, profile)
	if limitErr != nil {
		return sandbox.ExecutionResult{}, limitErr
	}
	if cacheErr := gocache.VerifyContainerAccess(ctx, "docker", session.containerName, ""); cacheErr != nil {
		return sandbox.ExecutionResult{}, d.cleanupAfterGoCacheAccessFailure(ctx, session, cacheErr)
	}
	session.cgroupLimits = cgroupLimits
	session.resourceMemoryMB = profile.MemoryMB
	session.resourceCPUs = profile.CPUs
	session.resourcePIDs = profile.PidsLimit
	session.limitsConfigured = true

	d.mu.RLock()
	containerName := session.containerName
	image := session.image
	if image == "" {
		image = d.defaultImage
	}
	handler := d.eventHandler
	d.mu.RUnlock()

	args := []string{"exec"}
	for _, env := range gopolicy.Environment() {
		args = append(args, "-e", env)
	}
	args = append(args, containerName, executable)
	args = append(args, req.Args...)
	cmd := exec.CommandContext(ctx, "docker", args...)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return sandbox.ExecutionResult{}, err
	}

	stderr, err := cmd.StderrPipe()
	if err != nil {
		return sandbox.ExecutionResult{}, err
	}

	if handler != nil {
		handler(ExecRecord{
			Command: req.Command, Args: req.Args,
			Image: image, Container: containerName, Started: true,
		})
	}

	start := time.Now()

	if err := cmd.Start(); err != nil {
		return sandbox.ExecutionResult{}, err
	}

	var (
		stdoutBuf, stderrBuf strings.Builder
		wg                   sync.WaitGroup
	)

	const chunkSize = 4096

	pump := func(r io.Reader, stream string, dst *strings.Builder) {
		defer wg.Done()

		buf := make([]byte, chunkSize)
		for {
			n, rerr := r.Read(buf)
			if n > 0 {
				dst.Write(buf[:n])

				if handler != nil {
					handler(ExecRecord{
						Command: req.Command, Args: req.Args,
						Container: containerName, Image: image,
						Started: true,
						Stream:  stream,
						Line:    string(buf[:n]),
					})
				}
			}

			if rerr != nil {
				return
			}
		}
	}

	wg.Add(2)

	go pump(stdout, "stdout", &stdoutBuf)
	go pump(stderr, "stderr", &stderrBuf)

	wg.Wait()

	werr := cmd.Wait()
	dur := time.Since(start)

	exitCode := 0

	if werr != nil {
		ee := &exec.ExitError{}
		if errors.As(werr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
	}

	res := sandbox.ExecutionResult{
		ExitCode:     exitCode,
		Stdout:       stdoutBuf.String(),
		Stderr:       stderrBuf.String(),
		Duration:     dur,
		CgroupLimits: cgroupLimits,
	}

	if handler != nil {
		handler(ExecRecord{
			Command: req.Command, Args: req.Args,
			ExitCode: exitCode,
			Stdout:   res.Stdout, Stderr: res.Stderr,
			Duration: dur,
			Image:    image, Container: containerName, Started: false,
		})
	}

	return res, werr
}

func (d *SandboxEngine) Run(ctx context.Context, sessionID string, profile sandbox.Profile, command sandbox.Command) (sandbox.ExecutionResult, error) {
	return d.RunWithOutputCallbacks(ctx, sessionID, profile, command, sandbox.OutputCallbacks{})
}

// RunWithOutputCallbacks executes a command and forwards bounded stdout/stderr chunks.
func (d *SandboxEngine) RunWithOutputCallbacks(ctx context.Context, sessionID string, profile sandbox.Profile, command sandbox.Command, callbacks sandbox.OutputCallbacks) (sandbox.ExecutionResult, error) {
	if err := gocache.RejectOverride(command.Env); err != nil {
		return sandbox.ExecutionResult{}, xerr.Forbidden("docker: " + err.Error())
	}
	if err := gopolicy.RejectOverride(command.Env); err != nil {
		return sandbox.ExecutionResult{}, xerr.Forbidden("docker: " + err.Error())
	}
	release, startErr := d.beginOperation()
	if startErr != nil {
		return sandbox.ExecutionResult{}, startErr
	}
	defer release()

	if len(command.Argv) == 0 {
		return sandbox.ExecutionResult{ExitCode: 1, Stderr: "empty command"}, nil
	}
	profile.ApplyDefaults()
	session := d.getSession(sessionID)
	session.mu.Lock()
	defer session.mu.Unlock()
	relativeExecutable, workspaceExecutable, validationErr := sandbox.ValidateWorkspaceExecutable(session.workspaceDir, command.Argv[0])
	if validationErr != nil {
		return sandbox.ExecutionResult{}, validationErr
	}
	execArgv := command.Argv
	if workspaceExecutable {
		execArgv = slices.Clone(command.Argv)
		execArgv[0] = path.Join("/workspace", relativeExecutable)
	}

	if err := d.ensureWorkspaceContainer(ctx, session, profile.NetworkMode, profile.Image); err != nil {
		return sandbox.ExecutionResult{}, err
	}
	imageUsed := session.image
	if imageUsed == "" {
		imageUsed = d.defaultImage
	}

	containerLabel := session.containerName
	cgroupLimits, limitErr := d.applyResourceLimits(ctx, session.containerName, profile)
	if limitErr != nil {
		return sandbox.ExecutionResult{}, limitErr
	}
	if err := gocache.VerifyContainerAccess(ctx, "docker", session.containerName, profile.User); err != nil {
		return sandbox.ExecutionResult{}, d.cleanupAfterGoCacheAccessFailure(ctx, session, err)
	}
	session.cgroupLimits = cgroupLimits
	session.resourceMemoryMB = profile.MemoryMB
	session.resourceCPUs = profile.CPUs
	session.resourcePIDs = profile.PidsLimit
	session.limitsConfigured = true

	execArgs := []string{"exec"}
	if len(command.Stdin) > 0 {
		execArgs = append(execArgs, "-i")
	} else {
		execArgs = append(execArgs, "-i=false")
	}
	execArgs = append(execArgs,
		"-w", profile.Workspace,
		"-e", "DEBIAN_FRONTEND=noninteractive",
		"-e", "DEBCONF_NOWARNINGS=yes",
	)
	for _, env := range gopolicy.Environment() {
		execArgs = append(execArgs, "-e", env)
	}

	if profile.User != "" {
		execArgs = append(execArgs, "--user", profile.User)
	}

	for _, e := range command.Env {
		execArgs = append(execArgs, "-e", e)
	}

	execArgs = append(execArgs, session.containerName)
	execArgs = append(execArgs, execArgv...)

	cmd := exec.CommandContext(ctx, "docker", execArgs...)
	if len(command.Stdin) > 0 {
		cmd.Stdin = bytes.NewReader(command.Stdin)
	}

	rec := ExecRecord{
		Command:   command.Argv[0],
		Args:      command.Argv[1:],
		Image:     imageUsed,
		Container: containerLabel,
		Started:   true,
	}
	d.emit(rec)

	maxOutputBytes := profile.MaxOutputBytes
	if maxOutputBytes <= 0 {
		maxOutputBytes = defaultOutputLimit
	}
	exitCode, stdout, stderr, dur, truncated := d.runStreaming(cmd, rec, maxOutputBytes, sessionID, callbacks)

	rec.Started = false
	rec.ExitCode = exitCode
	rec.Stdout = stdout
	rec.Stderr = stderr
	rec.Duration = dur
	d.emit(rec)

	d.mu.Lock()
	d.runCount++
	d.mu.Unlock()

	return sandbox.ExecutionResult{
		ExitCode:     exitCode,
		Stdout:       stdout,
		Stderr:       stderr,
		Duration:     dur,
		Truncated:    truncated,
		CgroupLimits: cgroupLimits,
	}, nil
}

func (d *SandboxEngine) isRootlessWithoutCgroups(ctx context.Context) bool {
	d.resourceLimitProbeMu.Lock()
	defer d.resourceLimitProbeMu.Unlock()

	if !d.resourceLimitProbeCached {
		daemonInfo, err := exec.CommandContext(ctx, "docker", "info", "--format", "{{.CgroupDriver}}|{{json .SecurityOptions}}").Output()
		if err != nil {
			// Do not cache failures: a canceled or temporarily unavailable probe may
			// succeed on a later Run.
			return false
		}

		d.resourceLimitsUnsupported = daemonHasRootlessWithoutCgroups(string(daemonInfo))
		d.resourceLimitProbeCached = true
		if d.resourceLimitsUnsupported {
			slog.Warn("rootless Docker has no cgroup driver; proceeding without CPU, memory, or PID limit enforcement")
		}
	}

	return d.resourceLimitsUnsupported
}

func daemonHasRootlessWithoutCgroups(daemonInfo string) bool {
	cgroupDriver, securityOptionsJSON, ok := strings.Cut(strings.TrimSpace(daemonInfo), "|")
	if !ok || !strings.EqualFold(strings.TrimSpace(cgroupDriver), "none") {
		return false
	}

	var securityOptions []string
	if err := json.Unmarshal([]byte(securityOptionsJSON), &securityOptions); err != nil {
		return false
	}
	for _, option := range securityOptions {
		if strings.EqualFold(strings.TrimSpace(option), "name=rootless") {
			return true
		}
	}
	return false
}

func (d *SandboxEngine) applyResourceLimits(ctx context.Context, containerName string, profile sandbox.Profile) (sandbox.CgroupLimitStatus, error) {
	// Rootless Docker with CgroupDriver=none cannot enforce CPU, memory, or PID
	// limits. Only that explicitly identified daemon configuration fails open;
	// all other probe and resource-update failures remain fatal.
	if d.isRootlessWithoutCgroups(ctx) {
		return sandbox.CgroupLimitStatus{}, nil
	}

	status := sandbox.CgroupLimitStatus{}
	args := []string{"update"}
	if profile.MemoryMB > 0 {
		memory := strconv.Itoa(profile.MemoryMB) + "m"
		args = append(args, "--memory", memory, "--memory-swap", memory)
		status.Memory = true
	}
	if profile.CPUs > 0 {
		args = append(args, "--cpus", strconv.FormatFloat(profile.CPUs, 'f', -1, 64))
		status.CPU = true
	}
	if profile.PidsLimit > 0 {
		args = append(args, "--pids-limit", strconv.Itoa(profile.PidsLimit))
		status.PIDs = true
	}
	args = append(args, containerName)

	if out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput(); err != nil {
		return sandbox.CgroupLimitStatus{}, fmt.Errorf("docker update resource limits: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return status, nil
}

func (d *SandboxEngine) InspectContainer(ctx context.Context) ContainerInspectInfo {
	return d.InspectSession(ctx, "")
}

// InspectSession reports the current resource request and enforcement state for one session.
func (d *SandboxEngine) InspectSession(ctx context.Context, sessionID string) ContainerInspectInfo {
	release, err := d.beginOperation()
	if err != nil {
		return ContainerInspectInfo{Name: d.containerName, Status: "Closed"}
	}
	defer release()

	session := d.getSession(sessionID)
	session.mu.Lock()
	defer session.mu.Unlock()

	// #nosec G204 -- containerName is generated internally from an engine nonce and a session hash.
	psCmd := exec.CommandContext(ctx, "docker", "top", session.containerName)
	psOut, err := psCmd.Output()

	var procs []string
	status := "Stopped"
	if session.containerCreated {
		status = "Unknown"
	}

	if err == nil && session.containerCreated {
		status = "Running"
		for l := range strings.SplitSeq(string(psOut), "\n") {
			if strings.TrimSpace(l) != "" {
				procs = append(procs, l)
			}
		}
	}

	profile, limits := requestedSessionLimits(session)
	image := session.image
	if image == "" {
		image = d.defaultImage
	}
	return ContainerInspectInfo{
		Name:         session.containerName,
		Status:       status,
		Image:        image,
		Mount:        session.workspaceDir + " -> /workspace",
		Processes:    procs,
		CPUs:         formatEnforcement(strconv.FormatFloat(profile.CPUs, 'f', -1, 64), limits.CPU),
		Memory:       formatEnforcement(fmt.Sprintf("%d MB", profile.MemoryMB), limits.Memory),
		PIDs:         formatEnforcement(strconv.Itoa(profile.PidsLimit), limits.PIDs),
		CgroupLimits: limits,
	}
}

func (d *SandboxEngine) Info() string {
	d.serviceMu.Lock()
	serviceCount := len(d.services)
	d.serviceMu.Unlock()
	snapshots := d.sessionResourceSnapshots()

	d.mu.RLock()
	defer d.mu.RUnlock()

	mode := fmt.Sprintf("Workspace Container: [%s]", d.containerName)

	active := len(d.activeServers) + serviceCount

	cacheInfo := ""
	if d.cache != nil && d.cache.Enabled() {
		cacheInfo = fmt.Sprintf(" | Cache: %d entries, %.1f MB",
			len(d.cache.List()),
			float64(d.cache.TotalBytes())/(1024*1024),
		)
	}

	memoryValues := make([]resourceLimitValue, 0, len(snapshots))
	cpuValues := make([]resourceLimitValue, 0, len(snapshots))
	pidsValues := make([]resourceLimitValue, 0, len(snapshots))
	for i := range snapshots {
		snapshot := &snapshots[i]
		memoryValues = append(memoryValues, resourceLimitValue{value: fmt.Sprintf("%d MB", snapshot.profile.MemoryMB), enforced: snapshot.limits.Memory})
		cpuValues = append(cpuValues, resourceLimitValue{value: strconv.FormatFloat(snapshot.profile.CPUs, 'f', -1, 64), enforced: snapshot.limits.CPU})
		pidsValues = append(pidsValues, resourceLimitValue{value: strconv.Itoa(snapshot.profile.PidsLimit), enforced: snapshot.limits.PIDs})
	}
	resourceSummary := fmt.Sprintf("Memory: %s | CPUs: %s | PIDs: %s",
		aggregateResourceValues(memoryValues), aggregateResourceValues(cpuValues), aggregateResourceValues(pidsValues))
	return fmt.Sprintf("%s | Image: %s | %s | Services: %d | Sessions: %d | Execs: %d%s",
		mode, d.defaultImage, resourceSummary, active, len(snapshots), d.runCount, cacheInfo)
}

type sessionResourceSnapshot struct {
	profile sandbox.Profile
	limits  sandbox.CgroupLimitStatus
}

type resourceLimitValue struct {
	value    string
	enforced bool
}

func requestedSessionLimits(session *sandboxSession) (sandbox.Profile, sandbox.CgroupLimitStatus) {
	if !session.limitsConfigured {
		profile := sandbox.Profile{}
		profile.ApplyDefaults()
		return profile, sandbox.CgroupLimitStatus{}
	}
	return sandbox.Profile{
		MemoryMB:  session.resourceMemoryMB,
		CPUs:      session.resourceCPUs,
		PidsLimit: session.resourcePIDs,
	}, session.cgroupLimits
}

func (d *SandboxEngine) sessionResourceSnapshots() []sessionResourceSnapshot {
	d.mu.RLock()
	sessions := make([]*sandboxSession, 0, len(d.sessions))
	for _, session := range d.sessions {
		sessions = append(sessions, session)
	}
	d.mu.RUnlock()

	snapshots := make([]sessionResourceSnapshot, 0, len(sessions))
	for _, session := range sessions {
		session.mu.Lock()
		if session.containerCreated || session.limitsConfigured {
			profile, limits := requestedSessionLimits(session)
			snapshots = append(snapshots, sessionResourceSnapshot{profile: profile, limits: limits})
		}
		session.mu.Unlock()
	}
	if len(snapshots) == 0 {
		session := d.getSession("")
		session.mu.Lock()
		profile, limits := requestedSessionLimits(session)
		snapshots = append(snapshots, sessionResourceSnapshot{profile: profile, limits: limits})
		session.mu.Unlock()
	}
	return snapshots
}

func formatEnforcement(value string, enforced bool) string {
	if enforced {
		return value
	}
	return value + " (not enforced)"
}

func aggregateResourceValues(values []resourceLimitValue) string {
	if len(values) == 0 {
		return "unknown"
	}
	value := values[0].value
	allEnforced := values[0].enforced
	anyEnforced := values[0].enforced
	sameValue := true
	for _, current := range values[1:] {
		if current.value != value {
			sameValue = false
		}
		allEnforced = allEnforced && current.enforced
		anyEnforced = anyEnforced || current.enforced
	}
	if !sameValue {
		result := fmt.Sprintf("mixed across %d sessions", len(values))
		if !allEnforced {
			result += " (not enforced in one or more sessions)"
		}
		return result
	}
	if allEnforced {
		return value
	}
	if anyEnforced {
		return value + " (partially enforced)"
	}
	return value + " (not enforced)"
}

func (d *SandboxEngine) WriteFile(_ context.Context, sessionID string, profile sandbox.Profile, relativePath string, content []byte) error {
	release, startErr := d.beginOperation()
	if startErr != nil {
		return startErr
	}
	defer release()

	profile.ApplyDefaults()
	session := d.getSession(sessionID)
	session.mu.Lock()
	defer session.mu.Unlock()
	workspace, err := sandbox.OpenWorkspaceFS(session.workspaceDir, profile.MaxFileBytes)
	if err != nil {
		return err
	}
	defer workspace.Close()
	return workspace.WriteFile(relativePath, content)
}

func (d *SandboxEngine) ReadFile(_ context.Context, sessionID string, profile sandbox.Profile, relativePath string) ([]byte, error) {
	release, startErr := d.beginOperation()
	if startErr != nil {
		return nil, startErr
	}
	defer release()

	profile.ApplyDefaults()
	session := d.getSession(sessionID)
	session.mu.Lock()
	defer session.mu.Unlock()
	workspace, err := sandbox.OpenWorkspaceFS(session.workspaceDir, profile.MaxFileBytes)
	if err != nil {
		return nil, err
	}
	defer workspace.Close()
	return workspace.ReadFile(relativePath)
}

func (d *SandboxEngine) WriteFileNoFollow(_ context.Context, sessionID string, profile sandbox.Profile, relativePath string, content []byte) error {
	release, startErr := d.beginOperation()
	if startErr != nil {
		return startErr
	}
	defer release()
	profile.ApplyDefaults()
	session := d.getSession(sessionID)
	session.mu.Lock()
	defer session.mu.Unlock()
	workspace, err := sandbox.OpenWorkspaceFS(session.workspaceDir, profile.MaxFileBytes)
	if err != nil {
		return err
	}
	defer workspace.Close()
	return workspace.WriteFileNoFollow(relativePath, content)
}

func (d *SandboxEngine) ReadFileNoFollow(_ context.Context, sessionID string, profile sandbox.Profile, relativePath string) ([]byte, error) {
	release, startErr := d.beginOperation()
	if startErr != nil {
		return nil, startErr
	}
	defer release()
	profile.ApplyDefaults()
	session := d.getSession(sessionID)
	session.mu.Lock()
	defer session.mu.Unlock()
	workspace, err := sandbox.OpenWorkspaceFS(session.workspaceDir, profile.MaxFileBytes)
	if err != nil {
		return nil, err
	}
	defer workspace.Close()
	return workspace.ReadFileNoFollow(relativePath)
}

// Reset removes the selected session's container and workspace. For the default
// session, Reset("") removes everything under the engine's base workspace directory.
func (d *SandboxEngine) Reset(ctx context.Context, sessionID string) error {
	release, startErr := d.beginOperation()
	if startErr != nil {
		return startErr
	}
	defer release()

	d.serviceMu.Lock()
	defer d.serviceMu.Unlock()
	for _, service := range d.services {
		if service.sessionID == sessionID {
			if err := d.stopServiceLocked(ctx, service); err != nil {
				return fmt.Errorf("stop service before resetting workspace: %w", err)
			}
		}
	}

	session := d.getSession(sessionID)
	session.mu.Lock()
	defer session.mu.Unlock()

	if session.containerCreated {
		// #nosec G204 -- containerName is generated internally from an engine nonce and a session hash.
		if err := exec.CommandContext(ctx, "docker", "rm", "-f", session.containerName).Run(); err != nil {
			return fmt.Errorf("remove session container %q: %w", session.containerName, err)
		}
		session.containerCreated = false
		d.releaseSessionSlot()
	}
	session.cgroupLimits = sandbox.CgroupLimitStatus{}
	session.resourceMemoryMB = 0
	session.resourceCPUs = 0
	session.resourcePIDs = 0
	session.limitsConfigured = false
	session.networkMode = ""
	session.image = ""
	if !session.externalWorkspace {
		if err := os.RemoveAll(session.workspaceDir); err != nil {
			return fmt.Errorf("remove session workspace: %w", err)
		}
	}
	return nil
}

// Close permanently shuts down the engine, removes session containers, and
// preserves their workspace files. It is safe to call repeatedly.
func (d *SandboxEngine) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return d.CloseContext(ctx)
}

// CloseContext permanently shuts down the engine, removes session containers,
// and preserves their workspace files. It is safe to call repeatedly.
func (d *SandboxEngine) CloseContext(ctx context.Context) error {
	d.lifecycleMu.Lock()
	defer d.lifecycleMu.Unlock()
	d.closed = true
	var closeErr error
	if err := d.cleanupServices(ctx); err != nil {
		closeErr = errors.Join(closeErr, err)
	}

	d.mu.RLock()
	sessions := make([]*sandboxSession, 0, len(d.sessions))
	for _, session := range d.sessions {
		sessions = append(sessions, session)
	}
	servers := append([]string(nil), d.activeServers...)
	d.mu.RUnlock()

	for _, session := range sessions {
		session.mu.Lock()
		if session.containerCreated {
			// #nosec G204 -- containerName is generated internally from an engine nonce and a session hash.
			if err := exec.CommandContext(ctx, "docker", "rm", "-f", session.containerName).Run(); err != nil {
				closeErr = errors.Join(closeErr, fmt.Errorf("remove container %q: %w", session.containerName, err))
			} else {
				session.containerCreated = false
				d.releaseSessionSlot()
				session.networkMode = ""
				session.image = ""
			}
		}
		if !session.containerCreated && session.lease != nil {
			if err := session.lease.Close(); err != nil {
				closeErr = errors.Join(closeErr, fmt.Errorf("release container lease %q: %w", session.containerName, err))
			} else {
				session.lease = nil
			}
		}
		session.mu.Unlock()
	}
	for _, server := range servers {
		if err := exec.CommandContext(ctx, "docker", "rm", "-f", server).Run(); err != nil {
			closeErr = errors.Join(closeErr, fmt.Errorf("remove server container %q: %w", server, err))
		}
	}
	if err := d.closeEgress(ctx); err != nil {
		closeErr = errors.Join(closeErr, err)
	}
	return closeErr
}
