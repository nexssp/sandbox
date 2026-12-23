package podman

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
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
	podmanProbeTimeout             = 5 * time.Second
	defaultSessionKey              = "default"
	maxPodmanUpdateDiagnosticBytes = 2048
)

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
	// Deprecated: retained for source compatibility and ignored. Podman-backed
	// execution never falls back to running commands on the host.
	AllowLocalFallback bool
	EventHandler       func(ExecRecord)
	StaleContainerAge  time.Duration // zero = 24 hours; negative is invalid
	MaxSessions        int           // <=0 means unlimited
}

// SandboxEngine is the podman-backed implementation of sandbox.Engine.
type SandboxEngine struct {
	lifecycleMu        sync.RWMutex
	closed             bool
	mu                 sync.RWMutex
	workspaceDir       string
	goCacheDir         string
	defaultImage       string
	allowBridgeNetwork bool
	containerName      string
	runCount           int
	eventHandler       func(ExecRecord)
	sessions           map[string]*sandboxSession
	maxSessions        int
	activeSessions     int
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
	lease               *runtimecleanup.Lease
}

func NewSandboxEngine(cfg Config) (*SandboxEngine, error) {
	return newSandboxEngine(cfg, func(ctx context.Context) (string, error) {
		return sandbox.PrepareGoCache(ctx, cfg.GoCache)
	})
}

func newSandboxEngine(cfg Config, prepareGoCache func(context.Context) (string, error)) (*SandboxEngine, error) {
	if cfg.StaleContainerAge < 0 {
		return nil, xerr.BadRequest("stale container age must not be negative")
	}
	if cfg.StaleContainerAge == 0 {
		cfg.StaleContainerAge = runtimecleanup.DefaultStaleContainerAge
	}
	if cfg.WorkspaceDir == "" {
		cfg.WorkspaceDir = ".nexss_workspace"
	}

	absWorkDir, err := filepath.Abs(cfg.WorkspaceDir)
	if err != nil {
		return nil, fmt.Errorf("resolve workspace dir: %w", err)
	}

	if err := os.MkdirAll(absWorkDir, 0o755); err != nil {
		return nil, fmt.Errorf("create workspace dir: %w", err)
	}

	configuredImage := cfg.DefaultImage != ""
	image := cfg.DefaultImage
	if image == "" {
		image = "alpine:latest"
	}

	probeCtx, cancelProbe := context.WithTimeout(context.Background(), podmanProbeTimeout)
	if _, err := exec.CommandContext(probeCtx, "podman", "version").Output(); err != nil {
		cancelProbe()
		return nil, xerr.Unavailable("podman is unavailable; host fallback is disabled", err)
	}
	if err := gocache.ValidateLocalRuntime(probeCtx, "podman"); err != nil {
		cancelProbe()
		return nil, xerr.Unavailable("podman shared Go cache requires a local runtime", err)
	}
	goCacheDir, cacheErr := prepareGoCache(probeCtx)
	if cacheErr != nil {
		cancelProbe()
		return nil, xerr.Unavailable("prepare Sandbox shared Go cache", cacheErr)
	}
	cancelProbe()
	cleanupCtx, cancelCleanup := context.WithTimeout(context.Background(), podmanProbeTimeout)
	if err := runtimecleanup.PruneStale(cleanupCtx, "podman", absWorkDir, cfg.StaleContainerAge); err != nil {
		slog.Warn("podman: stale-container cleanup failed; continuing startup", "error", err)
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
		containerName:      containerName,
		eventHandler:       cfg.EventHandler,
		sessions:           make(map[string]*sandboxSession),
		maxSessions:        cfg.MaxSessions,
	}

	if configuredImage {
		defaultSession := engine.getSession("")
		defaultSession.mu.Lock()
		ensureErr := engine.ensureWorkspaceContainer(context.Background(), defaultSession, "none", image)
		defaultSession.mu.Unlock()
		if ensureErr != nil {
			closeErr := engine.Close()
			return nil, errors.Join(fmt.Errorf("failed starting podman container: %w", ensureErr), closeErr)
		}
	}

	return engine, nil
}

// NewPodmanSandboxEngine is retained for compatibility. New code should
// call NewSandboxEngine.
//
// Deprecated: use NewSandboxEngine.
func NewPodmanSandboxEngine(cfg Config) (*SandboxEngine, error) {
	return NewSandboxEngine(cfg)
}

func (p *SandboxEngine) Name() string { return "podman-sandbox-engine" }

func (p *SandboxEngine) reserveSessionSlot() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.maxSessions > 0 && p.activeSessions >= p.maxSessions {
		return xerr.BadRequest(fmt.Sprintf("podman: maximum active sandboxes (%d) reached; stop a session first", p.maxSessions))
	}
	p.activeSessions++
	return nil
}

func (p *SandboxEngine) releaseSessionSlot() {
	p.mu.Lock()
	if p.activeSessions > 0 {
		p.activeSessions--
	}
	p.mu.Unlock()
}

// ListSessions implements sandbox.SessionLister for host sandbox UIs.
func (p *SandboxEngine) ListSessions() []sandbox.SessionInfo {
	type entry struct {
		id      string
		session *sandboxSession
	}
	p.mu.RLock()
	entries := make([]entry, 0, len(p.sessions))
	for id, session := range p.sessions {
		entries = append(entries, entry{id: id, session: session})
	}
	p.mu.RUnlock()
	infos := make([]sandbox.SessionInfo, 0, len(entries))
	for _, item := range entries {
		item.session.mu.Lock()
		image := item.session.image
		if image == "" {
			image = p.defaultImage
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
func (p *SandboxEngine) ConfigureSessionWorkspace(sessionID, workspaceRoot string) error {
	if workspaceRoot == "" {
		return nil
	}
	release, startErr := p.beginOperation()
	if startErr != nil {
		return startErr
	}
	defer release()
	abs, err := sandbox.CanonicalHostWorkspaceRoot(workspaceRoot)
	if err != nil {
		return fmt.Errorf("podman: %w", err)
	}
	session := p.getSession(sessionID)
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.containerCreated && session.workspaceDir != abs {
		return xerr.BadRequest(fmt.Sprintf("podman: session workspace is fixed at %q, requested %q", session.workspaceDir, abs))
	}
	if session.workspaceOverridden && session.workspaceDir != abs {
		return xerr.BadRequest(fmt.Sprintf("podman: session workspace is fixed at %q, requested %q", session.workspaceDir, abs))
	}
	session.workspaceDir = abs
	session.workspaceOverridden = true
	session.externalWorkspace = true
	return nil
}

func (p *SandboxEngine) beginOperation() (func(), error) {
	p.lifecycleMu.RLock()
	if p.closed {
		p.lifecycleMu.RUnlock()
		return nil, xerr.Shutdown("podman sandbox engine is closed")
	}
	return p.lifecycleMu.RUnlock, nil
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

func (p *SandboxEngine) getSession(sessionID string) *sandboxSession {
	key := sessionIDKey(sessionID)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sessions == nil {
		p.sessions = make(map[string]*sandboxSession)
	}
	if session, ok := p.sessions[key]; ok {
		return session
	}
	containerName := p.containerName
	if key != defaultSessionKey {
		containerName += "-" + sessionDigest(key)
	}
	workspaceDir := filepath.Join(p.workspaceDir, ".sessions", sessionDigest(key))
	if key == defaultSessionKey {
		workspaceDir = p.workspaceDir
	}
	session := &sandboxSession{
		containerName: containerName,
		workspaceDir:  workspaceDir,
	}
	p.sessions[key] = session
	return session
}

func (p *SandboxEngine) sessionImage(session *sandboxSession, requestedImage string) (string, error) {
	requestedImage = strings.TrimSpace(requestedImage)
	if requestedImage != "" {
		if err := sandbox.ValidateImageReference(requestedImage); err != nil {
			return "", fmt.Errorf("podman: %w", err)
		}
		if session.image != "" && session.image != requestedImage {
			return "", xerr.BadRequest(fmt.Sprintf("podman: session image is fixed at %q, requested %q", session.image, requestedImage))
		}
		return requestedImage, nil
	}
	if session.image != "" {
		return session.image, nil
	}
	return p.defaultImage, nil
}

func podmanWorkspaceMount(session *sandboxSession) string {
	if session.externalWorkspace {
		// Do not recursively relabel a user-selected project directory on SELinux hosts.
		return session.workspaceDir + ":/workspace"
	}
	return session.workspaceDir + ":/workspace:Z"
}

func (p *SandboxEngine) ensureWorkspaceContainer(ctx context.Context, session *sandboxSession, networkMode, requestedImage string) error {
	goCacheDir := p.goCacheDir
	if goCacheDir == "" {
		return fmt.Errorf("prepare Sandbox shared Go cache: %w", gocache.ErrQuotaBackendUnavailable)
	}
	if networkMode != "none" && (networkMode != "bridge" || !p.allowBridgeNetwork) {
		return xerr.BadRequest("podman: network mode must be none, or bridge with allow_bridge_network enabled")
	}
	if session.networkMode != "" && session.networkMode != networkMode {
		return xerr.BadRequest(fmt.Sprintf("podman: session network mode is fixed at %q, requested %q", session.networkMode, networkMode))
	}
	image, imageErr := p.sessionImage(session, requestedImage)
	if imageErr != nil {
		return imageErr
	}
	reserved := false
	if !session.containerCreated {
		if err := p.reserveSessionSlot(); err != nil {
			return err
		}
		reserved = true
		defer func() {
			if reserved {
				p.releaseSessionSlot()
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
	checkCmd := exec.CommandContext(ctx, "podman", "ps", "--filter", "name="+session.containerName, "--format", "{{.Names}}")
	out, checkErr := checkCmd.Output()
	if checkErr != nil {
		slog.Debug("podman: ps check failed", "err", checkErr)
	}
	if slices.Contains(strings.Fields(string(out)), session.containerName) {
		session.containerCreated = true
		reserved = false
		session.networkMode = networkMode
		session.image = image
		return nil
	}

	// #nosec G204 -- containerName is generated internally from an engine nonce and a session hash.
	if err := exec.CommandContext(ctx, "podman", "start", session.containerName).Run(); err == nil {
		session.containerCreated = true
		reserved = false
		session.networkMode = networkMode
		session.image = image
		return nil
	}

	// #nosec G204 -- containerName is generated internally from an engine nonce and a session hash.
	if rmErr := exec.CommandContext(ctx, "podman", "rm", "-f", session.containerName).Run(); rmErr != nil {
		slog.Debug("podman: pre-run cleanup failed", "err", rmErr)
	}

	labels, err := runtimecleanup.LabelArgs(p.workspaceDir, session.containerName)
	if err != nil {
		return fmt.Errorf("prepare container ownership labels: %w", err)
	}
	workspaceMount := podmanWorkspaceMount(session)
	runArgs := []string{
		"run", "-d",
		"--name", session.containerName,
	}
	runArgs = append(runArgs, labels...)
	runArgs = append(runArgs,
		"--network", networkMode,
		"--read-only",
		"--security-opt", "no-new-privileges",
		"-e", "GOCACHE="+gocache.ContainerPath,
		"-v", workspaceMount,
		"-v", goCacheDir+":"+gocache.ContainerPath+":z",
		"-w", "/workspace",
		"--tmpfs", "/tmp:rw,exec,nosuid,size=256m",
		"--entrypoint", "sleep",
		image,
		"infinity",
	)

	// #nosec G702 -- image is validated by sandbox.ValidateImageReference and argv is passed without a shell.
	if out, err := exec.CommandContext(ctx, "podman", runArgs...).CombinedOutput(); err != nil {
		return fmt.Errorf("podman run failed: %w: %s", err, string(out))
	}
	session.containerCreated = true
	reserved = false
	session.networkMode = networkMode
	session.image = image

	return nil
}

func (p *SandboxEngine) cleanupAfterGoCacheAccessFailure(ctx context.Context, session *sandboxSession, accessErr error) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), podmanProbeTimeout)
	defer cancel()
	// #nosec G204 -- containerName is generated internally from an engine nonce and a session hash.
	if err := exec.CommandContext(cleanupCtx, "podman", "rm", "-f", session.containerName).Run(); err != nil {
		return errors.Join(accessErr, fmt.Errorf("remove container after Go-cache access verification failure: %w", err))
	}
	session.containerCreated = false
	p.releaseSessionSlot()
	session.networkMode = ""
	session.image = ""
	if session.lease != nil {
		if err := session.lease.Close(); err != nil {
			return errors.Join(accessErr, fmt.Errorf("release container lease after Go-cache access verification failure: %w", err))
		}
		session.lease = nil
	}
	return accessErr
}

func (p *SandboxEngine) applyResourceLimits(ctx context.Context, containerName string, profile sandbox.Profile) (sandbox.CgroupLimitStatus, error) {
	status := sandbox.CgroupLimitStatus{}
	type resourceLimitUpdate struct {
		controller string
		flag       string
		value      string
	}
	updates := make([]resourceLimitUpdate, 0, 3)
	if profile.MemoryMB > 0 {
		updates = append(updates, resourceLimitUpdate{controller: "memory", flag: "--memory", value: strconv.Itoa(profile.MemoryMB) + "m"})
	}
	if profile.CPUs > 0 {
		updates = append(updates, resourceLimitUpdate{controller: "cpu", flag: "--cpus", value: strconv.FormatFloat(profile.CPUs, 'f', -1, 64)})
	}
	if profile.PidsLimit > 0 {
		updates = append(updates, resourceLimitUpdate{controller: "pids", flag: "--pids-limit", value: strconv.Itoa(profile.PidsLimit)})
	}
	for _, update := range updates {
		enforced, err := p.updateResourceLimit(ctx, containerName, update.controller, update.flag, update.value)
		if err != nil {
			return sandbox.CgroupLimitStatus{}, err
		}
		switch update.controller {
		case "memory":
			status.Memory = enforced
		case "cpu":
			status.CPU = enforced
		case "pids":
			status.PIDs = enforced
		}
	}
	return status, nil
}

func (p *SandboxEngine) updateResourceLimit(ctx context.Context, containerName, controller, flag, value string) (bool, error) {
	args := []string{"update", flag, value, containerName}
	if out, err := exec.CommandContext(ctx, "podman", args...).CombinedOutput(); err != nil {
		diagnostic := strings.TrimSpace(string(out))
		if isUnsupportedControllerDiagnostic(diagnostic, controller) {
			slog.WarnContext(ctx, "podman resource limit is unavailable for target container",
				"controller", controller, "container", containerName)
			return false, nil
		}
		if len(diagnostic) > maxPodmanUpdateDiagnosticBytes {
			diagnostic = diagnostic[:maxPodmanUpdateDiagnosticBytes] + "…"
		}
		if diagnostic == "" {
			return false, fmt.Errorf("podman update %s resource limit: %w", controller, err)
		}
		return false, fmt.Errorf("podman update %s resource limit: %w: %s", controller, err, diagnostic)
	}
	return true, nil
}

func isUnsupportedControllerDiagnostic(diagnostic, controller string) bool {
	diagnostic = strings.ToLower(diagnostic)
	if strings.Contains(diagnostic, "not supported on cgroups v1 rootless systems") {
		return true
	}
	if !strings.Contains(diagnostic, "/sys/fs/cgroup/") || !strings.Contains(diagnostic, "no such file or directory") {
		return false
	}
	filesByController := map[string][]string{
		"cpu":    {"cpu.max", "cpu.weight", "cpu.cfs_quota_us", "cpu.cfs_period_us"},
		"memory": {"memory.max", "memory.high", "memory.limit_in_bytes", "memory.swap.max"},
		"pids":   {"pids.max"},
	}
	for _, file := range filesByController[controller] {
		if strings.Contains(diagnostic, file) {
			return true
		}
	}
	return false
}

func (p *SandboxEngine) emit(rec ExecRecord) {
	if p.eventHandler != nil {
		p.eventHandler(rec)
	}
}

func (p *SandboxEngine) Run(ctx context.Context, sessionID string, profile sandbox.Profile, command sandbox.Command) (sandbox.ExecutionResult, error) {
	return p.run(ctx, sessionID, profile, command, sandbox.OutputCallbacks{}, false)
}

// RunWithOutputCallbacks executes a command and forwards bounded stdout/stderr chunks.
func (p *SandboxEngine) RunWithOutputCallbacks(ctx context.Context, sessionID string, profile sandbox.Profile, command sandbox.Command, callbacks sandbox.OutputCallbacks) (sandbox.ExecutionResult, error) {
	return p.run(ctx, sessionID, profile, command, callbacks, true)
}

func (p *SandboxEngine) run(ctx context.Context, sessionID string, profile sandbox.Profile, command sandbox.Command, callbacks sandbox.OutputCallbacks, boundedOutput bool) (sandbox.ExecutionResult, error) {
	if err := gocache.RejectOverride(command.Env); err != nil {
		return sandbox.ExecutionResult{}, xerr.Forbidden("podman: " + err.Error())
	}
	if err := gopolicy.RejectOverride(command.Env); err != nil {
		return sandbox.ExecutionResult{}, xerr.Forbidden("podman: " + err.Error())
	}
	release, startErr := p.beginOperation()
	if startErr != nil {
		return sandbox.ExecutionResult{}, startErr
	}
	defer release()

	if len(command.Argv) == 0 {
		return sandbox.ExecutionResult{ExitCode: 1, Stderr: "empty command"}, nil
	}
	profile.ApplyDefaults()
	session := p.getSession(sessionID)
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

	if err := p.ensureWorkspaceContainer(ctx, session, profile.NetworkMode, profile.Image); err != nil {
		return sandbox.ExecutionResult{}, err
	}
	imageUsed := session.image
	if imageUsed == "" {
		imageUsed = p.defaultImage
	}

	var cmd *exec.Cmd

	containerLabel := session.containerName
	cgroupLimits, limitErr := p.applyResourceLimits(ctx, session.containerName, profile)
	if limitErr != nil {
		return sandbox.ExecutionResult{}, limitErr
	}
	if err := gocache.VerifyContainerAccess(ctx, "podman", session.containerName, profile.User); err != nil {
		return sandbox.ExecutionResult{}, p.cleanupAfterGoCacheAccessFailure(ctx, session, err)
	}

	execArgs := []string{
		"exec", "-i",
		"-w", profile.Workspace,
	}

	if profile.User != "" {
		execArgs = append(execArgs, "--user", profile.User)
	}

	for _, env := range gopolicy.Environment() {
		execArgs = append(execArgs, "-e", env)
	}

	for _, e := range command.Env {
		execArgs = append(execArgs, "-e", e)
	}

	execArgs = append(execArgs, session.containerName)
	execArgs = append(execArgs, execArgv...)

	cmd = exec.CommandContext(ctx, "podman", execArgs...)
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
	p.emit(rec)

	maxOutputBytes := math.MaxInt // Preserve Run's legacy uncapped output behavior.
	if boundedOutput {
		maxOutputBytes = profile.MaxOutputBytes
		if maxOutputBytes <= 0 {
			maxOutputBytes = 1 << 20
		}
	}
	exitCode, stdout, stderr, dur, truncated := p.runStreaming(cmd, rec, maxOutputBytes, sessionID, callbacks)

	rec.Started = false
	rec.ExitCode = exitCode
	rec.Stdout = stdout
	rec.Stderr = stderr
	rec.Duration = dur
	p.emit(rec)

	p.mu.Lock()
	p.runCount++
	p.mu.Unlock()

	return sandbox.ExecutionResult{
		ExitCode:     exitCode,
		Stdout:       stdout,
		Stderr:       stderr,
		Duration:     dur,
		Truncated:    truncated,
		CgroupLimits: cgroupLimits,
	}, nil
}

func (p *SandboxEngine) runStreaming(
	cmd *exec.Cmd,
	rec ExecRecord,
	maxOutputBytes int,
	sessionID string,
	callbacks sandbox.OutputCallbacks,
) (exitCode int, stdout, stderr string, duration time.Duration, truncated bool) {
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
	if p.eventHandler != nil {
		stdoutLineCallback = func(line string) {
			r := rec
			r.Stream = "stdout"
			r.Line = line
			p.emit(r)
		}
		stderrLineCallback = func(line string) {
			r := rec
			r.Stream = "stderr"
			r.Line = line
			p.emit(r)
		}
	}

	wg.Add(2)
	go func() {
		defer wg.Done()
		drainTruncated, drainErr := streaming.Drain(stdoutPipe, stdoutBuf, maxOutputBytes, sandbox.MaxOutputChunkBytes, stdoutCallback, stdoutLineCallback)
		stdoutTruncated = drainTruncated
		if drainErr != nil {
			slog.Debug("podman: stdout drain failed", "err", drainErr)
		}
	}()
	go func() {
		defer wg.Done()
		drainTruncated, drainErr := streaming.Drain(stderrPipe, stderrBuf, maxOutputBytes, sandbox.MaxOutputChunkBytes, stderrCallback, stderrLineCallback)
		stderrTruncated = drainTruncated
		if drainErr != nil {
			slog.Debug("podman: stderr drain failed", "err", drainErr)
		}
	}()

	wg.Wait()
	runErr := cmd.Wait()
	duration = time.Since(start)

	if runErr != nil {
		exitErr := &exec.ExitError{}
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = 1
		}
	}

	return exitCode, stdoutBuf.String(), stderrBuf.String(), duration,
		stdoutTruncated || stderrTruncated || stdoutBuf.WasTruncated() || stderrBuf.WasTruncated()
}

func (p *SandboxEngine) WriteFile(_ context.Context, sessionID string, profile sandbox.Profile, relativePath string, content []byte) error {
	release, startErr := p.beginOperation()
	if startErr != nil {
		return startErr
	}
	defer release()

	profile.ApplyDefaults()
	session := p.getSession(sessionID)
	session.mu.Lock()
	defer session.mu.Unlock()
	workspace, err := sandbox.OpenWorkspaceFS(session.workspaceDir, profile.MaxFileBytes)
	if err != nil {
		return err
	}
	defer workspace.Close()
	return workspace.WriteFile(relativePath, content)
}

func (p *SandboxEngine) ReadFile(_ context.Context, sessionID string, profile sandbox.Profile, relativePath string) ([]byte, error) {
	release, startErr := p.beginOperation()
	if startErr != nil {
		return nil, startErr
	}
	defer release()

	profile.ApplyDefaults()
	session := p.getSession(sessionID)
	session.mu.Lock()
	defer session.mu.Unlock()
	workspace, err := sandbox.OpenWorkspaceFS(session.workspaceDir, profile.MaxFileBytes)
	if err != nil {
		return nil, err
	}
	defer workspace.Close()
	return workspace.ReadFile(relativePath)
}

func (p *SandboxEngine) WriteFileNoFollow(_ context.Context, sessionID string, profile sandbox.Profile, relativePath string, content []byte) error {
	release, startErr := p.beginOperation()
	if startErr != nil {
		return startErr
	}
	defer release()
	profile.ApplyDefaults()
	session := p.getSession(sessionID)
	session.mu.Lock()
	defer session.mu.Unlock()
	workspace, err := sandbox.OpenWorkspaceFS(session.workspaceDir, profile.MaxFileBytes)
	if err != nil {
		return err
	}
	defer workspace.Close()
	return workspace.WriteFileNoFollow(relativePath, content)
}

func (p *SandboxEngine) ReadFileNoFollow(_ context.Context, sessionID string, profile sandbox.Profile, relativePath string) ([]byte, error) {
	release, startErr := p.beginOperation()
	if startErr != nil {
		return nil, startErr
	}
	defer release()
	profile.ApplyDefaults()
	session := p.getSession(sessionID)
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
func (p *SandboxEngine) Reset(ctx context.Context, sessionID string) error {
	release, startErr := p.beginOperation()
	if startErr != nil {
		return startErr
	}
	defer release()

	session := p.getSession(sessionID)
	session.mu.Lock()
	defer session.mu.Unlock()

	if session.containerCreated {
		// #nosec G204 -- containerName is generated internally from an engine nonce and a session hash.
		if err := exec.CommandContext(ctx, "podman", "rm", "-f", session.containerName).Run(); err != nil {
			return fmt.Errorf("remove session container %q: %w", session.containerName, err)
		}
		session.containerCreated = false
		p.releaseSessionSlot()
	}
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
func (p *SandboxEngine) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return p.CloseContext(ctx)
}

// CloseContext permanently shuts down the engine, removes session containers,
// and preserves their workspace files. It is safe to call repeatedly.
func (p *SandboxEngine) CloseContext(ctx context.Context) error {
	p.lifecycleMu.Lock()
	defer p.lifecycleMu.Unlock()
	p.closed = true

	p.mu.RLock()
	sessions := make([]*sandboxSession, 0, len(p.sessions))
	for _, session := range p.sessions {
		sessions = append(sessions, session)
	}
	p.mu.RUnlock()

	var closeErr error
	for _, session := range sessions {
		session.mu.Lock()
		if session.containerCreated {
			// #nosec G204 -- containerName is generated internally from an engine nonce and a session hash.
			if err := exec.CommandContext(ctx, "podman", "rm", "-f", session.containerName).Run(); err != nil {
				closeErr = errors.Join(closeErr, fmt.Errorf("remove container %q: %w", session.containerName, err))
			} else {
				session.containerCreated = false
				p.releaseSessionSlot()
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
	return closeErr
}
