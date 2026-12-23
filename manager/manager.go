// Package manager provides runtime configuration, engine reuse, session
// listing and lifecycle management for Docker/Podman sandbox engines.
package manager

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nexssp/kernel/xerr"

	"github.com/nexssp/sandbox"
	"github.com/nexssp/sandbox/docker"
	"github.com/nexssp/sandbox/podman"
)

const defaultMaxSessions = 3

// Config describes one runtime-configured container manager entry.
type Config struct {
	Engine       string
	Image        string
	Workspace    string
	StateRoot    string
	GoCacheRoot  string
	MaxSessions  int
	DisableCache bool
	// NetworkMode is "none" (default) or "allowlist". Allowlisting is
	// implemented for Docker; Podman fails closed until it has proxy support.
	NetworkMode string
	// AllowHosts is an exact hostname or *.suffix wildcard allowlist.
	AllowHosts []string
	// AllowPorts defaults to [80, 443].
	AllowPorts []int
	// EgressProxyImage is required when NetworkMode is "allowlist". It is
	// built from cmd/egress-proxy/Dockerfile and is never embedded in the library.
	EgressProxyImage string
}

// RunRequest describes one command to execute in a managed session.
type RunRequest struct {
	SessionID string
	Command   string
	Args      []string
	MemoryMB  int
	CPUs      float64
	PidsLimit int
	// MaxOutputBytes bounds captured stdout/stderr when positive.
	MaxOutputBytes int
	// AllowedExecutables is the executable allowlist. When empty the manager
	// permits only Command for this request; pass an explicit list to tighten it.
	AllowedExecutables []string
}

// ManagedSession is a flattened session record for host UIs.
type ManagedSession struct {
	Engine        string `json:"engine"`
	Workspace     string `json:"workspace"`
	MaxConcurrent int    `json:"max_concurrent"`
	SessionID     string `json:"session_id"`
	Container     string `json:"container"`
	Image         string `json:"image"`
	NetworkMode   string `json:"network_mode"`
	WorkspaceDir  string `json:"workspace_dir"`
	Active        bool   `json:"active"`
}

type entry struct {
	engine   sandbox.Engine
	config   Config
	mu       sync.Mutex
	sessions map[string]bool
}

func (e *entry) ensureSession(ctx context.Context, sessionID, workspace string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.sessions[sessionID] {
		return nil
	}
	configurer, ok := e.engine.(sandbox.SessionWorkspaceConfigurer)
	if !ok {
		return errors.New("sandbox manager: engine does not support runtime workspaces")
	}
	if err := configurer.ConfigureSessionWorkspace(sessionID, workspace); err != nil {
		return err
	}
	e.sessions[sessionID] = true
	return nil
}

type creation struct {
	done     chan struct{}
	entry    *entry
	err      error
	config   Config
	canceled bool
}

// EngineFactory creates an engine for a normalized configuration.
type EngineFactory func(Config) (sandbox.Engine, error)

// Manager owns runtime-configured engines keyed by engine/workspace/runtime
// settings. Individual sessions are created inside one shared engine so the
// engine's MaxSessions policy is enforced.
type Manager struct {
	mu        sync.Mutex
	entries   map[string]*entry
	creating  map[string]*creation
	closed    bool
	newEngine EngineFactory
}

// New creates a manager using the built-in Docker/Podman engines.
func New() *Manager { return NewWithFactory(createEngine) }

// NewWithFactory creates a manager with an injectable engine factory for hosts/tests.
func NewWithFactory(factory EngineFactory) *Manager {
	return &Manager{
		entries: map[string]*entry{}, creating: map[string]*creation{},
		newEngine: factory,
	}
}

func createEngine(cfg Config) (sandbox.Engine, error) {
	goCache := sandbox.GoCacheConfig{Mode: sandbox.GoCacheModeFolder, Root: cfg.GoCacheRoot}
	// DefaultImage is intentionally empty: containers must start lazily from
	// each session's profile image, not from an eager startup session.
	switch cfg.Engine {
	case "docker":
		return docker.NewSandboxEngine(docker.Config{
			WorkspaceDir: cfg.StateRoot, GoCache: goCache,
			DisableCache: cfg.DisableCache, MaxSessions: cfg.MaxSessions,
			EgressAllowHosts: cfg.AllowHosts, EgressAllowPorts: cfg.AllowPorts,
			EgressProxyImage: cfg.EgressProxyImage,
		})
	case "podman":
		return podman.NewSandboxEngine(podman.Config{
			WorkspaceDir: cfg.StateRoot, GoCache: goCache,
			MaxSessions: cfg.MaxSessions,
		})
	default:
		return nil, xerr.BadRequest("sandbox manager: unsupported engine " + cfg.Engine)
	}
}

// resolveStoragePath resolves symlinks in existing ancestors without requiring
// the leaf directory to exist yet. It returns a path safe for Go-cache setup.
func resolveStoragePath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	existing := abs
	remainder := ""
	for {
		resolved, evalErr := filepath.EvalSymlinks(existing)
		if evalErr == nil {
			if remainder == "" {
				return resolved, nil
			}
			return filepath.Join(resolved, remainder), nil
		}
		if !os.IsNotExist(evalErr) {
			return "", evalErr
		}
		parent := filepath.Dir(existing)
		if parent == existing {
			return abs, nil
		}
		remainder = filepath.Join(filepath.Base(existing), remainder)
		existing = parent
	}
}

//nolint:gocyclo // one validation pass covers storage, limits and egress policy
func normalizeConfig(cfg Config) (Config, error) {
	cfg.Engine = strings.ToLower(strings.TrimSpace(cfg.Engine))
	if cfg.Engine != "docker" && cfg.Engine != "podman" {
		return Config{}, xerr.BadRequest("sandbox manager: engine must be docker or podman")
	}
	cfg.Image = strings.TrimSpace(cfg.Image)
	if cfg.Image == "" {
		cfg.Image = "alpine:3.20"
	}
	if err := sandbox.ValidateImageReference(cfg.Image); err != nil {
		return Config{}, err
	}
	workspace := strings.TrimSpace(cfg.Workspace)
	if workspace == "" {
		workspace = "."
	}
	absWorkspace, err := filepath.Abs(workspace)
	if err != nil {
		return Config{}, err
	}
	cfg.Workspace, err = sandbox.CanonicalHostWorkspaceRoot(absWorkspace)
	if err != nil {
		return Config{}, err
	}
	stateRoot := strings.TrimSpace(cfg.StateRoot)
	if stateRoot == "" {
		stateRoot = ".nexharness/sandbox"
	}
	cfg.StateRoot, err = resolveStoragePath(stateRoot)
	if err != nil {
		return Config{}, err
	}
	goCacheRoot := strings.TrimSpace(cfg.GoCacheRoot)
	if goCacheRoot == "" {
		cfg.GoCacheRoot = filepath.Join(cfg.StateRoot, "go-cache")
	} else {
		cfg.GoCacheRoot, err = resolveStoragePath(goCacheRoot)
		if err != nil {
			return Config{}, err
		}
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = defaultMaxSessions
	}
	cfg.NetworkMode = strings.ToLower(strings.TrimSpace(cfg.NetworkMode))
	if cfg.NetworkMode == "" {
		cfg.NetworkMode = "none"
	}
	if cfg.NetworkMode != "none" && cfg.NetworkMode != "allowlist" {
		return Config{}, xerr.BadRequest("sandbox manager: network mode must be none or allowlist")
	}
	if cfg.NetworkMode == "allowlist" {
		if cfg.Engine != "docker" {
			return Config{}, xerr.BadRequest("sandbox manager: allowlisted egress is currently available for Docker only")
		}
		seen := map[string]bool{}
		hosts := []string{}
		for _, rawHost := range cfg.AllowHosts {
			host := strings.ToLower(strings.TrimSpace(rawHost))
			if !validEgressHostPattern(host) {
				return Config{}, xerr.BadRequest("sandbox manager: invalid allowlist host " + strconv.Quote(rawHost))
			}
			if !seen[host] {
				seen[host] = true
				hosts = append(hosts, host)
			}
		}
		if len(hosts) == 0 {
			return Config{}, xerr.BadRequest("sandbox manager: allowlist network mode requires at least one host")
		}
		if len(cfg.AllowPorts) == 0 {
			cfg.AllowPorts = []int{80, 443}
		}
		for _, port := range cfg.AllowPorts {
			if port < 1 || port > 65535 {
				return Config{}, xerr.BadRequest("sandbox manager: invalid allowlist port")
			}
		}
		slices.Sort(cfg.AllowPorts)
		cfg.AllowPorts = slices.Compact(cfg.AllowPorts)
		slices.Sort(hosts)
		cfg.AllowHosts = hosts
		cfg.EgressProxyImage = strings.TrimSpace(cfg.EgressProxyImage)
		if cfg.EgressProxyImage == "" {
			cfg.EgressProxyImage = strings.TrimSpace(os.Getenv("NEXSS_EGRESS_PROXY_IMAGE"))
		}
		if cfg.EgressProxyImage == "" {
			return Config{}, xerr.BadRequest("sandbox manager: allowlist network mode requires EgressProxyImage or NEXSS_EGRESS_PROXY_IMAGE")
		}
		if err := sandbox.ValidateImageReference(cfg.EgressProxyImage); err != nil {
			return Config{}, xerr.BadRequest("sandbox manager: invalid egress proxy image", err)
		}
	} else {
		cfg.AllowHosts = nil
		cfg.AllowPorts = nil
		cfg.EgressProxyImage = ""
	}
	return cfg, nil
}

func validEgressHostPattern(host string) bool {
	suffix, wildcard := strings.CutPrefix(host, "*.")
	if !wildcard {
		if strings.ContainsAny(host, "*:") {
			return false
		}
		suffix = host
	} else if !strings.Contains(suffix, ".") {
		return false
	}
	return validEgressHostname(suffix)
}

func validEgressHostname(host string) bool {
	if host == "" || len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') { //nolint:staticcheck // simple label alphabet check
				return false
			}
		}
	}
	return true
}

func engineKey(cfg Config) string {
	// SessionID and Image are intentionally excluded: one engine owns all
	// sessions for this runtime configuration and enforces MaxSessions.
	return strings.Join([]string{
		cfg.Engine, cfg.Workspace, cfg.StateRoot, cfg.GoCacheRoot,
		strconv.Itoa(cfg.MaxSessions), strconv.FormatBool(cfg.DisableCache),
		cfg.NetworkMode, strings.Join(cfg.AllowHosts, ","), intsToStrings(cfg.AllowPorts),
		cfg.EgressProxyImage,
	}, "\x00")
}

func intsToStrings(values []int) string {
	parts := make([]string, 0, len(values))
	for _, value := range values {
		parts = append(parts, strconv.Itoa(value))
	}
	return strings.Join(parts, ",")
}

func (m *Manager) entryFor(ctx context.Context, cfg Config, sessionID string) (*entry, error) {
	key := engineKey(cfg)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, xerr.Shutdown("sandbox manager is closed")
	}
	if item := m.entries[key]; item != nil {
		m.mu.Unlock()
		if err := item.ensureSession(ctx, sessionID, cfg.Workspace); err != nil {
			return nil, err
		}
		return item, nil
	}
	if pending := m.creating[key]; pending != nil {
		m.mu.Unlock()
		select {
		case <-pending.done:
			if pending.err != nil {
				return nil, pending.err
			}
			if err := pending.entry.ensureSession(ctx, sessionID, cfg.Workspace); err != nil {
				return nil, err
			}
			return pending.entry, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	pending := &creation{done: make(chan struct{}), config: cfg}
	m.creating[key] = pending
	m.mu.Unlock()

	engine, err := m.newEngine(cfg)
	if err == nil {
		configurer, ok := engine.(sandbox.SessionWorkspaceConfigurer)
		if !ok {
			_ = engine.Close()
			err = errors.New("sandbox manager: engine does not support runtime workspaces")
		} else if configureErr := configurer.ConfigureSessionWorkspace(sessionID, cfg.Workspace); configureErr != nil {
			_ = engine.Close()
			err = configureErr
		}
	}
	var item *entry
	if err == nil {
		item = &entry{engine: engine, config: cfg, sessions: map[string]bool{sessionID: true}}
	}
	m.mu.Lock()
	if err == nil && (m.closed || pending.canceled) {
		m.mu.Unlock()
		_ = engine.Close()
		m.mu.Lock()
		err = xerr.Shutdown("sandbox manager: session creation was canceled")
		item = nil
	}
	if err == nil {
		m.entries[key] = item
		pending.entry = item
	}
	pending.err = err
	delete(m.creating, key)
	close(pending.done)
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return item, nil
}

func (m *Manager) Run(ctx context.Context, cfg Config, req RunRequest) (sandbox.ExecutionResult, error) {
	return m.RunWithOutputCallbacks(ctx, cfg, req, sandbox.OutputCallbacks{})
}

// RunWithOutputCallbacks executes a command, forwarding streaming chunks when
// the engine supports sandbox.StreamingEngine.
func (m *Manager) RunWithOutputCallbacks(ctx context.Context, cfg Config, req RunRequest, callbacks sandbox.OutputCallbacks) (sandbox.ExecutionResult, error) {
	normalized, err := normalizeConfig(cfg)
	if err != nil {
		return sandbox.ExecutionResult{}, err
	}
	sessionID := strings.TrimSpace(req.SessionID)
	if sessionID == "" {
		sessionID = "default"
	}
	command := strings.TrimSpace(req.Command)
	if command == "" {
		return sandbox.ExecutionResult{}, xerr.BadRequest("sandbox manager: command is required")
	}
	profile := sandbox.Profile{
		Name: "manager", Image: normalized.Image, AllowedExecutables: req.AllowedExecutables,
		MemoryMB: req.MemoryMB, CPUs: req.CPUs, PidsLimit: req.PidsLimit,
		MaxOutputBytes: req.MaxOutputBytes, NetworkMode: normalized.NetworkMode,
	}
	if len(profile.AllowedExecutables) == 0 {
		profile.AllowedExecutables = []string{command}
	}
	profile.ApplyDefaults()
	policy := sandbox.StaticPolicy{Engine: normalized.Engine, AllowNetworkAllowlist: normalized.NetworkMode == "allowlist"}
	if profileErr := policy.ValidateProfile(profile); profileErr != nil {
		return sandbox.ExecutionResult{}, profileErr
	}
	argv := append([]string{command}, req.Args...)
	commandValue := sandbox.Command{Argv: argv}
	if commandErr := policy.ValidateCommand(profile, commandValue); commandErr != nil {
		return sandbox.ExecutionResult{}, commandErr
	}
	item, err := m.entryFor(ctx, normalized, sessionID)
	if err != nil {
		return sandbox.ExecutionResult{}, err
	}
	runCtx, cancel := context.WithTimeout(ctx, profile.MaxWallTime)
	defer cancel()
	if engine, ok := item.engine.(sandbox.StreamingEngine); ok {
		return engine.RunWithOutputCallbacks(runCtx, sessionID, profile, commandValue, callbacks)
	}
	result, runErr := item.engine.Run(runCtx, sessionID, profile, commandValue)
	if callbacks.Stdout != nil && result.Stdout != "" {
		callbacks.Stdout(sessionID, []byte(result.Stdout))
	}
	if callbacks.Stderr != nil && result.Stderr != "" {
		callbacks.Stderr(sessionID, []byte(result.Stderr))
	}
	return result, runErr
}

// Sessions lists sessions across all live manager entries.
func (m *Manager) Sessions() []ManagedSession {
	m.mu.Lock()
	items := make([]*entry, 0, len(m.entries))
	for _, item := range m.entries {
		items = append(items, item)
	}
	m.mu.Unlock()
	result := []ManagedSession{}
	for _, item := range items {
		lister, ok := item.engine.(sandbox.SessionLister)
		if !ok {
			continue
		}
		for _, session := range lister.ListSessions() {
			result = append(result, ManagedSession{
				Engine: item.config.Engine, Workspace: item.config.Workspace,
				MaxConcurrent: item.config.MaxSessions, SessionID: session.SessionID,
				Container: session.Container, Image: session.Image,
				NetworkMode: session.NetworkMode, WorkspaceDir: session.Workspace,
				Active: session.Active,
			})
		}
	}
	slices.SortFunc(result, func(left, right ManagedSession) int {
		if left.Engine != right.Engine {
			return strings.Compare(left.Engine, right.Engine)
		}
		return strings.Compare(left.Workspace+"\x00"+left.SessionID, right.Workspace+"\x00"+right.SessionID)
	})
	return result
}

func closeEngine(ctx context.Context, engine sandbox.Engine) error {
	if closer, ok := engine.(interface{ CloseContext(context.Context) error }); ok {
		return closer.CloseContext(ctx)
	}
	return engine.Close()
}

// Stop closes and removes all cached engines for one engine/workspace pair.
func (m *Manager) Stop(ctx context.Context, engineName, workspace string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	engineName = strings.ToLower(strings.TrimSpace(engineName))
	if engineName == "" || strings.TrimSpace(workspace) == "" {
		return 0, xerr.BadRequest("sandbox manager: engine and workspace are required")
	}
	abs, err := filepath.Abs(workspace)
	if err != nil {
		return 0, err
	}
	if canonical, canonicalErr := sandbox.CanonicalHostWorkspaceRoot(abs); canonicalErr == nil {
		abs = canonical
	}
	m.mu.Lock()
	closing := []*entry{}
	for key, item := range m.entries {
		if item.config.Engine == engineName && item.config.Workspace == abs {
			closing = append(closing, item)
			delete(m.entries, key)
		}
	}
	pending := []*creation{}
	for _, item := range m.creating {
		if item.config.Engine == engineName && item.config.Workspace == abs {
			item.canceled = true
			pending = append(pending, item)
		}
	}
	m.mu.Unlock()
	var stopErr error
	for _, item := range closing {
		stopErr = errors.Join(stopErr, closeEngine(ctx, item.engine))
	}
	for _, item := range pending {
		select {
		case <-item.done:
		case <-ctx.Done():
			return len(closing), errors.Join(stopErr, ctx.Err())
		}
	}
	return len(closing) + len(pending), stopErr
}

// Close removes every manager-owned engine while preserving workspaces.
func (m *Manager) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return m.CloseContext(ctx)
}

// CloseContext removes every manager-owned engine while preserving workspaces.
func (m *Manager) CloseContext(ctx context.Context) error {
	m.mu.Lock()
	m.closed = true
	items := make([]*entry, 0, len(m.entries))
	for _, item := range m.entries {
		items = append(items, item)
	}
	m.entries = map[string]*entry{}
	pending := make([]*creation, 0, len(m.creating))
	for _, item := range m.creating {
		item.canceled = true
		pending = append(pending, item)
	}
	m.mu.Unlock()
	var closeErr error
	for _, item := range items {
		closeErr = errors.Join(closeErr, closeEngine(ctx, item.engine))
	}
	for _, item := range pending {
		select {
		case <-item.done:
		case <-ctx.Done():
			return errors.Join(closeErr, ctx.Err())
		}
	}
	return closeErr
}
