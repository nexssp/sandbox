package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/nexssp/kernel/xctx"
	"github.com/nexssp/kernel/xerr"
	"github.com/nexssp/kernel/xfs"

	"github.com/nexssp/sandbox/internal/runtimecleanup"
)

const (
	RunWorkspaceScopeSession = "session"
	RunWorkspaceScopeUser    = "user"
	RunWorkspaceScopeGroup   = "group"

	runWorkspaceStatusActive      = "active"
	runWorkspaceStatusQuarantined = "quarantined"
	runWorkspaceStatusCleaning    = "cleaning"
	runWorkspaceStatusCleaned     = "cleaned"

	runWorkspacePhaseIdle       = "idle"
	runWorkspacePhaseClaimed    = "claimed"
	runWorkspacePhaseRunning    = "running"
	runWorkspaceServiceStarting = "starting"
	runWorkspaceServiceRunning  = "running"

	runWorkspaceGroupPermissionPrefix = "sandbox.workspace.group:"
	runWorkspaceRecoverPermission     = "sandbox.workspace.recover"
)

// RunWorkspaceManager provides persistent run-scoped access to Engine sessions.
// Lifecycle handles are opaque workspace locators; Kernel identity and
// permissions authorize their use. Claims are host-local OS leases and are
// intentionally held for the complete mutation/run phase.
type RunWorkspaceManager struct {
	root     *xfs.Root
	stateDir string
	engine   Engine
	policy   Policy

	mu      sync.Mutex
	claims  map[string]*runWorkspaceClaim
	opMu    sync.RWMutex
	stateMu sync.RWMutex
	closed  bool
}

type runWorkspaceRecord struct {
	Version            int                         `json:"version"`
	Digest             string                      `json:"digest"`
	Scope              string                      `json:"scope"`
	TenantID           string                      `json:"tenant_id"`
	OwnerUserID        string                      `json:"owner_user_id"`
	OwnerRootExecution string                      `json:"owner_root_execution_id"`
	GroupID            string                      `json:"group_id,omitempty"`
	Status             string                      `json:"status"`
	Phase              string                      `json:"phase"`
	Fence              uint64                      `json:"fence"`
	ClaimRootExecution string                      `json:"claim_root_execution_id,omitempty"`
	LastOutcome        string                      `json:"last_outcome,omitempty"`
	Services           []runWorkspaceServiceRecord `json:"services,omitempty"`
	CreatedAt          time.Time                   `json:"created_at"`
	UpdatedAt          time.Time                   `json:"updated_at"`
}

type runWorkspaceServiceRecord struct {
	ID       string `json:"id"`
	Port     int    `json:"port"`
	HostPort int    `json:"host_port,omitempty"`
	State    string `json:"state"`
}

type runWorkspaceClaim struct {
	mu      sync.Mutex
	fence   uint64
	rootRun string
	lease   *runtimecleanup.Lease
}

// RunWorkspaceCreateRequest selects who may use a newly-created workspace.
// Group scope requires the trusted Kernel permission
// "sandbox.workspace.group:<group-id>" in the caller context.
type RunWorkspaceCreateRequest struct {
	Scope   string
	GroupID string
}

// RunWorkspaceServiceStartRequest starts a run-scoped service inside the same
// fenced workspace session as coding operations. Session identity and policy
// remain manager-owned; callers provide the complete profile and command.
// Finish and Cleanup stop every service owned by the workspace.
type RunWorkspaceServiceStartRequest struct {
	Profile Profile
	Command Command
	Port    int
}

// RunWorkspaceInfo is the public lifecycle summary. Create returns a generated
// bearer handle; Resolve returns a stable opaque lifecycle handle derived from
// the trusted workspace ID supplied by its caller.
type RunWorkspaceInfo struct {
	Handle      string `json:"handle,omitempty"`
	Scope       string `json:"scope"`
	Status      string `json:"status"`
	Fence       uint64 `json:"fence"`
	LastOutcome string `json:"last_outcome,omitempty"`
}

// RunWorkspaceRecovery summarizes a recovery scan. Uncertain runs are
// quarantined, not cleaned; only cleanup already authorized before interruption
// is retried automatically.
type RunWorkspaceRecovery struct {
	Quarantined int `json:"quarantined"`
	Cleaned     int `json:"cleaned"`
	Busy        int `json:"busy"`
}

// NewRunWorkspaceManager stores lifecycle records under the host config root,
// keyed by Engine and configured workspace root. It rejects any metadata path
// that overlaps the mounted workspace tree; Engine session files remain in
// Engine-owned roots.
func NewRunWorkspaceManager(workspaceDir string, engine Engine, policy Policy) (*RunWorkspaceManager, error) {
	return NewRunWorkspaceManagerWithStateRoot(workspaceDir, "", engine, policy)
}

// NewRunWorkspaceManagerWithStateRoot allows a host to provide a stable private
// config root when os.UserConfigDir is unavailable. An explicit root must be
// absolute and remains subject to the same workspace-overlap checks.
func NewRunWorkspaceManagerWithStateRoot(workspaceDir, stateRoot string, engine Engine, policy Policy) (*RunWorkspaceManager, error) {
	if engine == nil {
		return nil, xerr.BadRequest("sandbox: run workspace manager requires an engine")
	}
	if policy == nil {
		return nil, xerr.BadRequest("sandbox: run workspace manager requires a policy")
	}
	if strings.TrimSpace(workspaceDir) == "" {
		return nil, xerr.BadRequest("sandbox: run workspace manager requires a workspace root")
	}
	base, err := filepath.Abs(workspaceDir)
	if err != nil {
		return nil, xerr.Internal("sandbox: resolve run workspace root", err)
	}
	if strings.TrimSpace(stateRoot) == "" {
		stateRoot, err = os.UserConfigDir()
		if err != nil {
			return nil, xerr.Internal("sandbox: resolve host config root for run workspace state; configure workspace_state_root", err)
		}
	} else if !filepath.IsAbs(stateRoot) {
		return nil, xerr.BadRequest("sandbox: run workspace state root must be an absolute path")
	}
	stateDir, err := runWorkspaceStateDir(stateRoot, base, engine.Name())
	if err != nil {
		return nil, xerr.BadRequest("sandbox: run workspace metadata root must be outside mounted workspace paths", err)
	}
	if mkdirErr := os.MkdirAll(stateDir, 0o700); mkdirErr != nil {
		return nil, xerr.Internal("sandbox: create run workspace state root", mkdirErr)
	}
	info, err := os.Lstat(stateDir)
	if err != nil {
		return nil, xerr.Internal("sandbox: inspect run workspace state root", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, xerr.BadRequest("sandbox: run workspace state root must be a real directory")
	}
	if chmodErr := os.Chmod(stateDir, 0o700); chmodErr != nil {
		return nil, xerr.Internal("sandbox: protect run workspace state root", chmodErr)
	}
	root, err := xfs.OpenRoot(stateDir)
	if err != nil {
		return nil, err
	}
	return &RunWorkspaceManager{root: root, stateDir: stateDir, engine: engine, policy: policy, claims: make(map[string]*runWorkspaceClaim)}, nil
}

func runWorkspaceStateDir(configRoot, workspaceRoot, engineName string) (string, error) {
	configRoot, err := canonicalRunWorkspacePath(configRoot)
	if err != nil {
		return "", fmt.Errorf("resolve host config root: %w", err)
	}
	workspaceRoot, err = canonicalRunWorkspacePath(workspaceRoot)
	if err != nil {
		return "", fmt.Errorf("resolve mounted workspace root: %w", err)
	}
	key := sha256.Sum256([]byte(engineName + "\x00" + workspaceRoot))
	stateDir := filepath.Join(configRoot, "nexss", "sandbox", "run-workspaces", hex.EncodeToString(key[:16]))
	stateDir, err = canonicalRunWorkspacePath(stateDir)
	if err != nil {
		return "", fmt.Errorf("resolve run workspace metadata root: %w", err)
	}
	if runWorkspacePathsOverlap(workspaceRoot, stateDir) {
		return "", errors.New("metadata root overlaps the configured workspace mount root")
	}
	return stateDir, nil
}

func canonicalRunWorkspacePath(path string) (string, error) {
	absolute, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return "", err
	}
	current := absolute
	var suffix []string
	for {
		resolved, resolveErr := filepath.EvalSymlinks(current)
		if resolveErr == nil {
			for _, suffixPart := range slices.Backward(suffix) {
				resolved = filepath.Join(resolved, suffixPart)
			}
			return filepath.Clean(resolved), nil
		}
		if !errors.Is(resolveErr, os.ErrNotExist) {
			return "", resolveErr
		}
		parent := filepath.Dir(current)
		if parent == current {
			return absolute, nil
		}
		suffix = append(suffix, filepath.Base(current))
		current = parent
	}
}

func runWorkspacePathsOverlap(left, right string) bool {
	return runWorkspacePathContains(left, right) || runWorkspacePathContains(right, left)
}

func runWorkspacePathContains(parent, child string) bool {
	relative, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)))
}

// Create creates an opaque bearer handle and a persistent, initially idle
// workspace record. It requires tenant, user, and execution identity from the
// trusted Kernel context; caller-supplied IDs are never used as authorization.
func (m *RunWorkspaceManager) Create(ctx context.Context, request RunWorkspaceCreateRequest) (RunWorkspaceInfo, error) {
	if err := m.beginOperation(); err != nil {
		return RunWorkspaceInfo{}, err
	}
	defer m.endOperation()
	tenantID, userID, rootRun, err := workspacePrincipal(ctx)
	if err != nil {
		return RunWorkspaceInfo{}, err
	}
	if request.Scope != RunWorkspaceScopeSession && request.Scope != RunWorkspaceScopeUser && request.Scope != RunWorkspaceScopeGroup {
		return RunWorkspaceInfo{}, xerr.BadRequest("sandbox: workspace scope must be session, user, or group")
	}
	if request.Scope == RunWorkspaceScopeGroup {
		if !validWorkspaceGroupID(request.GroupID) {
			return RunWorkspaceInfo{}, xerr.BadRequest("sandbox: group workspace requires a valid group_id")
		}
		if !xctx.HasPermission(ctx, runWorkspaceGroupPermissionPrefix+request.GroupID) {
			return RunWorkspaceInfo{}, xerr.Forbidden("sandbox: caller lacks permission for the requested workspace group")
		}
	} else if request.GroupID != "" {
		return RunWorkspaceInfo{}, xerr.BadRequest("sandbox: group_id is only valid for group-scoped workspaces")
	}

	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		return RunWorkspaceInfo{}, xerr.Internal("sandbox: generate run workspace handle", err)
	}
	handle := "ws1_" + base64.RawURLEncoding.EncodeToString(token[:])
	digest := runWorkspaceDigest(handle)
	now := time.Now().UTC()
	record := runWorkspaceRecord{
		Version:            1,
		Digest:             digest,
		Scope:              request.Scope,
		TenantID:           tenantID,
		OwnerUserID:        userID,
		OwnerRootExecution: rootRun,
		GroupID:            request.GroupID,
		Status:             runWorkspaceStatusActive,
		Phase:              runWorkspacePhaseIdle,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	if err := m.writeRecord(digest, record); err != nil {
		return RunWorkspaceInfo{}, err
	}
	return RunWorkspaceInfo{Handle: handle, Scope: record.Scope, Status: record.Status}, nil
}

// Resolve creates or finds the persistent Engine session selected by a trusted
// workspace ID. It domain-separates and hashes the ID with its authorized
// namespace into a stable opaque lifecycle handle, which keys the existing record
// and Engine session. The ID is not interpreted as a path or used as
// authorization. An empty scope defaults to user scope. Group scope requires
// the trusted Kernel permission "sandbox.workspace.group:<group-id>". Claim still provides the exclusive
// host-local writer lease for the resolved workspace.
func (m *RunWorkspaceManager) Resolve(ctx context.Context, workspaceID string, request RunWorkspaceCreateRequest) (info RunWorkspaceInfo, resultErr error) {
	if err := m.beginOperation(); err != nil {
		return info, err
	}
	defer m.endOperation()

	tenantID, userID, rootRun, err := workspacePrincipal(ctx)
	if err != nil {
		return info, err
	}
	if request.Scope == "" {
		request.Scope = RunWorkspaceScopeUser
	}
	if request.Scope != RunWorkspaceScopeUser && request.Scope != RunWorkspaceScopeGroup {
		return info, xerr.BadRequest("sandbox: workspace selector scope must be user or group")
	}
	if request.Scope == RunWorkspaceScopeGroup {
		if !validWorkspaceGroupID(request.GroupID) {
			return info, xerr.BadRequest("sandbox: group workspace requires a valid group_id")
		}
		if !xctx.HasPermission(ctx, runWorkspaceGroupPermissionPrefix+request.GroupID) {
			return info, xerr.Forbidden("sandbox: caller lacks permission for the requested workspace group")
		}
	} else if request.GroupID != "" {
		return info, xerr.BadRequest("sandbox: group_id is only valid for group-scoped workspaces")
	}
	handle, digest, err := runWorkspaceSelectorHandle(workspaceID, request.Scope, tenantID, userID, request.GroupID)
	if err != nil {
		return info, err
	}

	lease, acquired, err := runtimecleanup.TryAcquire("sandbox-run-workspace-selector:" + digest)
	if err != nil {
		return info, xerr.Unavailable("sandbox: acquire workspace selector", err)
	}
	if !acquired {
		return info, xerr.Conflict("sandbox: workspace selector is already being resolved")
	}
	defer func() {
		if closeErr := lease.Close(); closeErr != nil {
			resultErr = errors.Join(resultErr, xerr.Internal("sandbox: release workspace selector lease", closeErr))
		}
	}()

	record, err := m.readRecord(digest)
	if err == nil {
		if authorizationErr := authorizeRunWorkspace(ctx, record, tenantID, userID, rootRun); authorizationErr != nil {
			return info, authorizationErr
		}
		if record.Scope != request.Scope || record.GroupID != request.GroupID {
			return info, xerr.Conflict("sandbox: workspace selector already exists with a different scope")
		}
		return RunWorkspaceInfo{Handle: handle, Scope: record.Scope, Status: record.Status, LastOutcome: record.LastOutcome}, nil
	}
	if xerr.KindFrom(err) != xerr.KindNotFound {
		return info, err
	}

	now := time.Now().UTC()
	record = runWorkspaceRecord{
		Version:            1,
		Digest:             digest,
		Scope:              request.Scope,
		TenantID:           tenantID,
		OwnerUserID:        userID,
		OwnerRootExecution: rootRun,
		GroupID:            request.GroupID,
		Status:             runWorkspaceStatusActive,
		Phase:              runWorkspacePhaseIdle,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	if err := m.writeRecord(digest, record); err != nil {
		return info, err
	}
	return RunWorkspaceInfo{Handle: handle, Scope: record.Scope, Status: record.Status, LastOutcome: record.LastOutcome}, nil
}

// Claim obtains the exclusive host-local claim and advances the persistent
// fencing counter. A process crash releases the OS lease; the still-claimed
// manifest is then quarantined by Recover or the next Claim attempt.
func (m *RunWorkspaceManager) Claim(ctx context.Context, handle string) (uint64, error) {
	if err := m.beginOperation(); err != nil {
		return 0, err
	}
	defer m.endOperation()
	digest, err := validateRunWorkspaceHandle(handle)
	if err != nil {
		return 0, err
	}
	tenantID, userID, rootRun, err := workspacePrincipal(ctx)
	if err != nil {
		return 0, err
	}
	lease, acquired, err := runtimecleanup.TryAcquire("sandbox-run-workspace:" + digest)
	if err != nil {
		return 0, xerr.Unavailable("sandbox: acquire run workspace claim", err)
	}
	if !acquired {
		return 0, xerr.Conflict("sandbox: run workspace is already claimed")
	}
	keepLease := false
	defer func() {
		if !keepLease {
			_ = lease.Close()
		}
	}()

	record, err := m.readRecord(digest)
	if err != nil {
		return 0, err
	}
	if err := authorizeRunWorkspace(ctx, record, tenantID, userID, rootRun); err != nil {
		return 0, err
	}
	if record.Status != runWorkspaceStatusActive {
		return 0, xerr.Conflict("sandbox: run workspace is not active")
	}
	if record.Phase != runWorkspacePhaseIdle {
		record.Status = runWorkspaceStatusQuarantined
		record.Phase = runWorkspacePhaseIdle
		record.ClaimRootExecution = ""
		record.LastOutcome = "interrupted"
		record.UpdatedAt = time.Now().UTC()
		if writeErr := m.writeRecord(digest, record); writeErr != nil {
			return 0, errors.Join(xerr.Conflict("sandbox: uncertain run workspace quarantined"), writeErr)
		}
		return 0, xerr.Conflict("sandbox: uncertain run workspace quarantined")
	}
	if record.Fence == math.MaxUint64 {
		return 0, xerr.Conflict("sandbox: run workspace fencing counter exhausted")
	}
	record.Fence++
	record.Phase = runWorkspacePhaseClaimed
	record.ClaimRootExecution = rootRun
	record.UpdatedAt = time.Now().UTC()
	if err := m.writeRecord(digest, record); err != nil {
		return 0, err
	}

	m.mu.Lock()
	m.claims[digest] = &runWorkspaceClaim{fence: record.Fence, rootRun: rootRun, lease: lease}
	m.mu.Unlock()
	keepLease = true
	return record.Fence, nil
}

// WriteFile installs a confined file in the Engine session and requires the
// current claim fence. The Engine owns the workspace path and atomic write.
func (m *RunWorkspaceManager) WriteFile(ctx context.Context, handle string, fence uint64, profile Profile, relativePath string, content []byte) error {
	if err := m.beginOperation(); err != nil {
		return err
	}
	defer m.endOperation()
	digest, _, unlock, err := m.lockClaim(ctx, handle, fence, runWorkspacePhaseClaimed)
	if err != nil {
		return err
	}
	defer unlock()
	profile.ApplyDefaults()
	if err := m.policy.ValidateWrite(profile, relativePath, len(content)); err != nil {
		return err
	}
	return m.engine.WriteFile(ctx, runWorkspaceSessionID(digest), profile, relativePath, content)
}

// ReadFile is claim-fenced as well as path-confined so it cannot race another
// run that has claimed the same workspace.
func (m *RunWorkspaceManager) ReadFile(ctx context.Context, handle string, fence uint64, profile Profile, relativePath string) ([]byte, error) {
	if err := m.beginOperation(); err != nil {
		return nil, err
	}
	defer m.endOperation()
	digest, _, unlock, err := m.lockClaim(ctx, handle, fence, runWorkspacePhaseClaimed)
	if err != nil {
		return nil, err
	}
	defer unlock()
	profile.ApplyDefaults()
	return m.engine.ReadFile(ctx, runWorkspaceSessionID(digest), profile, relativePath)
}

// WriteFileNoFollow installs a bounded file through an Engine capability that
// rejects symlink traversal, and requires the current claim fence.
func (m *RunWorkspaceManager) WriteFileNoFollow(ctx context.Context, handle string, fence uint64, profile Profile, relativePath string, content []byte) error {
	if err := m.beginOperation(); err != nil {
		return err
	}
	defer m.endOperation()
	digest, _, unlock, err := m.lockClaim(ctx, handle, fence, runWorkspacePhaseClaimed)
	if err != nil {
		return err
	}
	defer unlock()
	profile.ApplyDefaults()
	if err := m.policy.ValidateWrite(profile, relativePath, len(content)); err != nil {
		return err
	}
	engine, ok := m.engine.(NoFollowFileEngine)
	if !ok {
		return xerr.Unavailable("sandbox: Engine does not support no-follow workspace files")
	}
	return engine.WriteFileNoFollow(ctx, runWorkspaceSessionID(digest), profile, relativePath, content)
}

// ReadFileNoFollow reads a bounded regular file without following symlinks and
// requires the current claim fence.
func (m *RunWorkspaceManager) ReadFileNoFollow(ctx context.Context, handle string, fence uint64, profile Profile, relativePath string) ([]byte, error) {
	if err := m.beginOperation(); err != nil {
		return nil, err
	}
	defer m.endOperation()
	digest, _, unlock, err := m.lockClaim(ctx, handle, fence, runWorkspacePhaseClaimed)
	if err != nil {
		return nil, err
	}
	defer unlock()
	profile.ApplyDefaults()
	engine, ok := m.engine.(NoFollowFileEngine)
	if !ok {
		return nil, xerr.Unavailable("sandbox: Engine does not support no-follow workspace files")
	}
	return engine.ReadFileNoFollow(ctx, runWorkspaceSessionID(digest), profile, relativePath)
}

// EditFileNoFollow replaces exactly one byte sequence while holding the claim
// fence across both the bounded read and atomic no-follow write.
func (m *RunWorkspaceManager) EditFileNoFollow(ctx context.Context, handle string, fence uint64, profile Profile, relativePath string, oldContent, newContent []byte) error {
	if len(oldContent) == 0 {
		return xerr.BadRequest("sandbox: edit text must not be empty")
	}
	if err := m.beginOperation(); err != nil {
		return err
	}
	defer m.endOperation()
	digest, _, unlock, err := m.lockClaim(ctx, handle, fence, runWorkspacePhaseClaimed)
	if err != nil {
		return err
	}
	defer unlock()
	profile.ApplyDefaults()
	if len(oldContent) > profile.MaxFileBytes || len(newContent) > profile.MaxFileBytes {
		return xerr.BadRequest("sandbox: edit text exceeds the configured file limit")
	}
	engine, ok := m.engine.(NoFollowFileEngine)
	if !ok {
		return xerr.Unavailable("sandbox: Engine does not support no-follow workspace files")
	}
	sessionID := runWorkspaceSessionID(digest)
	content, err := engine.ReadFileNoFollow(ctx, sessionID, profile, relativePath)
	if err != nil {
		return err
	}
	if bytes.Count(content, oldContent) != 1 {
		return xerr.Conflict("sandbox: edit text must match exactly once")
	}
	updated := bytes.Replace(content, oldContent, newContent, 1)
	if err := m.policy.ValidateWrite(profile, relativePath, len(updated)); err != nil {
		return err
	}
	return engine.WriteFileNoFollow(ctx, sessionID, profile, relativePath, updated)
}

// Run begins a claimed run before invoking the Engine. Engine errors are
// uncertain: the workspace is quarantined and the claim released. On a normal
// Engine return, callers must call Finish before another run may claim it.
func (m *RunWorkspaceManager) Run(ctx context.Context, handle string, fence uint64, profile Profile, command Command) (ExecutionResult, error) {
	if err := m.beginOperation(); err != nil {
		return ExecutionResult{}, err
	}
	defer m.endOperation()
	if m.engine.Name() == "in_process" {
		return ExecutionResult{}, xerr.Unavailable("sandbox: run workspaces require a container engine; in-process execution is not isolation")
	}
	digest, record, unlock, err := m.lockClaim(ctx, handle, fence, runWorkspacePhaseClaimed)
	if err != nil {
		return ExecutionResult{}, err
	}
	defer unlock()
	profile.ApplyDefaults()
	if err := m.policy.ValidateProfile(profile); err != nil {
		return ExecutionResult{}, err
	}
	if err := m.policy.ValidateCommand(profile, command); err != nil {
		return ExecutionResult{}, err
	}
	record.Phase = runWorkspacePhaseRunning
	record.UpdatedAt = time.Now().UTC()
	if err := m.writeRecord(digest, record); err != nil {
		return ExecutionResult{}, errors.Join(err, m.releaseClaim(digest, fence))
	}
	result, runErr := m.engine.Run(ctx, runWorkspaceSessionID(digest), profile, command)
	contextErr := ctx.Err()
	if runErr == nil && contextErr == nil {
		record.Phase = runWorkspacePhaseClaimed
		record.UpdatedAt = time.Now().UTC()
		if err := m.writeRecord(digest, record); err != nil {
			record.Status = runWorkspaceStatusQuarantined
			record.Phase = runWorkspacePhaseIdle
			record.ClaimRootExecution = ""
			record.LastOutcome = "uncertain"
			record.UpdatedAt = time.Now().UTC()
			stateErr := m.writeRecord(digest, record)
			closeErr := m.releaseClaim(digest, fence)
			return ExecutionResult{}, errors.Join(err, stateErr, closeErr)
		}
		if contextErr = ctx.Err(); contextErr == nil {
			return result, nil
		}
	}

	record.Status = runWorkspaceStatusQuarantined
	record.Phase = runWorkspacePhaseIdle
	record.ClaimRootExecution = ""
	record.LastOutcome = "uncertain"
	record.UpdatedAt = time.Now().UTC()
	stateErr := m.writeRecord(digest, record)
	closeErr := m.releaseClaim(digest, fence)
	return ExecutionResult{}, errors.Join(runErr, contextErr, stateErr, closeErr)
}

// Finish stops every workspace-owned service, records the known outcome, and
// releases the claim. If a stop fails, remaining ownership stays durable and the
// non-idle record is left for safe retry and quarantine during recovery.
func (m *RunWorkspaceManager) Finish(ctx context.Context, handle string, fence uint64, outcome string) error {
	if err := m.beginOperation(); err != nil {
		return err
	}
	defer m.endOperation()
	if outcome != "completed" && outcome != "failed" {
		return xerr.BadRequest("sandbox: workspace outcome must be completed or failed")
	}
	digest, record, unlock, err := m.lockClaim(ctx, handle, fence, runWorkspacePhaseClaimed)
	if err != nil {
		return err
	}
	defer unlock()
	if err := m.stopWorkspaceServices(ctx, digest, &record, ""); err != nil {
		return errors.Join(
			xerr.Unavailable("sandbox: stop run workspace services before finishing", err),
			m.releaseClaim(digest, fence),
		)
	}
	record.Phase = runWorkspacePhaseIdle
	record.ClaimRootExecution = ""
	record.LastOutcome = outcome
	record.UpdatedAt = time.Now().UTC()
	writeErr := m.writeRecord(digest, record)
	closeErr := m.releaseClaim(digest, fence)
	return errors.Join(writeErr, closeErr)
}

// Cleanup removes a known-idle Engine session. Repeating cleanup after the
// manifest reaches cleaned is a no-op; failures remain in cleaning and can be
// retried by Cleanup or Recover.
func (m *RunWorkspaceManager) Cleanup(ctx context.Context, handle string, fence uint64) error {
	if err := m.beginOperation(); err != nil {
		return err
	}
	defer m.endOperation()
	digest, err := validateRunWorkspaceHandle(handle)
	if err != nil {
		return err
	}
	tenantID, userID, rootRun, err := workspacePrincipal(ctx)
	if err != nil {
		return err
	}
	record, err := m.readRecord(digest)
	if err != nil {
		return err
	}
	if authorizeErr := authorizeRunWorkspace(ctx, record, tenantID, userID, rootRun); authorizeErr != nil {
		return authorizeErr
	}
	if done, cleanErr := runWorkspaceCleanupComplete(record, fence); done {
		return cleanErr
	}
	return m.cleanupRunWorkspace(ctx, digest, tenantID, userID, rootRun, fence)
}

func runWorkspaceCleanupComplete(record runWorkspaceRecord, fence uint64) (bool, error) {
	if record.Status != runWorkspaceStatusCleaned {
		return false, nil
	}
	if record.Fence == 0 || record.Fence != fence {
		return true, xerr.Conflict("sandbox: stale or mismatched run workspace fence")
	}
	return true, nil
}

func (m *RunWorkspaceManager) cleanupRunWorkspace(ctx context.Context, digest, tenantID, userID, rootRun string, fence uint64) error {
	lease, acquired, err := runtimecleanup.TryAcquire("sandbox-run-workspace:" + digest)
	if err != nil {
		return xerr.Unavailable("sandbox: acquire run workspace cleanup claim", err)
	}
	if !acquired {
		return xerr.Conflict("sandbox: run workspace is already claimed")
	}
	defer lease.Close()

	record, err := m.readRecord(digest)
	if err != nil {
		return err
	}
	if authorizeErr := authorizeRunWorkspace(ctx, record, tenantID, userID, rootRun); authorizeErr != nil {
		return authorizeErr
	}
	if done, cleanErr := runWorkspaceCleanupComplete(record, fence); done {
		return cleanErr
	}
	if record.Status == runWorkspaceStatusQuarantined {
		return xerr.Conflict("sandbox: quarantined run workspace cannot be cleaned automatically")
	}
	if (record.Status != runWorkspaceStatusActive && record.Status != runWorkspaceStatusCleaning) ||
		record.Phase != runWorkspacePhaseIdle || record.Fence == 0 || record.Fence != fence {
		return xerr.Conflict("sandbox: stale or mismatched run workspace fence")
	}
	record.Status = runWorkspaceStatusCleaning
	record.UpdatedAt = time.Now().UTC()
	if err := m.writeRecord(digest, record); err != nil {
		return err
	}
	if err := m.stopWorkspaceServices(ctx, digest, &record, ""); err != nil {
		return xerr.Unavailable("sandbox: stop run workspace services", err)
	}
	if err := m.engine.Reset(ctx, runWorkspaceSessionID(digest)); err != nil {
		return xerr.Unavailable("sandbox: reset run workspace", err)
	}
	record.Status = runWorkspaceStatusCleaned
	record.LastOutcome = "cleaned"
	record.UpdatedAt = time.Now().UTC()
	return m.writeRecord(digest, record)
}

// Recover stops services from uncertain claimed/running workspaces before
// quarantine and retries cleanup already durably entered in the cleaning state.
// It requires a trusted tenant-scoped Kernel permission; active claims are skipped.
func (m *RunWorkspaceManager) Recover(ctx context.Context) (RunWorkspaceRecovery, error) {
	if err := m.beginOperation(); err != nil {
		return RunWorkspaceRecovery{}, err
	}
	defer m.endOperation()
	var result RunWorkspaceRecovery
	tenantID, userID := xctx.TenantIDFrom(ctx), xctx.UserIDFrom(ctx)
	if tenantID == "" || userID == "" || !xctx.HasPermission(ctx, runWorkspaceRecoverPermission) {
		return result, xerr.Forbidden("sandbox: workspace recovery requires identity and sandbox.workspace.recover permission")
	}
	entries, err := m.readEntries()
	if err != nil {
		return result, xerr.Internal("sandbox: list run workspace records", err)
	}
	var resultErr error
	for _, entry := range entries {
		digest, ok := runWorkspaceRecordDigest(entry)
		if !ok {
			continue
		}
		entryResult, entryErr := m.recoverRunWorkspace(ctx, digest, tenantID)
		result.Quarantined += entryResult.Quarantined
		result.Cleaned += entryResult.Cleaned
		result.Busy += entryResult.Busy
		resultErr = errors.Join(resultErr, entryErr)
	}
	return result, resultErr
}

func runWorkspaceRecordDigest(entry fs.DirEntry) (string, bool) {
	if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
		return "", false
	}
	digest := strings.TrimSuffix(entry.Name(), ".json")
	if len(digest) != sha256.Size*2 {
		return "", false
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return "", false
	}
	return digest, true
}

func (m *RunWorkspaceManager) recoverRunWorkspace(ctx context.Context, digest, tenantID string) (result RunWorkspaceRecovery, resultErr error) {
	lease, acquired, err := runtimecleanup.TryAcquire("sandbox-run-workspace:" + digest)
	if err != nil {
		return result, fmt.Errorf("claim workspace %s for recovery: %w", digest, err)
	}
	if !acquired {
		result.Busy++
		return result, nil
	}
	defer func() { resultErr = errors.Join(resultErr, lease.Close()) }()

	record, err := m.readRecord(digest)
	if err != nil {
		return result, err
	}
	if record.TenantID != tenantID {
		return result, nil
	}
	switch {
	case record.Status == runWorkspaceStatusActive && (record.Phase == runWorkspacePhaseClaimed || record.Phase == runWorkspacePhaseRunning):
		serviceErr := m.stopWorkspaceServices(ctx, digest, &record, "")
		record.Status = runWorkspaceStatusQuarantined
		record.Phase = runWorkspacePhaseIdle
		record.ClaimRootExecution = ""
		record.LastOutcome = "interrupted"
		record.UpdatedAt = time.Now().UTC()
		if writeErr := m.writeRecord(digest, record); writeErr != nil {
			return result, errors.Join(serviceErr, writeErr)
		}
		result.Quarantined++
		if serviceErr != nil {
			return result, xerr.Unavailable("sandbox: stop services from interrupted workspace run", serviceErr)
		}
	case record.Status == runWorkspaceStatusQuarantined && len(record.Services) != 0:
		if serviceErr := m.stopWorkspaceServices(ctx, digest, &record, ""); serviceErr != nil {
			return result, xerr.Unavailable("sandbox: retry stopping services from quarantined workspace", serviceErr)
		}
	case record.Status == runWorkspaceStatusCleaning:
		if serviceErr := m.stopWorkspaceServices(ctx, digest, &record, ""); serviceErr != nil {
			return result, xerr.Unavailable("sandbox: finish interrupted workspace service cleanup", serviceErr)
		}
		if resetErr := m.engine.Reset(ctx, runWorkspaceSessionID(digest)); resetErr != nil {
			return result, xerr.Unavailable("sandbox: finish interrupted workspace cleanup", resetErr)
		}
		record.Status = runWorkspaceStatusCleaned
		record.LastOutcome = "cleaned"
		record.UpdatedAt = time.Now().UTC()
		if writeErr := m.writeRecord(digest, record); writeErr != nil {
			return result, writeErr
		}
		result.Cleaned++
	}
	return result, nil
}

// Close releases in-memory claims without making an uncertain run appear
// complete. A later Recover call will quarantine any unfinished records.
func (m *RunWorkspaceManager) Close() error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.stateMu.Lock()
	if m.closed {
		m.stateMu.Unlock()
		return nil
	}
	m.closed = true
	rootErr := m.root.Close()
	m.root = nil
	m.stateMu.Unlock()

	m.mu.Lock()
	claims := make([]*runWorkspaceClaim, 0, len(m.claims))
	for digest, claim := range m.claims {
		claims = append(claims, claim)
		delete(m.claims, digest)
	}
	m.mu.Unlock()
	var closeErr error
	for _, claim := range claims {
		closeErr = errors.Join(closeErr, claim.lease.Close())
	}
	return errors.Join(closeErr, rootErr)
}

func (m *RunWorkspaceManager) beginOperation() error {
	m.opMu.RLock()
	m.stateMu.RLock()
	closed := m.closed
	m.stateMu.RUnlock()
	if closed {
		m.opMu.RUnlock()
		return xerr.Shutdown("sandbox: run workspace manager is closed")
	}
	return nil
}

func (m *RunWorkspaceManager) endOperation() { m.opMu.RUnlock() }

func (m *RunWorkspaceManager) lockClaim(ctx context.Context, handle string, fence uint64, phases ...string) (digest string, record runWorkspaceRecord, unlock func(), err error) {
	var claim *runWorkspaceClaim
	_, _, claim, err = m.checkClaim(ctx, handle, fence, phases...)
	if err != nil {
		return "", runWorkspaceRecord{}, nil, err
	}
	claim.mu.Lock()
	digest, record, current, err := m.checkClaim(ctx, handle, fence, phases...)
	if err != nil {
		claim.mu.Unlock()
		return "", runWorkspaceRecord{}, nil, err
	}
	if current != claim {
		claim.mu.Unlock()
		return "", runWorkspaceRecord{}, nil, xerr.Conflict("sandbox: run workspace claim changed")
	}
	return digest, record, claim.mu.Unlock, nil
}

func (m *RunWorkspaceManager) checkClaim(ctx context.Context, handle string, fence uint64, phases ...string) (string, runWorkspaceRecord, *runWorkspaceClaim, error) {
	digest, err := validateRunWorkspaceHandle(handle)
	if err != nil {
		return "", runWorkspaceRecord{}, nil, err
	}
	tenantID, userID, rootRun, err := workspacePrincipal(ctx)
	if err != nil {
		return "", runWorkspaceRecord{}, nil, err
	}
	record, err := m.readRecord(digest)
	if err != nil {
		return "", runWorkspaceRecord{}, nil, err
	}
	if err := authorizeRunWorkspace(ctx, record, tenantID, userID, rootRun); err != nil {
		return "", runWorkspaceRecord{}, nil, err
	}
	m.mu.Lock()
	claim := m.claims[digest]
	m.mu.Unlock()
	if claim == nil || claim.fence != fence || claim.rootRun != rootRun || record.Fence != fence || record.Status != runWorkspaceStatusActive {
		return "", runWorkspaceRecord{}, nil, xerr.Conflict("sandbox: stale or mismatched run workspace fence")
	}
	phaseOK := false
	for _, phase := range phases {
		phaseOK = phaseOK || record.Phase == phase
	}
	if !phaseOK || record.ClaimRootExecution != rootRun {
		return "", runWorkspaceRecord{}, nil, xerr.Conflict("sandbox: run workspace is not held by this claim")
	}
	return digest, record, claim, nil
}

func (m *RunWorkspaceManager) releaseClaim(digest string, fence uint64) error {
	m.mu.Lock()
	claim := m.claims[digest]
	if claim == nil || claim.fence != fence {
		m.mu.Unlock()
		return nil
	}
	delete(m.claims, digest)
	m.mu.Unlock()
	return claim.lease.Close()
}

func (m *RunWorkspaceManager) readRecord(digest string) (runWorkspaceRecord, error) {
	if _, err := hex.DecodeString(digest); err != nil || len(digest) != sha256.Size*2 {
		return runWorkspaceRecord{}, xerr.BadRequest("sandbox: invalid run workspace handle")
	}
	m.stateMu.RLock()
	if m.closed || m.root == nil {
		m.stateMu.RUnlock()
		return runWorkspaceRecord{}, xerr.Shutdown("sandbox: run workspace manager is closed")
	}
	data, err := m.root.ReadFile(digest + ".json")
	m.stateMu.RUnlock()
	if errors.Is(err, fs.ErrNotExist) {
		return runWorkspaceRecord{}, xerr.NotFound("sandbox: run workspace not found")
	}
	if err != nil {
		return runWorkspaceRecord{}, xerr.Internal("sandbox: read run workspace record", err)
	}
	var record runWorkspaceRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return runWorkspaceRecord{}, xerr.Internal("sandbox: decode run workspace record", err)
	}
	if record.Version != 1 || record.Digest != digest || !validRunWorkspaceScope(record.Scope) || !validRunWorkspaceStatus(record.Status) || !validRunWorkspaceServices(record.Services) {
		return runWorkspaceRecord{}, xerr.Internal("sandbox: invalid run workspace record")
	}
	return record, nil
}

func (m *RunWorkspaceManager) writeRecord(digest string, record runWorkspaceRecord) error {
	data, err := json.Marshal(record)
	if err != nil {
		return xerr.Internal("sandbox: encode run workspace record", err)
	}
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	if m.closed || m.root == nil {
		return xerr.Shutdown("sandbox: run workspace manager is closed")
	}
	if err := m.root.WriteFileAtomic(digest+".json", data, 0o600); err != nil {
		return xerr.Internal("sandbox: persist run workspace record", err)
	}
	return nil
}

func (m *RunWorkspaceManager) readEntries() ([]fs.DirEntry, error) {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	if m.closed || m.root == nil {
		return nil, xerr.Shutdown("sandbox: run workspace manager is closed")
	}
	return fs.ReadDir(m.root.FS(), ".")
}

func workspacePrincipal(ctx context.Context) (tenantID, userID, rootRun string, err error) {
	tenantID = xctx.TenantIDFrom(ctx)
	userID = xctx.UserIDFrom(ctx)
	rootRun = xctx.RootExecutionIDFrom(ctx)
	if rootRun == "" {
		rootRun = xctx.ExecutionIDFrom(ctx)
	}
	if tenantID == "" || userID == "" || rootRun == "" {
		return "", "", "", xerr.Forbidden("sandbox: workspace access requires trusted tenant, user, and execution identity")
	}
	return tenantID, userID, rootRun, nil
}

func authorizeRunWorkspace(ctx context.Context, record runWorkspaceRecord, tenantID, userID, rootRun string) error {
	if record.TenantID != tenantID {
		return xerr.Forbidden("sandbox: run workspace belongs to another tenant")
	}
	switch record.Scope {
	case RunWorkspaceScopeSession:
		if record.OwnerUserID != userID || record.OwnerRootExecution != rootRun {
			return xerr.Forbidden("sandbox: run workspace is outside this execution scope")
		}
	case RunWorkspaceScopeUser:
		if record.OwnerUserID != userID {
			return xerr.Forbidden("sandbox: run workspace belongs to another user")
		}
	case RunWorkspaceScopeGroup:
		if !validWorkspaceGroupID(record.GroupID) || !xctx.HasPermission(ctx, runWorkspaceGroupPermissionPrefix+record.GroupID) {
			return xerr.Forbidden("sandbox: caller lacks permission for the run workspace group")
		}
	default:
		return xerr.Internal("sandbox: invalid run workspace scope")
	}
	return nil
}

func validRunWorkspaceScope(scope string) bool {
	return scope == RunWorkspaceScopeSession || scope == RunWorkspaceScopeUser || scope == RunWorkspaceScopeGroup
}

func validRunWorkspaceStatus(status string) bool {
	return status == runWorkspaceStatusActive || status == runWorkspaceStatusQuarantined || status == runWorkspaceStatusCleaning || status == runWorkspaceStatusCleaned
}

func validWorkspaceGroupID(groupID string) bool {
	if groupID == "" || len(groupID) > 64 {
		return false
	}
	for index, r := range groupID {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || (index > 0 && (r == '.' || r == '_' || r == '-')) {
			continue
		}
		return false
	}
	return true
}

func validateRunWorkspaceHandle(handle string) (string, error) {
	if !strings.HasPrefix(handle, "ws1_") && !strings.HasPrefix(handle, "ws2_") {
		return "", xerr.BadRequest("sandbox: invalid run workspace handle")
	}
	prefix := "ws1_"
	if strings.HasPrefix(handle, "ws2_") {
		prefix = "ws2_"
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(handle, prefix))
	if err != nil || len(decoded) != 32 {
		return "", xerr.BadRequest("sandbox: invalid run workspace handle")
	}
	return runWorkspaceDigest(handle), nil
}

func runWorkspaceSelectorHandle(workspaceID, scope, tenantID, userID, groupID string) (handle, digest string, resultErr error) {
	if workspaceID == "" || len(workspaceID) > 256 || strings.TrimSpace(workspaceID) != workspaceID || !utf8.ValidString(workspaceID) {
		return "", "", xerr.BadRequest("sandbox: invalid workspace_id")
	}
	if tenantID == "" || (scope != RunWorkspaceScopeUser && scope != RunWorkspaceScopeGroup) {
		return "", "", xerr.BadRequest("sandbox: invalid workspace selector namespace")
	}
	for _, char := range workspaceID {
		if unicode.IsControl(char) {
			return "", "", xerr.BadRequest("sandbox: invalid workspace_id")
		}
	}
	selector := struct {
		Scope       string `json:"scope"`
		TenantID    string `json:"tenant_id"`
		UserID      string `json:"user_id,omitempty"`
		GroupID     string `json:"group_id,omitempty"`
		WorkspaceID string `json:"workspace_id"`
	}{Scope: scope, TenantID: tenantID, WorkspaceID: workspaceID}
	if scope == RunWorkspaceScopeUser {
		if userID == "" || groupID != "" {
			return "", "", xerr.BadRequest("sandbox: invalid user workspace selector namespace")
		}
		selector.UserID = userID
	} else {
		if !validWorkspaceGroupID(groupID) || userID == "" {
			return "", "", xerr.BadRequest("sandbox: invalid group workspace selector namespace")
		}
		selector.GroupID = groupID
	}
	selectorJSON, err := json.Marshal(selector)
	if err != nil {
		return "", "", xerr.Internal("sandbox: encode workspace selector", err)
	}
	selectorDigest := sha256.Sum256(append([]byte("nexss-sandbox-workspace-selector\x00"), selectorJSON...))
	handle = "ws2_" + base64.RawURLEncoding.EncodeToString(selectorDigest[:])
	digest, resultErr = validateRunWorkspaceHandle(handle)
	return handle, digest, resultErr
}

func runWorkspaceDigest(handle string) string {
	sum := sha256.Sum256([]byte(handle))
	return hex.EncodeToString(sum[:])
}

func runWorkspaceSessionID(digest string) string {
	return "run-workspace-" + digest
}
