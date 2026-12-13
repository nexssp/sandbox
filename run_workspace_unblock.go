package sandbox

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/nexssp/kernel/xerr"

	"github.com/nexssp/sandbox/internal/runtimecleanup"
)

// UnblockQuarantined resumes one quarantined workspace without resetting its
// Engine session or deleting workspace files. The caller must explicitly choose
// this operation after reviewing the quarantine reason and accepting that partial
// changes from the interrupted run may remain.
//
// The manager authorizes the owner, acquires the workspace lease, requires an
// idle quarantined record, stops every recorded service, and advances the fence
// before making the stable workspace usable again. Any failed check or cleanup
// leaves the workspace quarantined.
func (m *RunWorkspaceManager) UnblockQuarantined(ctx context.Context, handle string) (resultErr error) {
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
	if authErr := authorizeRunWorkspace(ctx, record, tenantID, userID, rootRun); authErr != nil {
		return authErr
	}

	lease, acquired, err := runtimecleanup.TryAcquire("sandbox-run-workspace:" + digest)
	if err != nil {
		return xerr.Unavailable("sandbox: acquire quarantined workspace unblock lease", err)
	}
	if !acquired {
		return xerr.Conflict("sandbox: quarantined workspace is busy")
	}
	defer func() {
		if closeErr := lease.Close(); closeErr != nil {
			resultErr = errors.Join(resultErr, xerr.Internal("sandbox: release quarantined workspace unblock lease", closeErr))
		}
	}()

	// Re-read and re-authorize while holding the exclusive host-local lease.
	record, err = m.readRecord(digest)
	if err != nil {
		return err
	}
	if authErr := authorizeRunWorkspace(ctx, record, tenantID, userID, rootRun); authErr != nil {
		return authErr
	}
	if record.Status != runWorkspaceStatusQuarantined {
		return xerr.Conflict("sandbox: workspace is no longer quarantined")
	}
	if record.Phase != runWorkspacePhaseIdle || record.ClaimRootExecution != "" {
		return xerr.Conflict("sandbox: quarantined workspace has an active or uncertain claim")
	}
	if record.Fence == 0 || record.Fence == math.MaxUint64 {
		return xerr.Conflict("sandbox: workspace fencing state cannot be advanced safely")
	}

	if err := m.stopWorkspaceServices(ctx, digest, &record, ""); err != nil {
		return xerr.Unavailable("sandbox: stop quarantined workspace services before unblock", err)
	}

	// Do not call Engine.Reset here: preserving the Engine session is the purpose
	// of this explicit recovery path. Advancing the fence invalidates every prior
	// claim before a new worker may use the same files.
	record.Status = runWorkspaceStatusActive
	record.Phase = runWorkspacePhaseIdle
	record.ClaimRootExecution = ""
	record.Fence++
	record.LastOutcome = "unblocked"
	record.Services = nil
	record.UpdatedAt = time.Now().UTC()
	return m.writeRecord(digest, record)
}
