package sandbox

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/nexssp/kernel/xerr"

	"github.com/nexssp/sandbox/internal/runtimecleanup"
)

// ResetQuarantined permanently discards one quarantined workspace and makes its
// stable selector usable again. Callers must obtain explicit owner confirmation
// that the workspace contents will be discarded before invoking this method.
//
// The manager authorizes the owner, acquires the workspace lease, requires an
// idle quarantined record, stops recorded services, and resets only the selected
// Engine session. It leaves the record quarantined if cleanup or persistence
// fails; it never treats an uncertain session as active automatically.
func (m *RunWorkspaceManager) ResetQuarantined(ctx context.Context, handle string) (resultErr error) {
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
		return xerr.Unavailable("sandbox: acquire quarantined workspace reset lease", err)
	}
	if !acquired {
		return xerr.Conflict("sandbox: quarantined workspace is busy")
	}
	defer func() {
		if closeErr := lease.Close(); closeErr != nil {
			resultErr = errors.Join(resultErr, xerr.Internal("sandbox: release quarantined workspace reset lease", closeErr))
		}
	}()

	// Re-read and re-authorize under the exclusive OS lease. This also protects
	// against another manager instance changing the record between the first read
	// and lease acquisition.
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
		return xerr.Unavailable("sandbox: stop quarantined workspace services before reset", err)
	}
	if err := m.engine.Reset(ctx, runWorkspaceSessionID(digest)); err != nil {
		return xerr.Unavailable("sandbox: reset quarantined workspace", err)
	}

	// Advancing the fence makes every earlier claim stale. Persisting this only
	// after Engine.Reset succeeds ensures failures remain quarantined.
	record.Status = runWorkspaceStatusActive
	record.Phase = runWorkspacePhaseIdle
	record.ClaimRootExecution = ""
	record.Fence++
	record.LastOutcome = "reset"
	record.Services = nil
	record.UpdatedAt = time.Now().UTC()
	return m.writeRecord(digest, record)
}
