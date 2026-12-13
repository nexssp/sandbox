package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/nexssp/kernel/xerr"
)

const runWorkspaceServiceStopTimeout = 10 * time.Second

// StartService starts a profile-bounded service inside the session derived from
// handle. The active claim fence is checked and the opaque service ownership is
// durably recorded before the engine is called.
func (m *RunWorkspaceManager) StartService(ctx context.Context, handle string, fence uint64, request RunWorkspaceServiceStartRequest) (ServiceInfo, error) {
	if err := m.beginOperation(); err != nil {
		return ServiceInfo{}, err
	}
	defer m.endOperation()

	digest, record, unlock, err := m.lockClaim(ctx, handle, fence, runWorkspacePhaseClaimed)
	if err != nil {
		return ServiceInfo{}, err
	}
	defer unlock()

	engine, ok := m.engine.(ServiceEngine)
	if !ok {
		return ServiceInfo{}, xerr.Unavailable("sandbox: Engine does not support managed services")
	}

	profile := cloneRunWorkspaceProfile(request.Profile)
	profile.ApplyDefaults()
	if profileErr := m.policy.ValidateProfile(profile); profileErr != nil {
		return ServiceInfo{}, profileErr
	}
	if request.Port < 1024 || request.Port > 65535 {
		return ServiceInfo{}, xerr.BadRequest("sandbox: service port must be between 1024 and 65535")
	}
	command := cloneRunWorkspaceCommand(request.Command)
	if len(command.Stdin) != 0 {
		return ServiceInfo{}, xerr.BadRequest("sandbox: service command must not include stdin")
	}
	if command.Dir != "" && filepath.Clean(command.Dir) != filepath.Clean(profile.Workspace) {
		return ServiceInfo{}, xerr.BadRequest("sandbox: service command directory must be the profile workspace")
	}
	if commandErr := m.policy.ValidateCommand(profile, command); commandErr != nil {
		return ServiceInfo{}, commandErr
	}

	// A prior process may have been interrupted after recording a pending start.
	// Reconcile it before allocating another service, retaining ownership if stop
	// cannot be confirmed.
	if reconcileErr := m.stopWorkspaceServices(ctx, digest, &record, runWorkspaceServiceStarting); reconcileErr != nil {
		return ServiceInfo{}, reconcileErr
	}

	id, err := newRunWorkspaceServiceID(record.Services)
	if err != nil {
		return ServiceInfo{}, xerr.Internal("sandbox: generate service ID", err)
	}
	owned := runWorkspaceServiceRecord{ID: id, Port: request.Port, State: runWorkspaceServiceStarting}
	record.Services = append(record.Services, owned)
	record.UpdatedAt = time.Now().UTC()
	if err := m.writeRecord(digest, record); err != nil {
		return ServiceInfo{}, err
	}

	info, startErr := engine.StartService(ctx, ServiceStartRequest{
		ServiceID: id,
		SessionID: runWorkspaceSessionID(digest),
		Profile:   profile,
		Command:   command,
		Port:      request.Port,
	})
	if startErr != nil {
		return ServiceInfo{}, errors.Join(startErr, m.rollbackRunWorkspaceStart(ctx, engine, digest, &record, id))
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return ServiceInfo{}, errors.Join(contextErr, m.rollbackRunWorkspaceStart(ctx, engine, digest, &record, id))
	}
	if err := validateRunWorkspaceServiceInfo(info, id, request.Port); err != nil {
		return ServiceInfo{}, errors.Join(err, m.rollbackRunWorkspaceStart(ctx, engine, digest, &record, id))
	}
	if !info.Running {
		return ServiceInfo{}, errors.Join(xerr.Internal("sandbox: Engine returned a non-running service from start"), m.rollbackRunWorkspaceStart(ctx, engine, digest, &record, id))
	}

	index := findRunWorkspaceService(record.Services, id)
	if index < 0 {
		return ServiceInfo{}, errors.New("sandbox: pending service ownership disappeared")
	}
	record.Services[index].State = runWorkspaceServiceRunning
	record.Services[index].HostPort = info.HostPort
	record.UpdatedAt = time.Now().UTC()
	if err := m.writeRecord(digest, record); err != nil {
		// Keep the durable pending record. A stop is attempted immediately, and
		// recovery can safely retry if either cleanup or persistence fails.
		return ServiceInfo{}, errors.Join(err, m.rollbackRunWorkspaceStart(ctx, engine, digest, &record, id))
	}
	return info, nil
}

// ServiceStatus reports a service only when its ownership is recorded in this
// workspace and the caller still holds the matching active fence.
func (m *RunWorkspaceManager) ServiceStatus(ctx context.Context, handle string, fence uint64, serviceID string) (ServiceInfo, error) {
	if err := m.beginOperation(); err != nil {
		return ServiceInfo{}, err
	}
	defer m.endOperation()

	digest, record, unlock, err := m.lockClaim(ctx, handle, fence, runWorkspacePhaseClaimed)
	if err != nil {
		return ServiceInfo{}, err
	}
	defer unlock()
	index := findRunWorkspaceService(record.Services, serviceID)
	if index < 0 {
		return ServiceInfo{}, fmt.Errorf("%w: %q", ErrUnknownService, serviceID)
	}
	engine, ok := m.engine.(ServiceEngine)
	if !ok {
		return ServiceInfo{}, xerr.Unavailable("sandbox: Engine does not support managed services")
	}
	info, err := engine.ServiceStatus(ctx, serviceID)
	if err != nil {
		return ServiceInfo{}, err
	}
	owned := record.Services[index]
	if err := validateRunWorkspaceServiceInfo(info, serviceID, owned.Port); err != nil {
		return ServiceInfo{}, err
	}
	if owned.State == runWorkspaceServiceRunning && owned.HostPort != info.HostPort {
		return ServiceInfo{}, xerr.Conflict("sandbox: Engine returned a different host port for an owned service")
	}
	if owned.State == runWorkspaceServiceStarting {
		record.Services[index].State = runWorkspaceServiceRunning
		record.Services[index].HostPort = info.HostPort
		record.UpdatedAt = time.Now().UTC()
		if err := m.writeRecord(digest, record); err != nil {
			return ServiceInfo{}, err
		}
	}
	return info, nil
}

// StopService stops an owned service and removes its ownership record only after
// the engine confirms removal (or confirms that the service is already absent).
func (m *RunWorkspaceManager) StopService(ctx context.Context, handle string, fence uint64, serviceID string) error {
	if err := m.beginOperation(); err != nil {
		return err
	}
	defer m.endOperation()

	digest, record, unlock, err := m.lockClaim(ctx, handle, fence, runWorkspacePhaseClaimed)
	if err != nil {
		return err
	}
	defer unlock()
	index := findRunWorkspaceService(record.Services, serviceID)
	if index < 0 {
		return fmt.Errorf("%w: %q", ErrUnknownService, serviceID)
	}
	engine, ok := m.engine.(ServiceEngine)
	if !ok {
		return xerr.Unavailable("sandbox: Engine does not support managed services")
	}
	if err := engine.StopService(ctx, serviceID); err != nil && !errors.Is(err, ErrUnknownService) {
		return err
	}
	record.Services = removeRunWorkspaceService(record.Services, serviceID)
	record.UpdatedAt = time.Now().UTC()
	return m.writeRecord(digest, record)
}

func (m *RunWorkspaceManager) stopStartedService(ctx context.Context, engine ServiceEngine, serviceID string) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), runWorkspaceServiceStopTimeout)
	defer cancel()
	if err := engine.StopService(cleanupCtx, serviceID); err != nil && !errors.Is(err, ErrUnknownService) {
		return xerr.Unavailable("sandbox: stop service after incomplete start", err)
	}
	return nil
}

func (m *RunWorkspaceManager) rollbackRunWorkspaceStart(ctx context.Context, engine ServiceEngine, digest string, record *runWorkspaceRecord, serviceID string) error {
	if err := m.stopStartedService(ctx, engine, serviceID); err != nil {
		return err
	}
	record.Services = removeRunWorkspaceService(record.Services, serviceID)
	record.UpdatedAt = time.Now().UTC()
	return m.writeRecord(digest, *record)
}

// stopWorkspaceServices processes one service at a time and persists every
// confirmed removal. Failed IDs remain in the record for a later safe retry.
func (m *RunWorkspaceManager) stopWorkspaceServices(ctx context.Context, digest string, record *runWorkspaceRecord, state string) error {
	if len(record.Services) == 0 {
		return nil
	}
	engine, ok := m.engine.(ServiceEngine)
	if !ok {
		return xerr.Unavailable("sandbox: cannot recover owned services without a service-capable Engine")
	}
	services := slices.Clone(record.Services)
	var resultErr error
	for _, service := range services {
		if state != "" && service.State != state {
			continue
		}
		if err := engine.StopService(ctx, service.ID); err != nil && !errors.Is(err, ErrUnknownService) {
			resultErr = errors.Join(resultErr, fmt.Errorf("stop workspace service %q: %w", service.ID, err))
			continue
		}
		record.Services = removeRunWorkspaceService(record.Services, service.ID)
		record.UpdatedAt = time.Now().UTC()
		if err := m.writeRecord(digest, *record); err != nil {
			return errors.Join(resultErr, err)
		}
	}
	return resultErr
}

func newRunWorkspaceServiceID(services []runWorkspaceServiceRecord) (string, error) {
	for range 4 {
		value := make([]byte, 16)
		if _, err := rand.Read(value); err != nil {
			return "", err
		}
		id := hex.EncodeToString(value)
		if findRunWorkspaceService(services, id) < 0 {
			return id, nil
		}
	}
	return "", errors.New("unable to allocate a unique service ID")
}

func findRunWorkspaceService(services []runWorkspaceServiceRecord, id string) int {
	for index := range services {
		if services[index].ID == id {
			return index
		}
	}
	return -1
}

func removeRunWorkspaceService(services []runWorkspaceServiceRecord, id string) []runWorkspaceServiceRecord {
	index := findRunWorkspaceService(services, id)
	if index < 0 {
		return services
	}
	copy(services[index:], services[index+1:])
	services[len(services)-1] = runWorkspaceServiceRecord{}
	return services[:len(services)-1]
}

func validateRunWorkspaceServiceInfo(info ServiceInfo, id string, port int) error {
	if info.ID != id || info.Port != port || info.HostPort < 1 || info.HostPort > 65535 {
		return xerr.Internal("sandbox: Engine returned invalid managed service information")
	}
	return nil
}

func validRunWorkspaceServices(services []runWorkspaceServiceRecord) bool {
	seen := make(map[string]struct{}, len(services))
	for _, service := range services {
		decoded, err := hex.DecodeString(service.ID)
		if err != nil || len(decoded) != 16 || hex.EncodeToString(decoded) != service.ID || service.Port < 1024 || service.Port > 65535 {
			return false
		}
		if _, duplicate := seen[service.ID]; duplicate {
			return false
		}
		seen[service.ID] = struct{}{}
		switch service.State {
		case runWorkspaceServiceStarting:
			if service.HostPort != 0 {
				return false
			}
		case runWorkspaceServiceRunning:
			if service.HostPort < 1 || service.HostPort > 65535 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func cloneRunWorkspaceProfile(profile Profile) Profile {
	profile.Preinstalled = slices.Clone(profile.Preinstalled)
	profile.AllowedExecutables = slices.Clone(profile.AllowedExecutables)
	profile.AllowedEnvKeys = slices.Clone(profile.AllowedEnvKeys)
	profile.WritablePaths = slices.Clone(profile.WritablePaths)
	return profile
}

func cloneRunWorkspaceCommand(command Command) Command {
	command.Argv = slices.Clone(command.Argv)
	command.Env = slices.Clone(command.Env)
	command.Stdin = slices.Clone(command.Stdin)
	return command
}
