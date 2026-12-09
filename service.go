package sandbox

import (
	"context"
	"errors"
)

// ErrUnknownService is returned when a service ID was not started by an engine
// instance or has already been removed.
var ErrUnknownService = errors.New("sandbox: service is unknown")

// ServiceStartRequest describes one bounded service process hosted by an engine.
// The engine chooses how the service is isolated and exposed; callers provide
// only the session, sandbox profile, validated command, and container port.
// A path-like command executable must be workspace-relative and is verified as
// a regular executable file inside the session workspace before service start.
type ServiceStartRequest struct {
	// ServiceID is an optional caller-generated opaque ID. A RunWorkspaceManager
	// sets it before the engine call so service ownership can be persisted first.
	ServiceID string
	SessionID string
	Profile   Profile
	Command   Command
	Port      int
}

// ServiceInfo identifies a managed service. In the Docker backend, HostPort is
// an ephemeral TCP port bound to loopback; that backend requires local, rootful
// Linux Docker with host-routable bridge networking.
type ServiceInfo struct {
	ID       string
	Port     int
	HostPort int
	Running  bool
}

// ServiceEngine is an optional Engine extension for long-lived service processes.
// It does not change the base Engine contract; backends that cannot provide the
// required service isolation should not implement it.
type ServiceEngine interface {
	Engine
	StartService(ctx context.Context, request ServiceStartRequest) (ServiceInfo, error)
	ServiceStatus(ctx context.Context, serviceID string) (ServiceInfo, error)
	StopService(ctx context.Context, serviceID string) error
}
