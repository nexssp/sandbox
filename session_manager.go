package sandbox

// SessionInfo describes one engine-owned sandbox session for host UIs and
// lifecycle actions.
type SessionInfo struct {
	SessionID   string `json:"session_id"`
	Container   string `json:"container"`
	Image       string `json:"image"`
	NetworkMode string `json:"network_mode"`
	Workspace   string `json:"workspace"`
	Active      bool   `json:"active"`
}

// SessionLister is an optional engine capability for listing sandbox sessions.
type SessionLister interface {
	ListSessions() []SessionInfo
}

// SessionWorkspaceConfigurer is an optional engine capability for binding a
// session to a host-selected workspace directory before its container starts.
type SessionWorkspaceConfigurer interface {
	ConfigureSessionWorkspace(sessionID, workspaceRoot string) error
}
