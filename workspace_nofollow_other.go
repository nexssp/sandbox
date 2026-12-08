//go:build !linux

package sandbox

type unsupportedWorkspaceNoFollowRoot struct{}

func openWorkspaceNoFollowRoot(string) (workspaceNoFollowFS, error) {
	return nil, errWorkspaceNoFollowUnsupported
}

func (*unsupportedWorkspaceNoFollowRoot) Close() error { return nil }
func (*unsupportedWorkspaceNoFollowRoot) ReadFile(string, int64) ([]byte, error) {
	return nil, errWorkspaceNoFollowUnsupported
}
func (*unsupportedWorkspaceNoFollowRoot) WriteFile(string, []byte) error {
	return errWorkspaceNoFollowUnsupported
}
