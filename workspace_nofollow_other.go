//go:build !linux

package sandbox

func openWorkspaceNoFollowRoot(string) (workspaceNoFollowFS, error) {
	return nil, errWorkspaceNoFollowUnsupported
}
