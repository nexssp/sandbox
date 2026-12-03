package sandbox

import (
	"fmt"
	"os"
	"path"
	"runtime"
	"strings"

	"github.com/nexssp/kernel/xerr"
)

// WorkspaceExecutablePath interprets a path-like argv[0] as a workspace-relative
// executable. Bare executable names return isWorkspacePath=false and remain
// subject to the caller's executable allowlist. The returned path is canonical
// and slash-separated for use with both host-side workspace APIs and container
// paths.
func WorkspaceExecutablePath(executable string) (relativePath string, isWorkspacePath bool, err error) {
	if strings.IndexByte(executable, 0) >= 0 {
		return "", false, xerr.BadRequest("sandbox: executable contains a NUL byte")
	}
	if executable == "" {
		return "", false, xerr.BadRequest("sandbox: executable is required")
	}
	if executable == "." || executable == ".." {
		return "", true, xerr.Forbidden(fmt.Sprintf("sandbox: workspace executable %q must name a file inside the workspace", executable))
	}
	if !strings.ContainsRune(executable, '/') && !strings.ContainsRune(executable, '\\') && !strings.ContainsRune(executable, ':') {
		return "", false, nil
	}
	if strings.ContainsRune(executable, '\\') || strings.HasPrefix(executable, "/") || strings.Contains(executable, ":") {
		return "", true, xerr.Forbidden(fmt.Sprintf("sandbox: workspace executable %q must be a relative workspace path", executable))
	}

	relativePath = strings.TrimPrefix(executable, "./")
	if relativePath == "" || relativePath == "." || relativePath == ".." ||
		path.IsAbs(relativePath) || path.Clean(relativePath) != relativePath || strings.HasPrefix(relativePath, "../") {
		return "", true, xerr.Forbidden(fmt.Sprintf("sandbox: workspace executable %q escapes or is not canonical within the workspace", executable))
	}
	return relativePath, true, nil
}

// ValidateWorkspaceExecutable verifies that a path-like executable resolves to
// a regular file inside workspaceDir. Unix-like hosts must report an execute
// permission bit. Windows does not expose Unix execute bits through os.FileMode,
// so the native process or container launcher remains authoritative there. This
// function does not create the workspace. Bare executable names are not checked
// here and must still pass the caller's executable allowlist.
func ValidateWorkspaceExecutable(workspaceDir, executable string) (relativePath string, isWorkspacePath bool, err error) {
	relativePath, isWorkspacePath, err = WorkspaceExecutablePath(executable)
	if err != nil || !isWorkspacePath {
		return relativePath, isWorkspacePath, err
	}

	root, openErr := os.OpenRoot(workspaceDir)
	if openErr != nil {
		if os.IsNotExist(openErr) {
			return "", true, xerr.NotFound(fmt.Sprintf("sandbox: workspace %q not found", workspaceDir), openErr)
		}
		return "", true, xerr.Internal(fmt.Sprintf("sandbox: open workspace root %q: %v", workspaceDir, openErr))
	}
	workspace := &WorkspaceFS{root: root}
	defer workspace.Close()

	if validationErr := workspace.ValidateExecutable(relativePath); validationErr != nil {
		return "", true, validationErr
	}
	return relativePath, true, nil
}

// ValidateExecutable verifies that relativePath resolves inside the opened
// workspace to a regular file. Unix-like hosts must report an execute bit;
// Windows file modes do not represent Unix executable permissions.
func (w *WorkspaceFS) ValidateExecutable(relativePath string) error {
	if w == nil || w.root == nil {
		return xerr.Internal("sandbox: workspace filesystem is closed")
	}
	if relativePath == "" || strings.IndexByte(relativePath, 0) >= 0 || strings.ContainsRune(relativePath, '\\') || strings.ContainsRune(relativePath, ':') || path.IsAbs(relativePath) ||
		path.Clean(relativePath) != relativePath || relativePath == "." || relativePath == ".." || strings.HasPrefix(relativePath, "../") {
		return xerr.Forbidden(fmt.Sprintf("sandbox: executable path %q must be canonical and workspace-relative", relativePath))
	}

	info, statErr := w.root.Stat(relativePath)
	if statErr != nil {
		if os.IsNotExist(statErr) {
			return xerr.NotFound(fmt.Sprintf("sandbox: workspace executable %q not found", relativePath), statErr)
		}
		return xerr.Forbidden(fmt.Sprintf("sandbox: workspace executable %q cannot be resolved within the workspace", relativePath))
	}
	if !info.Mode().IsRegular() {
		return xerr.Forbidden(fmt.Sprintf("sandbox: workspace executable %q is not a regular file", relativePath))
	}
	if requiresExecutePermissionBits(runtime.GOOS) && info.Mode().Perm()&0o111 == 0 {
		return xerr.Forbidden(fmt.Sprintf("sandbox: workspace file %q is not executable", relativePath))
	}
	return nil
}

func requiresExecutePermissionBits(goos string) bool {
	return goos != "windows"
}
