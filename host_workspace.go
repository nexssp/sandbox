package sandbox

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/nexssp/kernel/xerr"
)

// CanonicalHostWorkspaceRoot validates and resolves an absolute host directory
// for use as a session workspace mount. It rejects mount-option delimiters and
// fails closed when symlinks cannot be resolved.
func CanonicalHostWorkspaceRoot(root string) (string, error) {
	if !filepath.IsAbs(root) {
		return "", xerr.BadRequest("sandbox: host workspace root must be absolute")
	}
	if strings.ContainsAny(root, "\x00\r\n,") || (filepath.VolumeName(root) == "" && strings.ContainsRune(root, ':')) {
		return "", xerr.BadRequest("sandbox: host workspace root contains a mount-delimiter or control character")
	}
	resolved, err := filepath.EvalSymlinks(filepath.Clean(root))
	if err != nil {
		return "", xerr.BadRequest("sandbox: resolve host workspace root: " + err.Error())
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", xerr.BadRequest("sandbox: host workspace root is not accessible: " + err.Error())
	}
	if !info.IsDir() {
		return "", xerr.BadRequest("sandbox: host workspace root must be a directory")
	}
	return resolved, nil
}
