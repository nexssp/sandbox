package sandbox

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"

	"github.com/nexssp/kernel/xerr"
	"github.com/nexssp/kernel/xfs"
)

type WorkspaceFS struct {
	root        *os.Root
	noFollow    workspaceNoFollowFS
	noFollowErr error
	maxBytes    int64
}

type workspaceNoFollowFS interface {
	ReadFile(relativePath string, maxBytes int64) ([]byte, error)
	WriteFile(relativePath string, content []byte) error
	Close() error
}

var (
	errWorkspaceNoFollowUnsupported = errors.New("no-follow workspace file access is unsupported")
	errWorkspaceSymlink             = errors.New("symbolic links are not allowed in no-follow workspace paths")
	errWorkspaceNotRegular          = errors.New("workspace path is not a regular file")
	errWorkspaceFileTooLarge        = errors.New("workspace file exceeds the configured limit")
	errWorkspaceInvalidPath         = errors.New("invalid workspace file path")
)

func OpenWorkspaceFS(directory string, maxBytes int) (*WorkspaceFS, error) {
	if maxBytes <= 0 {
		return nil, xerr.BadRequest("sandbox: workspace file limit must be positive")
	}

	if err := os.MkdirAll(directory, 0o755); err != nil {
		return nil, xerr.Internal(fmt.Sprintf("sandbox: create workspace root %q: %v", directory, err))
	}

	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, xerr.Internal(fmt.Sprintf("sandbox: open workspace root %q: %v", directory, err))
	}

	noFollow, noFollowErr := openWorkspaceNoFollowRoot(directory)
	return &WorkspaceFS{root: root, noFollow: noFollow, noFollowErr: noFollowErr, maxBytes: int64(maxBytes)}, nil
}

// WriteFile atomically replaces a confined workspace file. A failed write
// leaves an existing destination untouched and removes the temporary file.
func (w *WorkspaceFS) WriteFile(relativePath string, content []byte) (resultErr error) {
	if w == nil || w.root == nil {
		return xerr.Internal("sandbox: workspace filesystem is closed")
	}

	if int64(len(content)) > w.maxBytes {
		return xerr.BadRequest(fmt.Sprintf("sandbox: file is %d bytes; limit is %d", len(content), w.maxBytes))
	}

	clean, err := xfs.Rel(relativePath)
	if err != nil {
		return err
	}

	parent := path.Dir(clean)
	if mkErr := w.root.MkdirAll(parent, 0o700); mkErr != nil {
		return xerr.Internal("sandbox: create workspace directory", mkErr)
	}

	tempPath, err := workspaceTempName(clean)
	if err != nil {
		return xerr.Internal("sandbox: generate workspace temporary file name", err)
	}
	file, openErr := w.root.OpenFile(tempPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if openErr != nil {
		return xerr.Internal("sandbox: create workspace temporary file", openErr)
	}
	installed := false
	fileClosed := false
	defer func() {
		if !installed {
			if !fileClosed {
				if closeErr := file.Close(); closeErr != nil {
					resultErr = errors.Join(resultErr, xerr.Internal("sandbox: close incomplete workspace file", closeErr))
				}
			}
			if removeErr := w.root.Remove(tempPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				resultErr = errors.Join(resultErr, xerr.Internal("sandbox: remove incomplete workspace file", removeErr))
			}
		}
	}()

	written, writeErr := file.Write(content)
	if writeErr != nil {
		return xerr.Internal("sandbox: write workspace temporary file", writeErr)
	}
	if written != len(content) {
		return xerr.Internal("sandbox: write workspace temporary file", io.ErrShortWrite)
	}
	if syncErr := file.Sync(); syncErr != nil {
		return xerr.Internal("sandbox: sync workspace temporary file", syncErr)
	}
	if closeErr := file.Close(); closeErr != nil {
		fileClosed = true
		return xerr.Internal("sandbox: close workspace temporary file", closeErr)
	}
	fileClosed = true
	if renameErr := w.root.Rename(tempPath, clean); renameErr != nil {
		return xerr.Internal("sandbox: atomically install workspace file", renameErr)
	}
	installed = true
	return nil
}

func workspaceTempName(clean string) (string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	return path.Join(path.Dir(clean), "."+path.Base(clean)+"."+hex.EncodeToString(nonce[:])+".tmp"), nil
}

// WriteFileNoFollow atomically installs a file without traversing symlinks in
// any path component. It is supported only where the platform backend can
// enforce no-follow traversal at the filesystem operation boundary.
func (w *WorkspaceFS) WriteFileNoFollow(relativePath string, content []byte) error {
	if w == nil || w.root == nil {
		return xerr.Internal("sandbox: workspace filesystem is closed")
	}
	if int64(len(content)) > w.maxBytes {
		return xerr.BadRequest(fmt.Sprintf("sandbox: file is %d bytes; limit is %d", len(content), w.maxBytes))
	}
	clean, err := xfs.Rel(relativePath)
	if err != nil {
		return err
	}
	if w.noFollowErr != nil {
		return workspaceNoFollowError("write", relativePath, w.noFollowErr)
	}
	if w.noFollow == nil {
		return workspaceNoFollowError("write", relativePath, errWorkspaceNoFollowUnsupported)
	}
	if err := w.noFollow.WriteFile(clean, content); err != nil {
		return workspaceNoFollowError("write", relativePath, err)
	}
	return nil
}

// ReadFileNoFollow reads a bounded regular file without traversing symlinks in
// any path component. It is supported only where the platform backend can
// enforce no-follow traversal at the filesystem operation boundary.
func (w *WorkspaceFS) ReadFileNoFollow(relativePath string) ([]byte, error) {
	if w == nil || w.root == nil {
		return nil, xerr.Internal("sandbox: workspace filesystem is closed")
	}
	clean, err := xfs.Rel(relativePath)
	if err != nil {
		return nil, err
	}
	if w.noFollowErr != nil {
		return nil, workspaceNoFollowError("read", relativePath, w.noFollowErr)
	}
	if w.noFollow == nil {
		return nil, workspaceNoFollowError("read", relativePath, errWorkspaceNoFollowUnsupported)
	}
	data, err := w.noFollow.ReadFile(clean, w.maxBytes)
	if err != nil {
		return nil, workspaceNoFollowError("read", relativePath, err)
	}
	return data, nil
}

func workspaceNoFollowError(operation, relativePath string, err error) error {
	switch {
	case errors.Is(err, errWorkspaceNoFollowUnsupported):
		return xerr.Unavailable("sandbox: no-follow workspace file access is unavailable")
	case errors.Is(err, errWorkspaceSymlink):
		return xerr.Forbidden("sandbox: symbolic links are not allowed in no-follow workspace paths")
	case errors.Is(err, os.ErrNotExist):
		return xerr.NotFound(fmt.Sprintf("sandbox: file %q not found", relativePath), err)
	case os.IsNotExist(err):
		return xerr.NotFound(fmt.Sprintf("sandbox: file %q not found", relativePath), err)
	case errors.Is(err, errWorkspaceFileTooLarge):
		return xerr.BadRequest(fmt.Sprintf("sandbox: file %q exceeds limit", relativePath))
	case errors.Is(err, errWorkspaceNotRegular):
		return xerr.BadRequest("sandbox: no-follow workspace access requires a regular file")
	case errors.Is(err, errWorkspaceInvalidPath):
		return xerr.BadRequest("sandbox: invalid no-follow workspace path")
	default:
		return xerr.Internal(fmt.Sprintf("sandbox: no-follow workspace %s failed: %v", operation, err))
	}
}

func (w *WorkspaceFS) ReadFile(relativePath string) ([]byte, error) {
	if w == nil || w.root == nil {
		return nil, xerr.Internal("sandbox: workspace filesystem is closed")
	}

	clean, err := xfs.Rel(relativePath)
	if err != nil {
		return nil, err
	}

	file, openErr := w.root.Open(clean)
	if openErr != nil {
		if os.IsNotExist(openErr) {
			return nil, xerr.NotFound(fmt.Sprintf("sandbox: file %q not found", relativePath), openErr)
		}

		return nil, xerr.Internal("sandbox: open workspace file", openErr)
	}
	defer file.Close()

	data, readErr := io.ReadAll(io.LimitReader(file, w.maxBytes+1))
	if readErr != nil {
		return nil, xerr.Internal("sandbox: read workspace file", readErr)
	}

	if int64(len(data)) > w.maxBytes {
		return nil, xerr.BadRequest(fmt.Sprintf("sandbox: file %q exceeds limit %d", relativePath, w.maxBytes))
	}

	return data, nil
}

func (w *WorkspaceFS) Close() error {
	if w == nil || w.root == nil {
		return nil
	}

	err := w.root.Close()
	w.root = nil
	if w.noFollow != nil {
		err = errors.Join(err, w.noFollow.Close())
		w.noFollow = nil
	}

	return err
}
