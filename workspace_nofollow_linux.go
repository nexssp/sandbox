//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

type linuxWorkspaceNoFollowRoot struct {
	fd int
}

func openWorkspaceNoFollowRoot(directory string) (workspaceNoFollowFS, error) {
	resolved, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Open(resolved, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	return &linuxWorkspaceNoFollowRoot{fd: fd}, nil
}

func (root *linuxWorkspaceNoFollowRoot) Close() error {
	if root == nil || root.fd < 0 {
		return nil
	}
	err := unix.Close(root.fd)
	root.fd = -1
	return err
}

func (root *linuxWorkspaceNoFollowRoot) ReadFile(relativePath string, maxBytes int64) ([]byte, error) {
	parentFD, name, closeParent, err := root.openParent(relativePath, false)
	if err != nil {
		return nil, err
	}
	if closeParent {
		defer unix.Close(parentFD)
	}
	fd, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, noFollowPathError(err)
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errWorkspaceNotRegular
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errWorkspaceFileTooLarge
	}
	return data, nil
}

func (root *linuxWorkspaceNoFollowRoot) WriteFile(relativePath string, content []byte) (resultErr error) {
	parentFD, name, closeParent, err := root.openParent(relativePath, true)
	if err != nil {
		return err
	}
	if closeParent {
		defer unix.Close(parentFD)
	}
	var destination unix.Stat_t
	statErr := unix.Fstatat(parentFD, name, &destination, unix.AT_SYMLINK_NOFOLLOW)
	if statErr == nil {
		switch destination.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			return errWorkspaceSymlink
		case unix.S_IFREG:
		default:
			return errWorkspaceNotRegular
		}
	} else if !errors.Is(statErr, unix.ENOENT) {
		return noFollowPathError(statErr)
	}

	tempPath, err := workspaceTempName(relativePath)
	if err != nil {
		return err
	}
	tempName := path.Base(tempPath)
	fd, err := unix.Openat(parentFD, tempName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), tempName)
	installed := false
	fileClosed := false
	defer func() {
		if !installed {
			if !fileClosed {
				resultErr = errors.Join(resultErr, file.Close())
			}
			if removeErr := unix.Unlinkat(parentFD, tempName, 0); removeErr != nil && !errors.Is(removeErr, unix.ENOENT) {
				resultErr = errors.Join(resultErr, fmt.Errorf("remove incomplete workspace file: %w", removeErr))
			}
		}
	}()
	written, err := file.Write(content)
	if err != nil {
		return err
	}
	if written != len(content) {
		return io.ErrShortWrite
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		fileClosed = true
		return err
	}
	fileClosed = true
	if err := unix.Renameat(parentFD, tempName, parentFD, name); err != nil {
		return err
	}
	installed = true
	return nil
}

func (root *linuxWorkspaceNoFollowRoot) openParent(relativePath string, create bool) (fd int, name string, closeFD bool, resultErr error) {
	parts := strings.Split(relativePath, "/")
	if relativePath == "" || relativePath == "." || len(parts) == 0 {
		return -1, "", false, errWorkspaceInvalidPath
	}
	fd = root.fd
	for _, part := range parts[:len(parts)-1] {
		nextFD, err := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENOENT) && create {
			if mkdirErr := unix.Mkdirat(fd, part, 0o700); mkdirErr != nil && !errors.Is(mkdirErr, unix.EEXIST) {
				if closeFD {
					_ = unix.Close(fd)
				}
				return -1, "", false, mkdirErr
			}
			nextFD, err = unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		}
		if err != nil {
			if closeFD {
				_ = unix.Close(fd)
			}
			return -1, "", false, noFollowPathError(err)
		}
		if closeFD {
			_ = unix.Close(fd)
		}
		fd = nextFD
		closeFD = true
	}
	return fd, parts[len(parts)-1], closeFD, nil
}

func noFollowPathError(err error) error {
	if errors.Is(err, unix.ELOOP) {
		return errWorkspaceSymlink
	}
	return err
}
