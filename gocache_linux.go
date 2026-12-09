//go:build linux

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"syscall"

	internalgocache "github.com/nexssp/sandbox/internal/gocache"
)

type goCacheRootIdentity struct {
	device uint64
	inode  uint64
	uid    uint32
	mode   os.FileMode
}

func prepareGoCache(ctx context.Context, config GoCacheConfig) (string, error) {
	if err := validateGoCacheConfig(config); err != nil {
		return "", err
	}
	root, err := internalgocache.ValidatePath(ctx, config.Root)
	if err != nil {
		return "", fmt.Errorf("%w: validate configured root: %w", internalgocache.ErrQuotaBackendUnavailable, err)
	}
	if root != config.Root {
		return "", fmt.Errorf("%w: Go-cache root must not contain symlinked path components", errGoCacheConfiguration)
	}
	before, err := inspectGoCacheRoot(root)
	if err != nil {
		return "", fmt.Errorf("%w: inspect configured root: %w", internalgocache.ErrQuotaBackendUnavailable, err)
	}
	limits := GoCacheQuotaLimits{MaxBytes: config.MaxBytes, MaxInodes: config.MaxInodes}
	status, err := config.QuotaBackend.ApplyAndVerify(ctx, root, limits)
	if err != nil {
		return "", fmt.Errorf("%w: apply and verify byte/inode hard limits: %w", internalgocache.ErrQuotaBackendUnavailable, err)
	}
	after, err := inspectGoCacheRoot(root)
	if err != nil {
		return "", fmt.Errorf("%w: re-inspect configured root after quota verification: %w", internalgocache.ErrQuotaBackendUnavailable, err)
	}
	if !sameGoCacheRoot(before, after) {
		return "", fmt.Errorf("%w: Go-cache root changed while quotas were being verified", internalgocache.ErrQuotaBackendUnavailable)
	}
	if !goCacheQuotaAttested(status, root, after, limits) {
		return "", fmt.Errorf("%w: quota backend did not attest both hard limits, the exact configured directory, and a filesystem separate from host GOCACHE", internalgocache.ErrQuotaBackendUnavailable)
	}
	return root, nil
}

func validateGoCacheConfig(config GoCacheConfig) error {
	if config.Root == "" || config.MaxBytes <= 0 || config.MaxInodes <= 0 || nilGoCacheBackend(config.QuotaBackend) {
		return fmt.Errorf("%w: root, positive byte/inode hard limits, and a quota backend are required", internalgocache.ErrQuotaBackendUnavailable)
	}
	if !filepath.IsAbs(config.Root) || filepath.Clean(config.Root) != config.Root {
		return fmt.Errorf("%w: Go-cache root must be a clean absolute path", errGoCacheConfiguration)
	}
	return nil
}

func nilGoCacheBackend(backend GoCacheQuotaBackend) bool {
	if backend == nil {
		return true
	}
	value := reflect.ValueOf(backend)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	case reflect.Invalid, reflect.Array, reflect.Bool, reflect.Complex64, reflect.Complex128, reflect.Float32, reflect.Float64,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.String,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Struct, reflect.UnsafePointer:
		return false
	default:
		return false
	}
}

func inspectGoCacheRoot(root string) (goCacheRootIdentity, error) {
	info, err := os.Lstat(root)
	if err != nil {
		return goCacheRootIdentity{}, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return goCacheRootIdentity{}, errors.New("go-cache root must be a real directory, not a symlink")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return goCacheRootIdentity{}, errors.New("cannot verify go-cache root ownership")
	}
	if int64(stat.Uid) != int64(os.Geteuid()) {
		return goCacheRootIdentity{}, fmt.Errorf("go-cache root owner UID %d does not match manager effective UID %d", stat.Uid, os.Geteuid())
	}
	mode := info.Mode().Perm()
	if mode&0o700 != 0o700 || mode&0o022 != 0 {
		return goCacheRootIdentity{}, fmt.Errorf("go-cache root permissions %04o must grant owner rwx and deny group/world write", mode)
	}
	return goCacheRootIdentity{
		device: stat.Dev,
		inode:  stat.Ino,
		uid:    stat.Uid,
		mode:   mode,
	}, nil
}

func sameGoCacheRoot(a, b goCacheRootIdentity) bool {
	return a.device == b.device && a.inode == b.inode
}

func goCacheQuotaAttested(status GoCacheQuotaStatus, root string, identity goCacheRootIdentity, limits GoCacheQuotaLimits) bool {
	return status.Root == root && status.Device == identity.device && status.Inode == identity.inode &&
		status.MaxBytes == limits.MaxBytes && status.MaxInodes == limits.MaxInodes &&
		status.BlockHardLimit && status.InodeHardLimit && status.HostCacheFilesystemSeparate
}
