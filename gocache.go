package sandbox

import (
	"context"
	"errors"

	internalgocache "github.com/nexssp/sandbox/internal/gocache"
)

// ErrGoCacheQuotaUnavailable indicates that Sandbox could not verify the
// configured persistent Go-cache quota.
var ErrGoCacheQuotaUnavailable = internalgocache.ErrQuotaBackendUnavailable

// GoCacheConfig configures the persistent cache mounted by an engine. A host
// manager that owns multiple Docker/Podman engines or Flow bundles must reuse the
// same Root, limits, and trusted QuotaBackend for all of them to share one
// Sandbox-wide cache. The library does not coordinate or enforce this across
// independent engine instances and intentionally has no process-global cache
// singleton. Root must already exist on a separately provisioned, quota-enabled
// filesystem distinct from the filesystem containing the active host GOCACHE;
// the trusted host provisioner must verify and attest this separation. Changing
// Root or QuotaBackend requires stopping the manager and
// its owned containers/services, provisioning the new root, and recreating the
// engines. Limits are applied only during engine startup; changing them requires
// an engine restart and a backend that applies and verifies both hard limits.
type GoCacheConfig struct {
	Root         string
	MaxBytes     int64
	MaxInodes    int64
	QuotaBackend GoCacheQuotaBackend
}

// GoCacheQuotaLimits are the requested hard limits for a shared Go cache.
type GoCacheQuotaLimits struct {
	MaxBytes  int64
	MaxInodes int64
}

// GoCacheQuotaStatus identifies the exact directory, host-cache filesystem
// separation, and kernel-enforced hard limits verified by a trusted host quota
// provisioner.
type GoCacheQuotaStatus struct {
	Root                        string
	Device                      uint64
	Inode                       uint64
	MaxBytes                    int64
	MaxInodes                   int64
	BlockHardLimit              bool
	InodeHardLimit              bool
	HostCacheFilesystemSeparate bool
}

// GoCacheQuotaBackend applies and verifies block and inode hard limits for the
// exact cache directory. Implementations must not create a filesystem or use a
// loopback image. They must verify the limits from the filesystem's quota
// backend, return the directory's canonical path/device/inode, attest
// HostCacheFilesystemSeparate only after verifying a dedicated filesystem
// distinct from the active host GOCACHE filesystem, and avoid leaving only one
// limit applied if the other fails. Canonical path checks alone cannot prove all
// bind-mount relationships. The caller trusts this host-level implementation;
// an unsupported or unverifiable filesystem must return an error. A backend may
// be privileged and should be supplied by the host manager.
type GoCacheQuotaBackend interface {
	ApplyAndVerify(ctx context.Context, root string, limits GoCacheQuotaLimits) (GoCacheQuotaStatus, error)
}

// PrepareGoCache validates and prepares the configured persistent cache. It
// never creates the root or mounts a fallback filesystem and returns an error
// unless both requested hard quotas are verified for that exact directory.
func PrepareGoCache(ctx context.Context, config GoCacheConfig) (string, error) {
	return prepareGoCache(ctx, config)
}

var errGoCacheConfiguration = errors.New("invalid Sandbox Go-cache configuration")
