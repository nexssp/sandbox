package sandbox

import (
	"context"
	"errors"
	"fmt"

	internalgocache "github.com/nexssp/sandbox/internal/gocache"
)

// ErrGoCacheQuotaUnavailable indicates that Sandbox could not verify the
// configured persistent Go-cache quota.
var ErrGoCacheQuotaUnavailable = internalgocache.ErrQuotaBackendUnavailable

// GoCacheMode selects how a persistent Go cache is prepared.
type GoCacheMode string

const (
	// GoCacheModeQuota requires a trusted backend to enforce hard byte and inode limits.
	// The empty mode is also treated as quota mode for backwards compatibility.
	GoCacheModeQuota GoCacheMode = "quota"
	// GoCacheModeFolder uses an ordinary persistent directory without hard quotas.
	// It is convenient for development but can consume all available host disk space.
	GoCacheModeFolder GoCacheMode = "folder"
)

// GoCacheConfig configures the persistent cache mounted by an engine. A host
// manager that owns multiple Docker/Podman engines or Flow bundles must reuse the
// same Root and mode for all of them to share one Sandbox-wide cache. The library
// does not coordinate this across independent engine instances and intentionally
// has no process-global cache singleton. Changing Root or Mode requires stopping
// the manager and its owned containers/services, then recreating the engines.
//
// Quota mode is the zero-value default and requires a pre-existing root on a
// separately provisioned, quota-enabled filesystem distinct from host GOCACHE,
// together with a trusted backend that verifies the requested hard limits.
// Folder mode creates Root when absent and provides no byte or inode limit; the
// host manager is responsible for ensuring the cache cannot exhaust its disk.
type GoCacheConfig struct {
	Mode         GoCacheMode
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

// PrepareGoCache validates and prepares the configured persistent cache. Quota
// mode requires both requested hard quotas to be verified for the exact directory.
// Folder mode creates an ordinary directory and does not enforce disk or inode
// limits.
func PrepareGoCache(ctx context.Context, config GoCacheConfig) (string, error) {
	switch config.Mode {
	case "", GoCacheModeQuota:
		return prepareGoCache(ctx, config)
	case GoCacheModeFolder:
		return prepareFolderGoCache(ctx, config)
	default:
		return "", fmt.Errorf("%w: unsupported Go-cache mode %q", errGoCacheConfiguration, config.Mode)
	}
}

var errGoCacheConfiguration = errors.New("invalid Sandbox Go-cache configuration")
