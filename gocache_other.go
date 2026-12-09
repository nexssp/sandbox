//go:build !linux

package sandbox

import (
	"context"
	"fmt"

	internalgocache "github.com/nexssp/sandbox/internal/gocache"
)

func prepareGoCache(context.Context, GoCacheConfig) (string, error) {
	return "", fmt.Errorf("%w: verified persistent project-quota cache support is unavailable on this host", internalgocache.ErrQuotaBackendUnavailable)
}
