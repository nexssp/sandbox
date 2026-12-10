package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	internalgocache "github.com/nexssp/sandbox/internal/gocache"
)

func prepareFolderGoCache(ctx context.Context, config GoCacheConfig) (string, error) {
	if ctx == nil {
		return "", errors.New("prepare Go-cache folder: context must not be nil")
	}
	if config.Root == "" || !filepath.IsAbs(config.Root) || filepath.Clean(config.Root) != config.Root {
		return "", fmt.Errorf("%w: folder mode requires a clean absolute Go-cache root", errGoCacheConfiguration)
	}
	if config.MaxBytes != 0 || config.MaxInodes != 0 || config.QuotaBackend != nil {
		return "", fmt.Errorf("%w: folder mode does not accept quota limits or a quota backend", errGoCacheConfiguration)
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("prepare Go-cache folder: %w", err)
	}

	root, err := internalgocache.ValidateFolderPath(ctx, config.Root)
	if err != nil {
		return "", fmt.Errorf("validate Go-cache folder: %w", err)
	}
	if !sameGoCacheFolderPath(root, config.Root) {
		return "", fmt.Errorf("%w: Go-cache folder must not contain symlinked path components", errGoCacheConfiguration)
	}
	if err = os.MkdirAll(root, 0o700); err != nil {
		return "", fmt.Errorf("create Go-cache folder %q: %w", root, err)
	}

	root, err = internalgocache.ValidateFolderPath(ctx, root)
	if err != nil {
		return "", fmt.Errorf("revalidate Go-cache folder: %w", err)
	}
	if !sameGoCacheFolderPath(root, config.Root) {
		return "", fmt.Errorf("%w: Go-cache folder changed or contains symlinked path components", errGoCacheConfiguration)
	}
	if err := validateGoCacheFolderRoot(root); err != nil {
		return "", fmt.Errorf("validate Go-cache folder %q: %w", root, err)
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("prepare Go-cache folder: %w", err)
	}
	return root, nil
}

func validateGoCacheFolderRoot(root string) error {
	info, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("go-cache root must be a real directory, not a symlink")
	}
	return nil
}

func sameGoCacheFolderPath(left, right string) bool {
	left = filepath.Clean(left)
	right = filepath.Clean(right)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(left, right)
	}
	return left == right
}
