package sandbox

import (
	"encoding/hex"
	"strings"

	"github.com/nexssp/kernel/xerr"
)

// ValidateImageReference validates a runtime image reference before passing it
// to a container runtime. It permits registry names, tags and digest-pinned
// references, while rejecting argv-like or control-character input.
func ValidateImageReference(image string) error {
	if image == "" {
		return xerr.BadRequest("sandbox: image reference is required")
	}
	if strings.TrimSpace(image) != image || len(image) > 512 || strings.HasPrefix(image, "-") {
		return xerr.BadRequest("sandbox: invalid image reference")
	}
	at := strings.Count(image, "@")
	if at > 1 {
		return xerr.BadRequest("sandbox: invalid image reference")
	}
	if strings.HasPrefix(image, "@") {
		return xerr.BadRequest("sandbox: invalid image reference")
	}
	for _, char := range image {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || strings.ContainsRune("./:_@-", char) {
			continue
		}
		return xerr.BadRequest("sandbox: invalid image reference")
	}
	if at == 1 {
		digest := image[strings.IndexByte(image, '@')+1:]
		if !strings.HasPrefix(digest, "sha256:") || len(digest) != len("sha256:")+64 {
			return xerr.BadRequest("sandbox: image digest must be sha256 with 64 hex characters")
		}
		hexPart := digest[len("sha256:"):]
		if strings.ToLower(hexPart) != hexPart {
			return xerr.BadRequest("sandbox: image digest must use lowercase hex characters")
		}
		if _, err := hex.DecodeString(hexPart); err != nil {
			return xerr.BadRequest("sandbox: image digest must be sha256 with 64 hex characters")
		}
	}
	return nil
}
