package gopolicy

import (
	"fmt"
	"strings"
)

var managedEnvironment = [...]string{
	"GOMODCACHE=/dev/null",
	"GOPROXY=off",
	"GOSUMDB=off",
	"GOTOOLCHAIN=local",
	"GOFLAGS=-mod=vendor",
}

// Environment returns the Go module settings owned by the container manager.
func Environment() []string {
	return append([]string(nil), managedEnvironment[:]...)
}

// RejectOverride prevents callers from changing manager-owned Go module settings.
func RejectOverride(env []string) error {
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		for _, managed := range managedEnvironment {
			managedKey, _, _ := strings.Cut(managed, "=")
			if strings.EqualFold(key, managedKey) {
				return fmt.Errorf("%s is Sandbox-managed and cannot be overridden", managedKey)
			}
		}
	}
	return nil
}
