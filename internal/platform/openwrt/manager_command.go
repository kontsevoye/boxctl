package openwrt

import (
	"errors"
	"fmt"
	"os"
)

const ManagerCommandPath = "/usr/bin/boxctl"

// EnsureManagerCommand exposes the installed binary in PATH. An existing entry
// may belong to a package or the administrator and is never replaced.
func EnsureManagerCommand(path, binary string) error {
	err := os.Symlink(binary, path)
	if !errors.Is(err, os.ErrExist) {
		return err
	}
	if target, readErr := os.Readlink(path); readErr == nil && target == binary {
		return nil
	}
	return fmt.Errorf("command path %s is already occupied: %w", path, err)
}
