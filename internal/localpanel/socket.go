// Package localpanel restricts the panel socket to the daemon's OS account.
package localpanel

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
)

const Origin = "http://127.0.0.1"

func SocketPath(stateDir string) string {
	return filepath.Join(stateDir, "panel.sock")
}

// Listen is called while the manager holds the lock for this state directory.
func Listen(path string) (*net.UnixListener, error) {
	if err := checkPrivate(filepath.Dir(path), os.ModeDir, 0700); err != nil {
		return nil, err
	}
	// A forced exit can leave the socket behind. Never remove another file type.
	if err := checkPrivate(path, os.ModeSocket, 0777); err == nil {
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = l.Close()
		return nil, err
	}
	return l, nil
}

func Dial(ctx context.Context, path string) (net.Conn, error) {
	if err := checkPrivate(filepath.Dir(path), os.ModeDir, 0700); err != nil {
		return nil, err
	}
	if err := checkPrivate(path, os.ModeSocket, 0600); err != nil {
		return nil, err
	}
	return (&net.Dialer{}).DialContext(ctx, "unix", path)
}

func checkPrivate(path string, kind, permissions os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint64(stat.Uid) != uint64(os.Geteuid()) || info.Mode().Type() != kind || info.Mode().Perm()&^permissions != 0 { // #nosec G115 -- OS effective UID.
		return fmt.Errorf("%s must be owned by the current user and private", path)
	}
	return nil
}
