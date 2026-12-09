package openwrt

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureManagerCommand(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "boxctl")
	const binary = "/opt/boxctl/bin/boxctl"
	for range 2 {
		if err := EnsureManagerCommand(path, binary); err != nil {
			t.Fatal(err)
		}
	}
	if target, err := os.Readlink(path); err != nil || target != binary {
		t.Fatalf("launcher target = %q, err = %v", target, err)
	}
	for _, existing := range []string{"administrator-command", "some-other-symlink"} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		var err error
		if existing == "administrator-command" {
			err = os.WriteFile(path, []byte(existing), 0755)
		} else {
			err = os.Symlink(existing, path)
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := EnsureManagerCommand(path, binary); !errors.Is(err, os.ErrExist) {
			t.Fatalf("existing path returned %v, want os.ErrExist", err)
		}
		var actual string
		if existing == "administrator-command" {
			raw, readErr := os.ReadFile(path)
			actual, err = string(raw), readErr
		} else {
			actual, err = os.Readlink(path)
		}
		if err != nil || actual != existing {
			t.Fatalf("existing path changed: %q, %v", actual, err)
		}
	}
}
