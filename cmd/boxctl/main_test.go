package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/kontsevoye/boxctl/internal/cli"
)

func TestManagerExecutablePathRequiresRegularExecutable(t *testing.T) {
	original := os.Args
	defer func() { os.Args = original }()
	directory := t.TempDir()
	binary := filepath.Join(directory, "boxctl")
	if err := os.WriteFile(binary, []byte("test"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.Args = []string{binary}
	if actual, err := managerExecutablePath(); err != nil || actual != binary {
		t.Fatalf("managerExecutablePath() = %q, %v", actual, err)
	}
	symlink := filepath.Join(directory, "boxctl-link")
	if err := os.Symlink(binary, symlink); err != nil {
		t.Fatal(err)
	}
	os.Args = []string{symlink}
	if _, err := managerExecutablePath(); err == nil {
		t.Fatal("managerExecutablePath accepted a symlink")
	}
}

func TestRegisteredCommandOwnsOnlyItsSubtree(t *testing.T) {
	const name = "test-extension"
	t.Cleanup(func() { delete(commands, name) })
	sentinel := errors.New("extension called")
	registerCommand(name, func(_ context.Context, args []string) error {
		if len(args) != 1 || args[0] != "nested" {
			t.Fatal("incorrect argument dispatch")
		}
		return sentinel
	})
	if err := execute(t.Context(), []string{name, "nested"}, cli.Streams{}, nil); !errors.Is(err, sentinel) {
		t.Fatalf("extension result %v", err)
	}
}
