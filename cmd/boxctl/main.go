package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/kontsevoye/boxctl/internal/app"
	"github.com/kontsevoye/boxctl/internal/cli"
	"github.com/kontsevoye/boxctl/internal/platform/openwrt"
	"github.com/kontsevoye/boxctl/internal/state"
)

// Optional command entry points register in their own files in this package.
var commands = map[string]func(context.Context, []string) error{}

func registerCommand(name string, run func(context.Context, []string) error) {
	if _, exists := commands[name]; exists {
		panic("duplicate boxctl command: " + name)
	}
	commands[name] = run
}

func execute(ctx context.Context, args []string, streams cli.Streams, actions cli.Actions) error {
	if len(args) > 0 {
		if run, ok := commands[args[0]]; ok {
			return run(ctx, args[1:])
		}
	}
	return cli.Execute(ctx, args, streams, actions)
}

func main() {
	ctx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()
	stopReexec := installReexecHandler()
	defer stopReexec()

	actions := app.NewActions(app.ActionOptions{
		Out: os.Stdout,
		Err: os.Stderr,
	})
	err := execute(ctx, os.Args[1:], cli.Streams{In: os.Stdin, Out: os.Stdout, Err: os.Stderr}, actions)
	if err == nil {
		return
	}
	_, _ = fmt.Fprintln(os.Stderr, "boxctl:", err)
	if cli.IsUsage(err) {
		os.Exit(2)
	}
	os.Exit(1)
}

func installReexecHandler() func() {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGUSR2)
	go func() {
		for range signals {
			path, err := managerExecutablePath()
			if err == nil {
				err = syscall.Exec(path, os.Args, os.Environ())
			}
			_, _ = fmt.Fprintln(os.Stderr, "boxctl: manager re-exec failed:", err)
		}
	}()
	return func() { signal.Stop(signals) }
}

func managerExecutablePath() (string, error) {
	path := os.Args[0]
	if !filepath.IsAbs(path) {
		resolved, err := exec.LookPath(path)
		if err != nil {
			return "", err
		}
		path = resolved
	}
	// The package exposes the canonical binary through this fixed PATH entry.
	if filepath.Clean(path) == openwrt.ManagerCommandPath {
		target := filepath.Join(state.DefaultRoot, "bin", "boxctl")
		if link, err := os.Readlink(path); err == nil && link == target {
			path = target
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode()&0o111 == 0 {
		return "", fmt.Errorf("manager executable is not an executable regular file: %s", path)
	}
	return filepath.Clean(path), nil
}
