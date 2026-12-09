package main

import (
	"context"
	"fmt"
	"os"

	"github.com/kontsevoye/boxctl/internal/paneltui"
)

func init() {
	registerCommand("tui", func(ctx context.Context, args []string) error {
		if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
			fmt.Fprintln(os.Stdout, "Usage: boxctl tui\nConnect to the local manager, or set BOXCTL_URL for a remote panel.")
			return nil
		}
		if len(args) != 0 {
			return fmt.Errorf("usage: boxctl tui")
		}
		return paneltui.Run(ctx, os.Stdin, os.Stdout)
	})
}
