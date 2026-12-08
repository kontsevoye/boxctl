package main

import (
	"context"
	"os"
	"slices"

	"github.com/kontsevoye/boxctl/internal/cli"
	"github.com/kontsevoye/boxctl/internal/mcp"
	"github.com/kontsevoye/boxctl/internal/panelclient"
)

func init() {
	registerCommand("mcp", func(ctx context.Context, args []string) error {
		if slices.Equal(args, []string{"stdio", "--setup"}) {
			client, err := panelclient.New(os.Getenv("BOXCTL_URL"))
			if err != nil {
				return err
			}
			return mcp.RunStdio(ctx, client, true)
		}
		if !slices.Equal(args, []string{"stdio"}) {
			return &cli.UsageError{Message: "usage: boxctl mcp stdio [--setup]"}
		}
		client, err := panelclient.FromEnv(ctx)
		if err != nil {
			return err
		}
		return mcp.RunStdio(ctx, client, false)
	})
}
