package paneltui

import (
	"context"
	"io"
	"os"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/kontsevoye/boxctl/internal/panelclient"
)

// Run logs in to the configured remote panel and runs until the operator quits.
func Run(ctx context.Context, in io.Reader, out io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	origin := os.Getenv("BOXCTL_URL")
	actions := panelclient.Actions()
	passwordless := os.Getenv("BOXCTL_PASSWORD_FILE") == ""
	var c *panelclient.Client
	var err error
	if passwordless {
		c, err = panelclient.New(origin)
		actions = publicActions(actions)
	} else {
		c, err = panelclient.FromEnv(ctx)
	}
	if err != nil {
		return err
	}
	m := newModel(ctx, c, actions)
	m.origin = strings.TrimRight(origin, "/")
	if passwordless {
		m.status, _ = panelclient.Lookup("setup.status")
	}
	_, err = tea.NewProgram(m, tea.WithContext(ctx), tea.WithInput(in), tea.WithOutput(out)).Run()
	return err
}

func publicActions(actions []panelclient.Action) []panelclient.Action {
	return slices.DeleteFunc(actions, func(a panelclient.Action) bool {
		return !strings.HasPrefix(a.ID, "setup.") && a.ID != "auth.passkey"
	})
}
