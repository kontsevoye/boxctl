package paneltui

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/kontsevoye/boxctl/internal/panelclient"
	"github.com/kontsevoye/boxctl/internal/state"
)

// Run connects to the local manager or an explicitly configured remote panel.
func Run(ctx context.Context, in io.Reader, out io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	origin := os.Getenv("BOXCTL_URL")
	actions := panelclient.Actions()
	public := os.Getenv("BOXCTL_PASSWORD_FILE") == ""
	var c *panelclient.Client
	var err error
	if origin == "" {
		layout, layoutErr := state.NewLayout(strings.TrimSpace(os.Getenv("BOXCTL_ROOT")))
		if layoutErr != nil {
			return layoutErr
		}
		c, public, err = panelclient.OpenLocal(ctx, layout.StateDir)
	} else if public {
		c, err = panelclient.New(origin)
	} else {
		c, err = panelclient.FromEnv(ctx)
		var loginErr *panelclient.HTTPError
		if errors.As(err, &loginErr) && loginErr.Status == http.StatusUnauthorized && loginErr.Code == "invalid_credentials" {
			// A fresh panel and a wrong password produce the same login error.
			// Only an explicit first-run status permits public setup here.
			bootstrap, openErr := panelclient.New(origin)
			if openErr == nil && setupRequired(ctx, bootstrap) {
				c, err, public = bootstrap, nil, true
			}
		}
	}
	if err != nil {
		return err
	}
	if public {
		actions = publicActions(actions)
	}
	m := newModel(ctx, c, actions)
	m.origin = c.BrowserOrigin()
	m.local = origin == ""
	if public {
		m.status, _ = panelclient.Lookup("setup.status")
	}
	_, err = tea.NewProgram(m, tea.WithContext(ctx), tea.WithInput(in), tea.WithOutput(out)).Run()
	return err
}

func setupRequired(ctx context.Context, c *panelclient.Client) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, err := c.Run(ctx, "setup.status", panelclient.Input{})
	var status struct{ Required bool }
	return err == nil && json.Unmarshal(raw, &status) == nil && status.Required
}

func publicActions(actions []panelclient.Action) []panelclient.Action {
	return slices.DeleteFunc(actions, func(a panelclient.Action) bool {
		return !strings.HasPrefix(a.ID, "setup.") && a.ID != "auth.passkey"
	})
}
