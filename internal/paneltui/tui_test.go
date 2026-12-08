package paneltui

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/kontsevoye/boxctl/internal/panelclient"
)

type stubClient struct {
	run   func(string, panelclient.Input) (json.RawMessage, error)
	watch func(context.Context, string, panelclient.Input, func(json.RawMessage) error) error
}

func (s stubClient) Run(_ context.Context, id string, in panelclient.Input) (json.RawMessage, error) {
	return s.run(id, in)
}
func (s stubClient) Watch(ctx context.Context, id string, in panelclient.Input, f func(json.RawMessage) error) error {
	return s.watch(ctx, id, in, f)
}

func TestCatalogFormsCoverEveryAction(t *testing.T) {
	actions := panelclient.Actions()
	m := newModel(t.Context(), stubClient{}, actions)
	for _, a := range actions {
		t.Run(a.ID, func(t *testing.T) {
			m.query = a.ID
			if !slices.ContainsFunc(m.matched(), func(v panelclient.Action) bool { return v.ID == a.ID }) {
				t.Fatal("cannot find action by ID")
			}
			_ = m.open(a)
			var params []string
			var hasBody bool
			for _, f := range m.fields {
				switch f.kind {
				case param:
					params = append(params, f.name)
					if f.required != slices.Contains(a.Required, f.name) {
						t.Fatalf("wrong requirement for %s", f.name)
					}
				case rawBody:
					hasBody = true
				}
			}
			if !slices.Equal(params, a.Params) || (len(a.Example) > 0) != hasBody {
				t.Fatalf("form incomplete: %+v", a)
			}
			if a.Confirm && m.screen == result {
				t.Fatal("confirmed action dispatched immediately")
			}
		})
	}
	m.stop()
}

func TestFilesAndPasswordReview(t *testing.T) {
	dir := t.TempDir()
	bodyFile := filepath.Join(dir, "request")
	if err := os.WriteFile(bodyFile, []byte(`{"id":"device-1","pAsSwOrD":"private-value"}`), 0600); err != nil {
		t.Fatal(err)
	}
	a, _ := panelclient.Lookup("passkeys.delete")
	m := newModel(t.Context(), stubClient{}, nil)
	m.open(a)
	m.fields[len(m.fields)-1].input.SetValue("@" + bodyFile)
	if err := os.Chmod(bodyFile, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := collect(m.action, m.fields); err == nil {
		t.Fatal("read password from a group-readable file")
	}
	if err := os.Chmod(bodyFile, 0400); err != nil {
		t.Fatal(err)
	}
	if cmd := m.submit(); cmd != nil || m.screen != review {
		t.Fatalf("expected review: %s", m.message)
	}
	if strings.Contains(m.content, "private-value") || !strings.Contains(m.content, "device-1") {
		t.Fatalf("unsafe/incomplete review: %s", m.content)
	}
	if !strings.Contains(string(m.request.in.Body), "private-value") {
		t.Fatal("mask changed request")
	}
	m.fields[0].input.SetValue("another-id")
	if _, err := collect(m.action, m.fields); err == nil {
		t.Fatal("mixed raw and property fields accepted")
	}

	dst := filepath.Join(dir, "archive")
	if _, err := saveArchive(dst, json.RawMessage(`"AAEC"`)); err != nil {
		t.Fatal(err)
	}
	if _, err := saveArchive(dst, json.RawMessage(`"eA=="`)); err == nil {
		t.Fatal("existing file overwritten")
	}
	if data, err := os.ReadFile(dst); err != nil || string(data) != "\x00\x01\x02" {
		t.Fatalf("saved archive %v %v", data, err)
	}
	if info, err := os.Stat(dst); err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatal("archive permissions")
	}

	a, _ = panelclient.Lookup("backups.import")
	m.client = stubClient{run: func(id string, in panelclient.Input) (json.RawMessage, error) {
		if id != a.ID || !in.Confirm || string(in.Binary) != "\x00\x01\x02" {
			t.Fatalf("invalid backup import %+v", in)
		}
		return json.RawMessage(`{}`), nil
	}}
	m.open(a)
	if cmd := m.submit(); cmd != nil || m.message == "" {
		t.Fatal("missing input file accepted")
	}
	m.fields[len(m.fields)-1].input.SetValue(dst)
	m.submit()
	m.confirm.SetValue(a.ID)
	cmd := m.reviewKey(tea.KeyPressMsg{Code: tea.KeyEnter})
	m.Update(cmd())
	if m.failed || m.screen != result {
		t.Fatalf("import failed: %s", m.content)
	}
}

func TestReadFilterScrollAndStaleResults(t *testing.T) {
	m := newModel(t.Context(), stubClient{run: func(id string, _ panelclient.Input) (json.RawMessage, error) {
		return json.RawMessage(`{"healthy":true,"core":{"name":"mihomo","state":"running"},"warnings":["one","two","three","four","five"]}`), nil
	}}, panelclient.Actions())
	m.Update(tea.WindowSizeMsg{Width: 52, Height: 12})
	cmd := m.Init()
	m.Update(cmd())
	m.scroll("end")
	if m.offset == 0 {
		t.Fatal("output did not scroll")
	}
	m.startSearch()
	m.Update(tea.PasteMsg{Content: "three"})
	if len(m.lines) != 1 || !strings.Contains(m.lines[0], "three") {
		t.Fatalf("filter: %v", m.lines)
	}
	m.searchKey(tea.KeyPressMsg{Code: tea.KeyEnter})
	m.resultKey("a")
	m.receive(response{serial: m.serial - 1, err: errors.New("late result")})
	if m.screen != catalog || m.failed {
		t.Fatal("late result displaced catalog")
	}
	m.startSearch()
	m.Update(tea.PasteMsg{Content: "reset-router"})
	if len(m.matched()) != 1 || m.matched()[0].ID != "connections.reset-router" {
		t.Fatal("catalog paste ignored")
	}
}

func TestWatchReceivesEventsAndCancels(t *testing.T) {
	done := make(chan struct{})
	m := newModel(t.Context(), stubClient{watch: func(ctx context.Context, id string, in panelclient.Input, emit func(json.RawMessage) error) error {
		defer close(done)
		if id != "logs.system" || in.Params["search"] != "guard" {
			return errors.New("wrong subscription")
		}
		if err := emit(json.RawMessage(`{"message":"guard active"}`)); err != nil {
			return err
		}
		<-ctx.Done()
		return ctx.Err()
	}}, nil)
	m.action, _ = panelclient.Lookup("logs.system")
	m.request.in.Params = map[string]string{"search": "guard"}
	batch := m.execute(true)().(tea.BatchMsg)
	go batch[0]()
	m.Update(batch[1]())
	if !m.live || !strings.Contains(m.content, "guard active") {
		t.Fatalf("missing watch event: %q", m.content)
	}
	m.resultKey("w")
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("watch was not cancelled")
	}
	if m.live || !strings.Contains(m.content, "guard active") {
		t.Fatal("paused screen lost snapshot")
	}
}

func TestSessionRevocationOutcomes(t *testing.T) {
	for _, test := range []struct {
		id    string
		reply response
		ended bool
	}{
		{"backups.import", response{text: `{"sessionsRevoked":true}`}, true},
		{"backups.import", response{err: &panelclient.HTTPError{Status: 500, Code: "session_revocation_failed", Message: "Backup was restored"}}, true},
		{"backups.import", response{err: &panelclient.HTTPError{Status: 422, Code: "invalid_backup"}}, false},
		{"passkeys.delete", response{err: &panelclient.HTTPError{Status: 403, Code: "invalid_password"}}, false},
		{"service.start", response{err: &panelclient.HTTPError{Status: 403, Code: "csrf_failed"}}, false},
		{"dashboard.get", response{err: io.ErrUnexpectedEOF}, false},
	} {
		m := newModel(t.Context(), stubClient{}, panelclient.Actions())
		m.action, _ = panelclient.Lookup(test.id)
		m.screen = result
		m.receive(test.reply)
		if m.sessionEnded != test.ended {
			t.Fatalf("%s (%v): ended=%t", test.id, test.reply.err, m.sessionEnded)
		}
		if test.ended {
			if len(m.actions) != 3 || m.status.ID != "setup.status" {
				t.Fatal("protected actions still reachable")
			}
			if test.reply.err != nil && !strings.Contains(m.content, test.reply.err.Error()) {
				t.Fatal("lost restore error")
			}
			if test.reply.text != "" && !strings.Contains(m.content, test.reply.text) {
				t.Fatal("lost restore result")
			}
		}
	}
}

func TestMalformedResetReportStaysVisible(t *testing.T) {
	for _, test := range []struct{ raw, summary string }{
		{"null", "Reported status unreported · Core unreported · Conntrack unreported · Offload unreported"},
		{`{"core":"closed","conntrack":"flushed","offload":true}`, "Reported status unreported · Core closed · Conntrack flushed · Offload invalid"},
	} {
		m := newModel(t.Context(), stubClient{run: func(string, panelclient.Input) (json.RawMessage, error) {
			return json.RawMessage(test.raw), errors.New("unconfirmed reset")
		}}, panelclient.Actions())
		action, _ := panelclient.Lookup("connections.reset-router")
		m.open(action)
		m.confirm.SetValue(action.ID)
		cmd := m.reviewKey(tea.KeyPressMsg{Code: tea.KeyEnter})
		m.Update(cmd())
		if !m.failed || m.summary != test.summary || m.content != "unconfirmed reset\n\n"+formatJSON(json.RawMessage(test.raw)) || strings.Contains(m.content, "Completed.") {
			t.Fatalf("malformed reset result: summary=%q content=%q", m.summary, m.content)
		}
	}
}
