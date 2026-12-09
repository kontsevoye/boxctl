// Package paneltui implements the keyboard-driven remote boxctl panel.
package paneltui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"github.com/atotto/clipboard"
	"github.com/kontsevoye/boxctl/internal/panelclient"
)

type client interface {
	Run(context.Context, string, panelclient.Input) (json.RawMessage, error)
	Watch(context.Context, string, panelclient.Input, func(json.RawMessage) error) error
}

type screen int

const (
	catalog screen = iota
	form
	review
	result
)

type model struct {
	ctx            context.Context
	client         client
	actions        []panelclient.Action
	status, action panelclient.Action
	screen         screen
	width, height  int

	query, outputFilter string
	searching           bool
	search, confirm     textinput.Model
	selected            int
	fields              []field
	focus               int
	request             request
	message             string

	content            string
	summary            string
	origin             string
	local              bool
	lines              []string
	offset             int
	failed, busy, live bool
	sessionEnded       bool
	clipboardPending   bool
	cancel             context.CancelFunc
	requestCtx         context.Context
	serial             uint64
	events             <-chan response
	logHistory         []string
}

func newModel(ctx context.Context, c client, actions []panelclient.Action) *model {
	m := &model{ctx: ctx, client: c, width: 80, height: 24, actions: append([]panelclient.Action(nil), actions...)}
	sort.Slice(m.actions, func(i, j int) bool { return m.actions[i].ID < m.actions[j].ID })
	for _, a := range m.actions {
		if a.ID == "status.get" {
			m.status = a
			break
		}
	}
	return m
}

func (m *model) Init() tea.Cmd {
	if m.status.ID != "" {
		return m.open(m.status)
	}
	return nil
}

func (m *model) matched() []panelclient.Action {
	if m.query == "" {
		return m.actions
	}
	var result []panelclient.Action
	for _, a := range m.actions {
		if strings.Contains(strings.ToLower(a.ID+" "+a.Description+" "+a.Path), strings.ToLower(m.query)) {
			result = append(result, a)
		}
	}
	return result
}

func (m *model) stop() {
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	m.serial++
	m.busy, m.live, m.searching = false, false, false
	m.events = nil
	m.clipboardPending = false
}

func (m *model) open(a panelclient.Action) tea.Cmd {
	m.stop()
	m.action, m.screen = a, form
	m.sessionEnded = false
	m.fields, m.focus = fieldsFor(a, m.width, !m.local), 0
	m.request, m.message = request{}, ""
	if len(m.fields) == 0 {
		return m.submit()
	}
	return nil
}

func (m *model) submit() tea.Cmd {
	r, err := collect(m.action, m.fields)
	if err != nil {
		m.message = err.Error()
		return nil
	}
	m.request = r
	m.message = ""
	if len(m.action.Example) > 0 && !m.usesPasswordFile(m.action.ID, r.in) && !strings.HasPrefix(strings.TrimSpace(string(r.in.Body)), "{") {
		m.message = "Enter body fields or a full JSON object."
		return nil
	}
	if m.action.Confirm || !m.isRead() {
		m.screen = review
		m.confirm = editor(m.width, "type the action ID")
		m.confirm.Focus()
		m.content, m.outputFilter, m.offset = m.reviewText(), "", 0
		m.layoutOutput()
		return nil
	}
	return m.execute(false)
}

func (m *model) isRead() bool {
	switch m.action.Method {
	case "GET", "HEAD", "BROWSER":
		return true
	default:
		return false
	}
}

func (m *model) needsID() bool {
	return m.action.Confirm || m.action.Method == "DELETE"
}

type response struct {
	serial uint64
	text   string
	err    error
	event  bool
}

func (m *model) execute(watch bool) tea.Cmd {
	m.stop()
	ctx, cancel := context.WithCancel(m.ctx)
	m.cancel = cancel
	m.requestCtx = ctx
	m.screen, m.busy, m.live, m.failed = result, true, watch, false
	m.message, m.content, m.outputFilter, m.offset = "", "", "", 0
	m.lines, m.logHistory = nil, nil
	m.summary = ""
	c, id, r, serial := m.client, m.action.ID, m.request, m.serial
	if watch {
		ch := make(chan response)
		m.events = ch
		return tea.Batch(func() tea.Msg {
			err := c.Watch(ctx, id, r.in, func(raw json.RawMessage) error {
				select {
				case ch <- response{serial: serial, text: pretty(raw), event: true}:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			})
			// Deliver the final state after the last event has been consumed.
			select {
			case ch <- response{serial: serial, err: err}:
			case <-ctx.Done():
			}
			return nil
		}, nextEvent(ctx, ch))
	}
	return func() tea.Msg {
		if r.source != "" {
			b, err := readRegular(r.source, panelclient.MaxBackup)
			if err != nil {
				return response{serial: serial, err: err}
			}
			defer clear(b)
			r.in.Binary = b
		}
		raw, err := c.Run(ctx, id, r.in)
		if err != nil {
			partial := ""
			if len(raw) > 0 {
				partial = formatJSON(raw)
			}
			return response{serial: serial, err: err, text: partial}
		}
		if r.destination != "" {
			if err := ctx.Err(); err != nil {
				return response{serial: serial, err: err}
			}
			s, err := saveArchive(r.destination, raw)
			return response{serial: serial, text: s, err: err}
		}
		return response{serial: serial, text: pretty(raw)}
	}
}

func nextEvent(ctx context.Context, ch <-chan response) tea.Cmd {
	return func() tea.Msg {
		select {
		case msg := <-ch:
			return msg
		case <-ctx.Done():
			return nil
		}
	}
}

func (m *model) receive(r response) tea.Cmd {
	if r.serial != m.serial {
		return nil
	}
	if r.event {
		if strings.HasPrefix(m.action.ID, "logs.") {
			m.logHistory = append([]string{plain(r.text)}, m.logHistory[:min(len(m.logHistory), 199)]...)
			m.content = strings.Join(m.logHistory, "\n")
		} else {
			m.content = plain(r.text)
		}
		m.layoutOutput()
		return nextEvent(m.requestCtx, m.events)
	}
	wasLive := m.live
	m.stop()
	m.failed = r.err != nil
	switch {
	case r.err != nil:
		m.outputFilter, m.offset = "", 0
		m.content = plain(r.err.Error())
		if r.text != "" {
			m.content += "\n\n" + plain(r.text)
		}
	case wasLive:
		m.message = "Stream ended."
	default:
		m.content = plain(r.text)
		if m.action.ID == "status.get" {
			m.summary = summarizeStatus(r.text)
		}
	}
	if m.action.ID == "connections.reset-router" {
		m.summary = summarizeReset(r.text)
	}
	if endsSession(m.action.ID, r) {
		m.sessionEnded = true
		m.actions = publicActions(m.actions)
		m.status, _ = panelclient.Lookup("setup.status")
		m.query, m.selected = "", 0
		m.fields, m.request = nil, request{}
		m.message = "Session ended. Reopen boxctl tui to sign in."
	}
	m.layoutOutput()
	return nil
}

func endsSession(id string, r response) bool {
	if r.err != nil {
		var e *panelclient.HTTPError
		return errors.As(r.err, &e) && (e.Status == http.StatusUnauthorized || (id == "backups.import" && e.Code == "session_revocation_failed"))
	}
	if id == "auth.logout" {
		return true
	}
	if id == "backups.import" {
		var result struct{ SessionsRevoked bool }
		return json.Unmarshal([]byte(r.text), &result) == nil && result.SessionsRevoked
	}
	return false
}

type formClipboard struct {
	serial  uint64
	focus   int
	content string
	err     error
}

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = max(1, msg.Width), max(1, msg.Height)
		for i := range m.fields {
			m.fields[i].input.SetWidth(max(1, m.width-9-len(m.fields[i].name)))
		}
		m.search.SetWidth(max(1, m.width-12))
		m.confirm.SetWidth(max(1, m.width-6))
		m.layoutOutput()
		return m, nil
	case formClipboard:
		if !m.clipboardPending || m.screen != form || m.serial != msg.serial || m.focus != msg.focus {
			return m, nil
		}
		m.clipboardPending = false
		m.message = ""
		if msg.err != nil || msg.content == "" {
			m.message = "Clipboard is empty or unavailable. Edit the field or clear it with Ctrl+U."
			m.fields[m.focus].pasteError = m.message
			return m, nil
		}
		return m, m.pasteField(msg.content)
	case tea.PasteMsg:
		if m.screen == form {
			if m.clipboardPending {
				return m, nil
			}
			return m, m.pasteField(msg.Content)
		}
	case response:
		return m, m.receive(msg)
	case tea.KeyPressMsg:
		if msg.String() == "ctrl+c" {
			m.stop()
			return m, tea.Quit
		}
		if m.searching {
			return m, m.searchKey(msg)
		}
		switch m.screen {
		case catalog:
			return m, m.catalogKey(msg.String())
		case form:
			return m, m.formKey(msg)
		case review:
			return m, m.reviewKey(msg)
		case result:
			return m, m.resultKey(msg.String())
		}
	}
	if input := m.activeEditor(); input != nil {
		cmd := updateEditor(input, msg)
		if m.searching {
			m.applyFilter()
		}
		return m, cmd
	}
	return m, nil
}

func updateEditor(input *textinput.Model, msg tea.Msg) tea.Cmd {
	var cmd tea.Cmd
	*input, cmd = input.Update(msg)
	return cmd
}

func (m *model) activeEditor() *textinput.Model {
	switch {
	case m.searching:
		return &m.search
	case m.screen == form && m.focus < len(m.fields):
		return &m.fields[m.focus].input
	case m.screen == review && m.needsID():
		return &m.confirm
	}
	return nil
}

func (m *model) catalogKey(k string) tea.Cmd {
	list := m.matched()
	switch k {
	case "q":
		return tea.Quit
	case "/":
		return m.startSearch()
	case "s":
		if m.status.ID != "" {
			return m.open(m.status)
		}
	case "esc":
		m.query, m.selected = "", 0
	case "enter":
		if len(list) > 0 {
			return m.open(list[m.selected])
		}
	default:
		m.selected = move(k, m.selected, len(list)-1, m.pageSize())
	}
	return nil
}

func move(k string, pos, last, page int) int {
	switch k {
	case "up", "k":
		pos--
	case "down", "j":
		pos++
	case "pgup":
		pos -= page
	case "pgdown":
		pos += page
	case "home", "g":
		pos = 0
	case "end", "G":
		pos = last
	}
	return min(max(0, last), max(0, pos))
}

func (m *model) startSearch() tea.Cmd {
	m.searching = true
	m.search = editor(m.width-6, "filter")
	if m.screen == catalog {
		m.search.SetValue(m.query)
	} else {
		m.search.SetValue(m.outputFilter)
	}
	return m.search.Focus()
}

func (m *model) searchKey(msg tea.KeyPressMsg) tea.Cmd {
	switch msg.String() {
	case "esc", "enter":
		m.searching = false
		return nil
	}
	cmd := updateEditor(&m.search, msg)
	m.applyFilter()
	return cmd
}

func (m *model) applyFilter() {
	if m.screen == catalog {
		m.query, m.selected = m.search.Value(), 0
	} else {
		m.outputFilter, m.offset = m.search.Value(), 0
		m.layoutOutput()
	}
}

func (m *model) pasteField(content string) tea.Cmd {
	if m.focus >= len(m.fields) {
		return nil
	}
	f := &m.fields[m.focus]
	if strings.ContainsAny(content, "\r\n\t") {
		f.pasteError = pasteWarning
		m.message = pasteWarning
		return nil
	}
	if content != "" {
		f.pasteError = ""
		m.message = ""
	}
	return updateEditor(&f.input, tea.PasteMsg{Content: content})
}

func (m *model) formKey(msg tea.KeyPressMsg) tea.Cmd {
	last := len(m.fields) // the submit button
	if m.clipboardPending && msg.String() != "esc" {
		return nil
	}
	switch msg.String() {
	case "esc":
		m.clipboardPending = false
		m.screen, m.message = catalog, ""
		return nil
	case "ctrl+s":
		return m.submit()
	case "ctrl+v":
		if m.focus == last {
			return nil
		}
		m.clipboardPending = true
		m.message = "Reading clipboard. Esc cancels this form."
		serial, focus := m.serial, m.focus
		return func() tea.Msg {
			content, err := clipboard.ReadAll()
			return formClipboard{serial, focus, content, err}
		}
	case "enter":
		if m.focus == last {
			return m.submit()
		}
		fallthrough
	case "tab", "down":
		m.focus = (m.focus + 1) % (last + 1)
	case "shift+tab", "up":
		m.focus = (m.focus + last) % (last + 1)
	default:
		if m.focus < last {
			f := &m.fields[m.focus]
			old := f.input.Value()
			cmd := updateEditor(&f.input, msg)
			if old != f.input.Value() || msg.String() == "ctrl+u" {
				f.pasteError = ""
				m.message = ""
			}
			return cmd
		}
		return nil
	}
	for i := range m.fields {
		m.fields[i].input.Blur()
	}
	if m.focus < last {
		return m.fields[m.focus].input.Focus()
	}
	return nil
}

func (m *model) reviewKey(msg tea.KeyPressMsg) tea.Cmd {
	m.message = ""
	switch msg.String() {
	case "esc":
		m.message = ""
		if len(m.fields) == 0 {
			m.screen = catalog
		} else {
			m.screen = form
		}
	case "pgup", "pgdown", "up", "down":
		m.scroll(msg.String())
	case "enter":
		if m.needsID() && m.confirm.Value() != m.action.ID {
			m.message = "Confirmation must match the full action ID."
			return nil
		}
		m.request.in.Confirm = m.needsID()
		return m.execute(false)
	default:
		if m.needsID() {
			return updateEditor(&m.confirm, msg)
		}
	}
	return nil
}

func (m *model) resultKey(k string) tea.Cmd {
	// Keep the acknowledgement of a potentially session-ending operation
	// associated with this screen until the panel reports its outcome.
	if m.busy && (m.action.ID == "auth.logout" || m.action.ID == "backups.import") && k != "q" {
		return nil
	}
	if m.sessionEnded && (k == "r" || k == "w" || k == "e") {
		return nil
	}
	switch k {
	case "q":
		m.stop()
		return tea.Quit
	case "esc", "a":
		m.stop()
		m.screen, m.message = catalog, ""
	case "e":
		if len(m.fields) > 0 {
			m.stop()
			m.screen, m.message = form, ""
		}
	case "r":
		if !m.busy && m.isRead() && !m.needsID() {
			return m.execute(false)
		}
	case "w":
		if m.live {
			m.stop()
			m.message = "Stream paused."
		} else if !m.busy && m.action.Stream && m.isRead() {
			return m.execute(true)
		}
	case "/":
		if !m.failed {
			return m.startSearch()
		}
	case "[", "]":
		if m.action.ID == m.status.ID {
			m.section(k == "]")
		}
	default:
		m.scroll(k)
	}
	return nil
}

func (m *model) reviewText() string {
	lines := []string{m.action.Description, m.action.Method + " " + m.origin + "/api/v1" + m.action.Path}
	for _, k := range m.action.Params {
		if v, ok := m.request.in.Params[k]; ok {
			lines = append(lines, k+" = "+v)
		}
	}
	if m.request.source != "" {
		lines = append(lines, "Local archive: "+m.request.source)
	}
	if len(m.request.in.Body) > 0 {
		lines = append(lines, reviewBody(m.request.in.Body))
	} else if m.usesPasswordFile(m.action.ID, m.request.in) {
		lines = append(lines, "Password from BOXCTL_PASSWORD_FILE")
	}
	return plain(strings.Join(lines, "\n"))
}

func (m *model) scroll(k string) {
	m.offset = move(k, m.offset, len(m.lines)-m.pageSize(), m.pageSize())
}
