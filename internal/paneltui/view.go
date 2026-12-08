package paneltui

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// Remote strings and pasted form values must never become terminal commands.
func plain(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n':
			return r
		case r == '\t':
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			return '�'
		default:
			return r
		}
	}, s)
}

var (
	titleStyle    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("14"))
	selectedStyle = lipgloss.NewStyle().Bold(true)
	warningStyle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("11"))
)

func (m *model) resetHeading() string {
	if m.screen != result || m.action.ID != "connections.reset-router" || ansi.StringWidth(m.summary) <= m.width {
		return ""
	}
	// Keep each component with its outcome in narrow splits.
	return ansi.Hardwrap(strings.ReplaceAll(m.summary, " · ", "\n"), m.width, true)
}

func (m *model) pageSize() int {
	return max(1, m.height-8-strings.Count(m.resetHeading(), "\n"))
}

func (m *model) layoutOutput() {
	lines := strings.Split(m.content, "\n")
	filter := strings.ToLower(m.outputFilter)
	m.lines = nil
	for _, line := range lines {
		if filter != "" && !strings.Contains(strings.ToLower(line), filter) {
			continue
		}
		m.lines = append(m.lines, strings.Split(ansi.Hardwrap(line, max(1, m.width-2), true), "\n")...)
	}
	m.scroll("")
}

func (m *model) View() tea.View {
	var title, sub, help, extra string
	var rows []string
	switch m.screen {
	case catalog:
		list := m.matched()
		title = fmt.Sprintf("Actions   %d of %d", len(list), len(m.actions))
		if len(list) > 0 {
			sub = list[m.selected].Description
		}
		if len(list) == 0 {
			sub = "No matching actions"
		}
		if m.searching {
			extra = "Filter: " + m.search.View()
		} else if m.query != "" {
			extra = "Filter: " + plain(m.query)
		}
		start := max(0, m.selected-m.pageSize()+1)
		for i := start; i < min(len(list), start+m.pageSize()); i++ {
			a := list[i]
			label := a.ID + "   " + a.Method
			if a.Confirm {
				label += "   confirmation required"
			}
			rows = append(rows, choice(i == m.selected, label))
		}
		help = "↑↓ select   / filter   Enter open   s status   q quit"
		if m.searching {
			help = "Enter or Esc finish filter"
		}
	case form:
		title = "Form   " + m.action.ID
		sub = m.action.Description
		help = "Tab/↑↓ field   Enter next   Ctrl+S submit   Esc actions"
		// Each row shows its label and editor together, keeping long forms scrollable.
		start := max(0, m.focus-m.pageSize()+1)
		for i := start; i < min(len(m.fields)+1, start+m.pageSize()); i++ {
			if i == len(m.fields) {
				rows = append(rows, choice(i == m.focus, "[ "+m.submitLabel()+" ]"))
				break
			}
			f := m.fields[i]
			label := f.name
			if f.required {
				label += " *"
			}
			rows = append(rows, choice(i == m.focus, label+"  "+f.input.View()))
		}
		if m.focus < len(m.fields) {
			f := m.fields[m.focus]
			extra = "Field: " + f.name
			if len(f.example) > 0 {
				extra += "   Example: " + plain(string(f.example))
			}
		}
	case review:
		title = "Review   " + m.action.ID
		sub = "Check the target and request before sending."
		rows = m.visibleOutput()
		help = "PgUp/PgDn inspect   Enter send   Esc cancel"
		if m.needsID() {
			sub = "Type the exact action ID to authorize this operation."
			extra = "Confirm: " + m.confirm.View()
		}
	case result:
		title = "Result   " + m.action.ID
		sub = m.action.Description
		if m.action.ID == m.status.ID {
			title = "Status   " + m.action.ID
		}
		if m.summary != "" {
			sub = m.summary
		}
		if m.failed {
			title = "Request failed   " + m.action.ID
		}
		if m.live {
			title = "Watching   " + m.action.ID
		} else if m.busy {
			title = "Loading   " + m.action.ID
		}
		rows = m.visibleOutput()
		switch m.action.ID {
		case "passkeys.list":
			extra = "Enroll a passkey in your browser: " + m.origin + "/settings?section=passkeys"
		case "auth.session", "auth.logout":
			extra = "Passkey sign-in: " + m.origin + "/login"
		case "setup.status", "setup.initialize":
			extra = "For an existing administrator, set BOXCTL_PASSWORD_FILE and reopen boxctl tui."
		}
		help = "↑↓/PgDn scroll   a actions   q quit"
		if !m.failed {
			help += "   / filter"
		}
		if m.isRead() && !m.needsID() && !m.busy && !m.sessionEnded {
			help += "   r refresh"
		}
		if len(m.fields) > 0 {
			help += "   e edit"
		}
		if m.action.ID == m.status.ID {
			help += "   [/] section"
		}
		if m.action.Stream && !m.sessionEnded {
			help += "   w watch/pause"
		}
		if m.searching {
			extra = "Filter: " + m.search.View()
			help = "Enter or Esc finish filter"
		} else if m.outputFilter != "" {
			extra = "Filter: " + plain(m.outputFilter)
		}
		if m.sessionEnded {
			extra = ""
			help = "↑↓/PgDn scroll   a public actions   q quit"
		}
		if m.busy && (m.action.ID == "auth.logout" || m.action.ID == "backups.import") {
			help = "Waiting for the panel   q quit"
		}
	}
	if m.message != "" {
		extra = warningStyle.Render(plain(m.message)) + "   " + extra
	}
	clip := func(s string) string { return ansi.Truncate(s, m.width, "…") }
	lines := []string{titleStyle.Render(clip("boxctl  /  " + title))}
	if heading := m.resetHeading(); heading != "" {
		lines = append(lines, strings.Split(heading, "\n")...)
	} else {
		lines = append(lines, clip(sub))
	}
	lines = append(lines, "")
	for _, row := range rows {
		lines = append(lines, clip(row))
	}
	for len(lines) < m.height-4 {
		lines = append(lines, "")
	}
	// Wrap shortcuts so all keys remain discoverable on a standard 80-column terminal.
	lines = append(lines, clip(extra))
	lines = append(lines, strings.Split(ansi.Hardwrap(help, m.width, true), "\n")...)
	v := tea.NewView(strings.Join(lines, "\n"))
	v.AltScreen = true
	return v
}

func (m *model) visibleOutput() []string {
	end := min(len(m.lines), m.offset+m.pageSize())
	if len(m.lines) == 0 && m.outputFilter != "" {
		return []string{"No matching lines"}
	}
	return m.lines[m.offset:end]
}

func choice(selected bool, s string) string {
	if selected {
		return selectedStyle.Render("› " + s)
	}
	return "  " + s
}

func (m *model) submitLabel() string {
	if m.isRead() && !m.action.Confirm {
		return "Run"
	}
	return "Review request"
}

// Keep the panel's reset outcomes visible even when the response is filtered.
// A request that never reached the panel has no component outcomes to display.
func summarizeReset(raw string) string {
	if raw == "" {
		return ""
	}
	var report struct{ Core, Conntrack, Offload json.RawMessage }
	_ = json.Unmarshal([]byte(raw), &report)
	outcome := func(field json.RawMessage) string {
		var value string
		switch {
		case len(field) == 0:
			return "unreported"
		case json.Unmarshal(field, &value) != nil:
			return "invalid value"
		case value == "":
			return "unreported"
		}
		return ansi.Truncate(strings.ReplaceAll(plain(value), "\n", " "), 24, "…")
	}
	return "Core " + outcome(report.Core) + " · Conntrack " + outcome(report.Conntrack) + " · Offload " + outcome(report.Offload)
}

func summarizeStatus(raw string) string {
	var s struct {
		Healthy                                *bool
		Version, SelectedEngine, RunningEngine string
		Core                                   struct{ Name, State string }
		RestartRequired                        bool
	}
	if json.Unmarshal([]byte(raw), &s) != nil || s.Healthy == nil {
		return ""
	}
	health := "Healthy"
	if !*s.Healthy {
		health = "Needs attention"
	}
	parts := []string{health}
	if s.Version != "" {
		parts = append(parts, "boxctl "+s.Version)
	}
	core := s.RunningEngine
	if core == "" {
		core = s.Core.Name
	}
	if core == "" {
		core = s.SelectedEngine
	}
	if core != "" || s.Core.State != "" {
		parts = append(parts, strings.TrimSpace(core+" "+s.Core.State))
	}
	if s.RestartRequired {
		parts = append(parts, "restart required")
	}
	return plain(strings.Join(parts, "   ·   "))
}

func (m *model) section(forward bool) {
	step := -1
	if forward {
		step = 1
	}
	for i := m.offset + step; i >= 0 && i < len(m.lines); i += step {
		if strings.HasPrefix(m.lines[i], "  \"") {
			m.offset = min(i, max(0, len(m.lines)-m.pageSize()))
			return
		}
	}
}
