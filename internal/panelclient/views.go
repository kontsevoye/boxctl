package panelclient

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/text/collate"
	"golang.org/x/text/language"
)

type record map[string]json.RawMessage

func (r record) str(key string) string { var s string; _ = json.Unmarshal(r[key], &s); return s }

type searchMatcher func(string) bool

func (m searchMatcher) fields(r record, keys ...string) bool {
	for _, k := range keys {
		if v := r.str(k); v != "" && m(v) {
			return true
		}
	}
	return false
}
func matcher(pattern string) searchMatcher {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return func(string) bool { return true }
	}
	if re, err := regexp.Compile("(?i)" + pattern); err == nil {
		return re.MatchString
	}
	pattern = strings.ToLower(pattern)
	return func(s string) bool { return strings.Contains(strings.ToLower(s), pattern) }
}

func records(data json.RawMessage) ([]record, error) {
	var rows []record
	err := json.Unmarshal(data, &rows)
	if rows == nil {
		rows = []record{}
	}
	return rows, err
}

func project(id string, p map[string]string, data json.RawMessage) (json.RawMessage, error) {
	switch id {
	case "auth.session", "status.warnings":
		var r record
		if err := json.Unmarshal(data, &r); err != nil {
			return nil, err
		}
		if id == "status.warnings" {
			if len(r["warnings"]) == 0 {
				return json.RawMessage("[]"), nil
			}
			return r["warnings"], nil
		}
		delete(r, "csrfToken")
		return json.Marshal(r)
	case "groups.list", "groups.get", "proxies.list", "proxies.get":
		return proxyView(id, p, data)
	case "rules.list", "providers.list", "profiles.list", "rule-lists.list", "subscriptions.list", "logs.core", "logs.system":
		rows, err := records(data)
		if err != nil {
			return nil, err
		}
		match := matcher(p["search"])
		out := []record{}
		for _, r := range rows {
			passes := true
			for _, k := range []string{"type", "action", "engine", "component"} {
				v := r.str(k)
				if k == "component" && v == "" {
					v = "system"
				}
				if k == "engine" && v == "" {
					v = "mihomo"
				}
				if p[k] != "" && !strings.EqualFold(v, p[k]) {
					passes = false
				}
			}
			if passes && matchesList(id, r, match, p["search"]) {
				out = append(out, r)
			}
		}
		return json.Marshal(out)
	case "connections.reset-router":
		var r struct{ Status, Core, Conntrack, Offload string }
		if err := json.Unmarshal(data, &r); err != nil {
			return data, errors.New("invalid router connection reset report")
		}
		if r.Offload == "failed" {
			return data, fmt.Errorf("router connection reset status %q: offload retirement failed", r.Status)
		}
		if r.Status != "complete" || r.Core != "closed" || r.Conntrack != "flushed" || (r.Offload != "retired" && r.Offload != "none") {
			return data, fmt.Errorf("router connection reset status %q: completion of all components was not confirmed", r.Status)
		}
	case "config.validate", "profiles.validate", "diagnostics.doctor", "diagnostics.firewall":
		var r struct {
			Valid  bool
			OK     *bool
			Checks []struct{ OK bool }
		}
		if err := json.Unmarshal(data, &r); err != nil {
			return nil, err
		}
		switch id {
		case "diagnostics.firewall":
			if r.OK == nil || !*r.OK {
				return data, errors.New("firewall diagnostics reported a failure")
			}
		case "diagnostics.doctor":
			if r.OK != nil && !*r.OK {
				return data, errors.New("doctor reported failed checks")
			}
			for _, check := range r.Checks {
				if !check.OK {
					return data, errors.New("doctor reported failed checks")
				}
			}
		default:
			if !r.Valid {
				return data, errors.New("configuration validation failed")
			}
		}
	}
	return data, nil
}

func matchesList(id string, r record, m searchMatcher, search string) bool {
	if strings.TrimSpace(search) == "" {
		return true
	}
	switch id {
	case "rules.list":
		return m.fields(r, "type", "payload", "action")
	case "providers.list":
		return m.fields(r, "name")
	case "logs.core", "logs.system":
		return m.fields(r, "component", "message") || m(strings.TrimSpace(r.str("component")+" "+r.str("message")))
	}
	return true
}

func proxyView(id string, p map[string]string, data json.RawMessage) (json.RawMessage, error) {
	groups, err := records(data)
	if err != nil {
		return nil, err
	}
	out := []record{}
	wantGroups := strings.HasPrefix(id, "groups.")
	match := matcher(p["search"])
	for _, g := range groups {
		if p["group"] != "" && g.str("name") != p["group"] {
			continue
		}
		var options []record
		if raw := g["options"]; len(raw) > 0 {
			if err := json.Unmarshal(raw, &options); err != nil {
				return nil, err
			}
		}
		if wantGroups {
			if p["type"] != "" && p["type"] != g.str("type") {
				continue
			}
			found := match.fields(g, "name", "selected") || slices.ContainsFunc(options, func(o record) bool { return match.fields(o, "name") })
			if found {
				out = append(out, g)
			}
			continue
		}
		for _, o := range options {
			if (p["name"] != "" && o.str("name") != p["name"]) || (p["provider"] != "" && o.str("provider") != p["provider"]) || (p["type"] != "" && o.str("type") != p["type"]) {
				continue
			}
			o["group"] = g["name"]
			o["selected"], _ = json.Marshal(o.str("name") == g.str("selected"))
			if match.fields(o, "name", "group", "provider", "type") {
				out = append(out, o)
			}
		}
	}
	if strings.HasSuffix(id, ".get") && len(out) == 0 {
		return nil, &HTTPError{404, "not_found", "No matching group or proxy"}
	}
	if id == "groups.get" {
		return json.Marshal(out[0])
	}
	return json.Marshal(out)
}

func (r record) chains() []string {
	var v []string
	_ = json.Unmarshal(r["chains"], &v)
	return v
}
func (r record) displayHost() string {
	value := strings.TrimSpace(r.str("host"))
	if value == "" {
		value = strings.TrimSpace(r.str("destinationIP"))
	}
	if value == "" {
		value = strings.TrimSpace(r.str("destination"))
	}
	if value == "" {
		return "—"
	}
	port := r.str("destinationPort")
	if port == "" {
		return value
	}
	if strings.HasPrefix(value, "[") || strings.Count(value, ":") <= 1 {
		if strings.HasSuffix(value, ":"+port) {
			return value
		}
		return value + ":" + port
	}
	return net.JoinHostPort(value, port)
}
func (r record) sortText(key string) string {
	switch key {
	case "host":
		return r.displayHost()
	case "type":
		kind, network := r.str("type"), r.str("network")
		if kind == "" {
			if network == "" {
				return "—"
			}
			return network
		}
		if network != "" && network != kind {
			return kind + " · " + network
		}
		return kind
	case "rule":
		return r.str("rule") + " " + r.str("rulePayload")
	case "chains":
		v := r.chains()
		if len(v) == 0 {
			return r.str("outbound")
		}
		slices.Reverse(v)
		return strings.Join(v, " ")
	default:
		return r.str(key)
	}
}

func (r record) connectionSearchText() string {
	values := []string{r.displayHost()}
	for _, k := range []string{"destination", "source", "sourceIP", "sourceHostname", "destinationIP", "dnsMode", "rule", "rulePayload"} {
		if v := r.str(k); v != "" {
			values = append(values, v)
		}
	}
	for _, v := range r.chains() {
		if v != "" {
			values = append(values, v)
		}
	}
	return strings.Join(values, " ")
}

var sorts = map[string]string{"host": "host", "type": "type", "rule": "rule", "chains": "chains", "downloadRate": "downloadRateBytes", "uploadRate": "uploadRateBytes", "download": "downloadBytes", "upload": "uploadBytes", "started": "startedAt"}

func connectionView(id string, p map[string]string, data json.RawMessage) (json.RawMessage, error) {
	var snap struct{ Active, Closed []record }
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, err
	}
	if snap.Active == nil {
		return nil, errors.New("invalid connection snapshot: missing active array")
	}
	if id == "connections.summary" {
		var summary record
		if err := json.Unmarshal(data, &summary); err != nil {
			return nil, err
		}
		summary["active"], _ = json.Marshal(len(snap.Active))
		summary["closed"], _ = json.Marshal(len(snap.Closed))
		return json.Marshal(summary)
	}
	rows := []record{}
	seen := map[string]bool{}
	match := matcher(p["search"])
	for _, set := range []struct {
		state string
		items []record
	}{{"current", snap.Active}, {"closed", snap.Closed}} {
		for _, r := range set.items {
			key := r.str("id")
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			if id != "connections.all" && id != "connections."+set.state {
				continue
			}
			if p["id"] != "" && p["id"] != key {
				continue
			}
			if !matchConnection(r, p) {
				continue
			}
			r["state"], _ = json.Marshal(set.state)
			if p["search"] == "" || match(r.connectionSearchText()) {
				rows = append(rows, r)
			}
		}
	}
	sortKey := p["sort"]
	if sortKey == "" {
		sortKey = "downloadRate"
	}
	field := sorts[sortKey]
	if field == "" {
		return nil, invalid("unknown connection sort key %q", sortKey)
	}
	order := p["order"]
	numeric := strings.HasSuffix(field, "Bytes")
	if order == "" {
		order = "asc"
		if numeric || field == "startedAt" {
			order = "desc"
		}
	}
	if order != "asc" && order != "desc" {
		return nil, invalid("order must be asc or desc")
	}
	// Compute each display key once; large connection snapshots are sorted on every event.
	type rowKey struct {
		row      record
		id, text string
		number   int64
	}
	keys := make([]rowKey, 0, len(rows))
	for _, r := range rows {
		k := rowKey{row: r, id: r.str("id")}
		if numeric {
			k.number, _ = strconv.ParseInt(string(r[field]), 10, 64)
		} else {
			k.text = r.sortText(field)
		}
		keys = append(keys, k)
	}
	var col *collate.Collator
	if !numeric {
		col = collate.New(language.Und)
	}
	slices.SortFunc(keys, func(a, b rowKey) int {
		n := cmp.Compare(a.number, b.number)
		if !numeric {
			n = col.CompareString(a.text, b.text)
		}
		if order == "desc" {
			n = -n
		}
		if n == 0 {
			return strings.Compare(a.id, b.id)
		}
		return n
	})
	for i, k := range keys {
		rows[i] = k.row
	}
	return json.Marshal(rows)
}
func matchConnection(r record, p map[string]string) bool {
	for _, filter := range []struct {
		param string
		keys  []string
	}{
		{"client", []string{"sourceHostname", "sourceIP", "source"}}, {"address", []string{"sourceIP", "source", "destinationIP", "destination"}},
		{"site", []string{"host", "destination"}}, {"network", []string{"network", "type"}}, {"rule", []string{"rule", "rulePayload"}}, {"chain", []string{"outbound", "chains"}},
	} {
		needle := strings.ToLower(p[filter.param])
		if needle == "" {
			continue
		}
		found := false
		for _, k := range filter.keys {
			s := r.str(k)
			if k == "chains" {
				s = strings.Join(r.chains(), " ")
			}
			if ip := net.ParseIP(needle); ip != nil {
				host := s
				if h, _, err := net.SplitHostPort(s); err == nil {
					host = h
				}
				found = ip.Equal(net.ParseIP(strings.Trim(host, "[]")))
			} else {
				found = strings.Contains(strings.ToLower(s), needle)
			}
			if found {
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
