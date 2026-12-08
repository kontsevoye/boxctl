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
)

type record map[string]json.RawMessage

func (r record) str(key string) string { var s string; _ = json.Unmarshal(r[key], &s); return s }
func matcher(pattern string) func(string) bool {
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
			raw, _ := json.Marshal(r)
			if passes && match(string(raw)) {
				out = append(out, r)
			}
		}
		return json.Marshal(out)
	case "connections.reset-router", "config.validate", "profiles.validate", "diagnostics.doctor", "diagnostics.firewall":
		var r struct {
			Status string
			Valid  bool
			OK     *bool
			Checks []struct{ OK bool }
		}
		if err := json.Unmarshal(data, &r); err != nil {
			return nil, err
		}
		switch id {
		case "connections.reset-router":
			if r.Status != "complete" {
				return data, fmt.Errorf("router connection reset status %q", r.Status)
			}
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
		if wantGroups {
			raw, _ := json.Marshal(g)
			if (p["type"] == "" || p["type"] == g.str("type")) && match(string(raw)) {
				out = append(out, g)
			}
			continue
		}
		var options []record
		if raw := g["options"]; len(raw) > 0 {
			if err := json.Unmarshal(raw, &options); err != nil {
				return nil, err
			}
		}
		for _, o := range options {
			if (p["name"] != "" && o.str("name") != p["name"]) || (p["provider"] != "" && o.str("provider") != p["provider"]) || (p["type"] != "" && o.str("type") != p["type"]) {
				continue
			}
			o["group"] = g["name"]
			o["selected"], _ = json.Marshal(o.str("name") == g.str("selected"))
			raw, _ := json.Marshal(o)
			if match(string(raw)) {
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
			raw, _ := json.Marshal(r)
			if match(string(raw)) {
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
	slices.SortFunc(rows, func(a, b record) int {
		var n int
		if numeric {
			av, _ := strconv.ParseInt(string(a[field]), 10, 64)
			bv, _ := strconv.ParseInt(string(b[field]), 10, 64)
			n = cmp.Compare(av, bv)
		} else {
			n = strings.Compare(string(a[field]), string(b[field]))
		}
		if order == "desc" {
			n = -n
		}
		if n == 0 {
			n = strings.Compare(a.str("id"), b.str("id"))
		}
		return n
	})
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
				s = string(r[k])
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
