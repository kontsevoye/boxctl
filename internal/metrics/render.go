package metrics

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/kontsevoye/boxctl/internal/web"
)

// Group samples by family so every TYPE line precedes all its samples.
type exposition map[string][]string

var escape = strings.NewReplacer("\\", "\\\\", "\n", "\\n", "\"", "\\\"")

func (e exposition) add(name string, v any, labels ...string) {
	var b strings.Builder
	b.WriteString("boxctl_" + name)
	if len(labels) > 0 {
		b.WriteByte('{')
		for i := 0; i+1 < len(labels); i += 2 {
			if i != 0 {
				b.WriteByte(',')
			}
			b.WriteString(labels[i] + "=\"")
			b.WriteString(escape.Replace(strings.ToValidUTF8(labels[i+1], "�")))
			b.WriteByte('"')
		}
		b.WriteByte('}')
	}
	b.WriteByte(' ')
	fmt.Fprintln(&b, v)
	e[name] = append(e[name], b.String())
}
func (e exposition) bytes() []byte {
	var b bytes.Buffer
	names := make([]string, 0, len(e))
	for n := range e {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		typ := "gauge"
		if strings.HasSuffix(n, "_total") {
			typ = "counter"
		}
		fmt.Fprintf(&b, "# TYPE boxctl_%s %s\n", n, typ)
		slices.Sort(e[n])
		for _, line := range e[n] {
			b.WriteString(line)
		}
	}
	return b.Bytes()
}
func flag(b bool) int {
	if b {
		return 1
	}
	return 0
}
func (c *collector) render(now time.Time, s web.StatusSnapshot, statusOK, groupsOK bool) []byte {
	e := exposition{}
	e.add("snapshot_timestamp_seconds", now.Unix())
	e.add("collection_success", flag(statusOK), "source", "status")
	e.add("collection_success", flag(groupsOK), "source", "groups")
	if statusOK {
		e.add("core_up", flag(s.Core.State == "running" || s.Core.State == "running-guarded"), "engine", s.Core.Name)
		e.add("core_uptime_seconds", s.CoreUptimeSeconds)
		e.add("uptime_seconds", s.BoxctlUptimeSeconds)
		if s.Resources != nil {
			for process, res := range map[string]*web.ProcessStats{"core": s.Resources.Core, "manager": s.Resources.Manager} {
				if res == nil {
					continue
				}
				e.add(process+"_memory_bytes", res.MemoryBytes)
				if res.CPUPercent != nil {
					e.add(process+"_cpu_percent", *res.CPUPercent)
				}
			}
		}
		if s.Traffic != nil {
			e.add("traffic_bytes_total", s.Traffic.UploadBytes, "direction", "upload")
			e.add("traffic_bytes_total", s.Traffic.DownloadBytes, "direction", "download")
			e.add("connections_active", s.Traffic.Connections)
		}
	}
	e.add("proxy_limit_reached", flag(c.truncated))
	if groupsOK {
		for name, g := range c.groups {
			if g.selected == "" {
				continue
			}
			e.add("group_selected", 1, "group", name, "proxy", g.selected)
			e.add("group_switches_total", g.switches, "group", name)
		}
	}
	if c.cfg.ProxyDetails {
		for n, p := range c.nodes {
			labels := []string{"provider", n.provider, "proxy", n.name}
			h := p.latest(c.cfg.Mode)
			fresh := !h.last.IsZero() && now.Sub(h.last) <= time.Duration(c.cfg.Interval)*time.Second+poll
			e.add("proxy_check_fresh", flag(fresh), labels...)
			if !h.last.IsZero() {
				e.add("proxy_last_check_timestamp_seconds", h.last.Unix(), labels...)
			}
			lastSuccess := h.success
			if c.cfg.Mode == "automatic" {
				for _, other := range []history{p.native, p.active} {
					if other.success.After(lastSuccess) {
						lastSuccess = other.success
					}
				}
			}
			if !lastSuccess.IsZero() {
				e.add("proxy_last_success_timestamp_seconds", lastSuccess.Unix(), labels...)
			}
			if fresh {
				e.add("proxy_up", flag(h.delay > 0), labels...)
				if h.delay > 0 {
					e.add("proxy_delay_seconds", float64(h.delay)/1000, labels...)
				}
			}
			// Active requests can also appear in core history. Export separate sources.
			for source, hist := range map[string]history{"core": p.native, "boxctl": p.active} {
				if source == "boxctl" && c.cfg.Mode == "native" {
					continue
				}
				e.add("proxy_checks_total", hist.good, append(labels, "source", source, "result", "success")...)
				e.add("proxy_checks_total", hist.bad, append(labels, "source", source, "result", "failure")...)
			}
		}
	}
	for k, v := range c.errors {
		e.add("dial_errors_total", v, "group", k.group, "reason", k.reason)
	}
	e.add("traffic_labels_dropped_total", c.dropped)
	for k, v := range c.traffic {
		labels := []string{"dimension", k.kind, "value", k.value, "client", k.client}
		e.add("observed_traffic_bytes_total", v.up, append(labels, "direction", "upload")...)
		e.add("observed_traffic_bytes_total", v.down, append(labels, "direction", "download")...)
	}
	return e.bytes()
}
