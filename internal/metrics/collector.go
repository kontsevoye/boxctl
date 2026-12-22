package metrics

import (
	"context"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/kontsevoye/boxctl/internal/web"
	"golang.org/x/net/publicsuffix"
)

const poll = 15 * time.Second
const maxNodes = 1024

type node struct{ provider, name string }
type history struct {
	last, success time.Time
	delay         int64
	good, bad     uint64
}

func (h *history) record(t time.Time, ms int64) {
	if !t.After(h.last) {
		return
	}
	h.last = t
	h.delay = ms
	if ms > 0 {
		h.good++
		h.success = t
	} else {
		h.bad++
	}
}

type proxy struct {
	native, active history
	scheduled      time.Time
}

func (p *proxy) latest(mode string) history {
	if mode == "active" || (mode == "automatic" && p.active.last.After(p.native.last)) {
		return p.active
	}
	return p.native
}
func (p *proxy) due(c web.MetricsSettings, now time.Time) bool {
	interval := time.Duration(c.Interval) * time.Second
	return c.Mode != "native" && now.Sub(p.scheduled) >= interval-time.Second && (c.Mode == "active" || now.Sub(p.latest(c.Mode).last) >= interval)
}

type group struct {
	selected string
	switches uint64
}
type trafficKey struct{ kind, value, client string }
type bytesPair struct{ up, down int64 }
type failure struct{ group, reason string }
type collector struct {
	cfg       web.MetricsSettings
	nodes     map[node]*proxy
	groups    map[string]group
	errors    map[failure]uint64
	lastSeq   uint64
	traffic   map[trafficKey]bytesPair
	previous  map[string]bytesPair
	dropped   uint64
	truncated bool
}

func newCollector(cfg web.MetricsSettings) *collector {
	return &collector{cfg: cfg, nodes: map[node]*proxy{}, groups: map[string]group{}, errors: map[failure]uint64{}, traffic: map[trafficKey]bytesPair{}}
}

func (c *collector) observe(groups []web.ProxyGroup, now time.Time) []node {
	next := make(map[string]group)
	for _, g := range groups {
		old := c.groups[g.Name]
		if old.selected != "" && g.Selected != "" && old.selected != g.Selected {
			old.switches++
		}
		old.selected = g.Selected
		next[g.Name] = old
	}
	c.groups = next
	for k := range c.errors {
		if _, ok := next[k.group]; !ok && k.group != "other" {
			delete(c.errors, k)
		}
	}
	nodes := make(map[node]*proxy)
	var due []node
	c.truncated = false
	for _, g := range groups {
		for _, o := range g.Options {
			if _, nested := next[o.Name]; nested || o.Name == "" || o.Name == "DIRECT" || o.Name == "REJECT" {
				continue
			}
			switch strings.ToLower(o.Type) {
			case "direct", "reject", "rejectdrop", "pass", "compatible", "dns":
				continue
			}
			k := node{o.Provider, o.Name}
			if nodes[k] != nil {
				continue
			}
			if len(nodes) >= maxNodes {
				c.truncated = true
				continue
			}
			p := c.nodes[k]
			if p == nil {
				p = &proxy{}
			}
			nodes[k] = p
			for _, sample := range o.History {
				t, err := time.Parse(time.RFC3339Nano, sample.Time)
				if err == nil && !t.After(now.Add(time.Minute)) && sample.DelayMS >= 0 {
					p.native.record(t, sample.DelayMS)
				}
			}
			if p.due(c.cfg, now) {
				due = append(due, k)
			}
		}
	}
	c.nodes = nodes
	return due
}

func (c *collector) add(k trafficKey, b bytesPair) {
	v, exists := c.traffic[k]
	if !exists && len(c.traffic) >= c.cfg.Limit {
		c.dropped++
		return
	}
	c.traffic[k] = bytesPair{v.up + b.up, v.down + b.down}
}

func (c *collector) connections(rows []web.Connection) {
	next := make(map[string]bytesPair, len(rows))
	for _, r := range rows {
		if r.ID == "" {
			continue
		}
		b := bytesPair{r.UploadBytes, r.DownloadBytes}
		next[r.ID] = b
		old, known := c.previous[r.ID]
		if c.previous == nil {
			continue
		}
		if known {
			b.up -= old.up
			b.down -= old.down
		}
		if b.up < 0 || b.down < 0 || b == (bytesPair{}) {
			continue
		}
		if r.Rule != "" {
			c.add(trafficKey{kind: "rule", value: r.Rule}, b)
		}
		if r.Outbound != "" {
			c.add(trafficKey{kind: "outbound", value: r.Outbound}, b)
		}
		ip, err := netip.ParseAddr(r.SourceIP)
		if c.cfg.Clients && err == nil {
			c.add(trafficKey{kind: "client", client: ip.String()}, b)
		}
		if c.cfg.Domains == "off" || r.Host == "" || len(r.Host) > 253 {
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(r.Host, "."))
		if _, err := netip.ParseAddr(host); err == nil || strings.ContainsAny(host, "/@:?# ") {
			continue
		}
		if c.cfg.Domains == "registered" {
			name, err := publicsuffix.EffectiveTLDPlusOne(host)
			if err != nil {
				continue
			}
			host = name
		}
		c.add(trafficKey{kind: "domain", value: host}, b)
		if c.cfg.ClientDomains && ip.IsValid() {
			c.add(trafficKey{kind: "client_domain", value: host, client: ip.String()}, b)
		}
	}
	c.previous = next
}

var dialPattern = regexp.MustCompile(`\[(TCP|UDP)\] dial (.{1,256}?) \(match `)

func (c *collector) dialError(line string) {
	parts := dialPattern.FindStringSubmatch(line)
	if len(parts) == 0 || !strings.Contains(line, "error:") {
		return
	}
	name := parts[2]
	if _, ok := c.groups[name]; !ok {
		name = "other"
	}
	reason := "other"
	switch {
	case strings.Contains(line, "timeout") || strings.Contains(line, "deadline exceeded"):
		reason = "timeout"
	case strings.Contains(line, "resolve") || strings.Contains(line, "DNS"):
		reason = "dns"
	case strings.Contains(line, "refused"):
		reason = "refused"
	case strings.Contains(line, "no such device"):
		reason = "interface"
	case strings.Contains(line, "reset"):
		reason = "reset"
	}
	c.errors[failure{name, reason}]++
}

type probeResult struct {
	node node
	at   time.Time
	ms   int64
}

// Never overlap two sweeps. Bound concurrency and discard retired generations.
func (m *Service) probe(ctx context.Context, epoch uint64, c web.MetricsSettings, nodes []node, out chan<- probeResult) {
	defer close(out)
	var workers sync.WaitGroup
	queue := make(chan node, len(nodes))
	for _, n := range nodes {
		queue <- n
	}
	close(queue)
	for range min(4, len(nodes)) {
		workers.Go(func() {
			for n := range queue {
				if ctx.Err() != nil || m.epoch() != epoch {
					return
				}
				timeout := time.Duration(c.Timeout) * time.Second
				check, cancel := context.WithTimeout(ctx, timeout+time.Second)
				r, err := m.core.TestProxyDelay(check, n.name, n.provider, c.URL, timeout)
				cancel()
				delay := int64(0)
				if err == nil {
					delay = max(1, r.DelayMS)
				}
				select {
				case out <- probeResult{n, time.Now(), delay}:
				case <-ctx.Done():
					return
				}
			}
		})
	}
	workers.Wait()
}

func (m *Service) run(ctx context.Context, cfg web.MetricsSettings) {
	for ctx.Err() == nil {
		epoch := m.epoch()
		m.generation(ctx, cfg, epoch)
	}
}

func (m *Service) generation(parent context.Context, cfg web.MetricsSettings, epoch uint64) {
	ctx, cancel := context.WithCancel(parent)
	var probes chan probeResult
	var ready chan (<-chan web.ConnectionStreamSnapshot)
	defer func() {
		cancel()
		if ready != nil {
			<-ready
		}
		if probes != nil {
			for range probes {
			}
		}
	}()
	c := newCollector(cfg)
	if m.logs != nil {
		if last := m.logs.Snapshot(0, 1); len(last) > 0 {
			c.lastSeq = last[0].Sequence
		}
	}
	var stream <-chan web.ConnectionStreamSnapshot
	tick := time.NewTimer(0)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case stream = <-ready:
			ready = nil
		case sample, ok := <-stream:
			if !ok {
				stream = nil
				c.previous = nil
				continue
			}
			c.connections(sample.Active)
		case result, ok := <-probes:
			if !ok {
				probes = nil
				continue
			}
			if p := c.nodes[result.node]; p != nil {
				p.active.record(result.at, result.ms)

			}
		case <-tick.C:
			if m.epoch() != epoch {
				return
			}
			tick.Reset(poll)
			read, stop := context.WithTimeout(ctx, 10*time.Second)
			status, statusErr := m.status.Status(read)
			groups, err := m.core.ProxyGroups(read)
			stop()
			if m.epoch() != epoch || ctx.Err() != nil {
				return
			}
			now := time.Now()
			if err == nil {
				due := c.observe(groups, now)
				if probes == nil && len(due) > 0 {
					for _, n := range due {
						c.nodes[n].scheduled = now
					}
					probes = make(chan probeResult, 4)
					go m.probe(ctx, epoch, cfg, due, probes)
				}
			}
			if m.logs != nil {
				for _, e := range m.logs.Snapshot(c.lastSeq, 0) {
					c.lastSeq = e.Sequence
					if e.Level == "warn" || e.Level == "error" {
						c.dialError(e.Message)
					}
				}
			}
			data := c.render(now, status, statusErr == nil, err == nil)
			m.mu.Lock()
			if m.cfg.Revision == cfg.Revision && m.epoch() == epoch {
				m.body = data
				m.bodyEpoch = epoch
			}
			m.mu.Unlock()
			if stream == nil && ready == nil && status.RunningEngine != "" {
				// Wait for the shared observer without blocking collection or starting another reader.
				ready = make(chan (<-chan web.ConnectionStreamSnapshot), 1)
				go func(out chan<- (<-chan web.ConnectionStreamSnapshot)) {
					ch, _ := m.core.StreamConnections(ctx)
					out <- ch
				}(ready)
			}
		}
	}
}
