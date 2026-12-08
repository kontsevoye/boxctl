package app

import (
	"context"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/kontsevoye/boxctl/internal/engine"
	"github.com/kontsevoye/boxctl/internal/web"
)

const (
	connectionSampleInterval  = time.Second
	connectionHistoryLimit    = 500
	connectionSubscriberLimit = 64
	maxClosedFieldBytes       = 512
	maxClosedChains           = 16
)

// One observer owns the native reader, its diff baseline and all subscriptions
// for one EngineHost epoch. Published snapshots and their slices are immutable.
type connectionObserver struct {
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	ready  chan struct{} // first sample or first failed read

	mu        sync.Mutex
	latest    web.ConnectionStreamSnapshot
	available bool
	subs      map[chan web.ConnectionStreamSnapshot]func() bool
}

func newConnectionObserver(parent context.Context, backend CoreBackend, names ConnectionNameResolver) *connectionObserver {
	ctx, cancel := context.WithCancel(parent)
	o := &connectionObserver{
		ctx: ctx, cancel: cancel, done: make(chan struct{}), ready: make(chan struct{}),
		subs: make(map[chan web.ConnectionStreamSnapshot]func() bool),
	}
	go o.collect(backend, names)
	return o
}

func (o *connectionObserver) stop() {
	o.cancel()
	<-o.done
}

func (o *connectionObserver) collect(backend CoreBackend, names ConnectionNameResolver) {
	defer close(o.done)
	defer o.disconnect()
	var previous web.ConnectionStreamSnapshot
	var counters map[string]connectionCounters
	for o.ctx.Err() == nil {
		stream, err := backend.StreamConnections(o.ctx, connectionSampleInterval)
		if err == nil && stream != nil {
			// Both native drivers close this channel when the context is
			// canceled. Joining the reader keeps generations from overlapping.
			for sample := range stream {
				if o.ctx.Err() != nil {
					continue
				}
				sourceNames := resolveConnectionNames(o.ctx, names, sample)
				previous, counters = observeConnections(sample, previous, counters, sourceNames)
				o.publish(previous)
			}
		}
		o.disconnect()
		select {
		case <-o.ctx.Done():
			return
		case <-time.After(connectionSampleInterval):
		}
	}
}

// A failed read is never an empty sample. Preserve the last successful baseline
// privately for reconnection, while removing unavailable data from the API.
func (o *connectionObserver) disconnect() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.available = false
	o.latest = web.ConnectionStreamSnapshot{}
	o.signalReadyLocked()
	for sub := range o.subs {
		o.removeLocked(sub)
	}
}

func (o *connectionObserver) signalReadyLocked() {
	select {
	case <-o.ready:
	default:
		close(o.ready)
	}
}

func (o *connectionObserver) publish(sample web.ConnectionStreamSnapshot) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.latest = sample
	o.available = true
	o.signalReadyLocked()
	for sub := range o.subs {
		// Each event is a complete snapshot. A stalled client only needs the
		// most recent one and must never block upstream collection.
		select {
		case <-sub:
		default:
		}
		sub <- sample
	}
}

func (o *connectionObserver) waitReady(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-o.ctx.Done():
		return web.ErrUnavailable
	case <-o.ready:
		return ctx.Err()
	}
}

func (o *connectionObserver) snapshot(ctx context.Context) (web.ConnectionStreamSnapshot, error) {
	if err := o.waitReady(ctx); err != nil {
		return web.ConnectionStreamSnapshot{}, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.available || o.ctx.Err() != nil {
		return web.ConnectionStreamSnapshot{}, web.ErrUnavailable
	}
	return o.latest, nil
}

func (o *connectionObserver) traffic() *web.TrafficStats {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.available || o.ctx.Err() != nil {
		return nil
	}
	return &web.TrafficStats{
		UploadBytes: o.latest.UploadTotalBytes, DownloadBytes: o.latest.DownloadTotalBytes, Connections: len(o.latest.Active),
	}
}

func (o *connectionObserver) subscribe(ctx context.Context) (<-chan web.ConnectionStreamSnapshot, error) {
	if err := o.waitReady(ctx); err != nil {
		return nil, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.available || o.ctx.Err() != nil {
		return nil, web.ErrUnavailable
	}
	if len(o.subs) >= connectionSubscriberLimit {
		return nil, &web.PublicError{Status: 429, Code: "connection_stream_limit", Message: "Too many connection streams"}
	}
	sub := make(chan web.ConnectionStreamSnapshot, 1)
	sub <- o.latest
	o.subs[sub] = context.AfterFunc(ctx, func() {
		o.mu.Lock()
		defer o.mu.Unlock()
		o.removeLocked(sub)
	})
	return sub, nil
}

func (o *connectionObserver) removeLocked(sub chan web.ConnectionStreamSnapshot) {
	if stop, ok := o.subs[sub]; ok {
		stop()
		delete(o.subs, sub)
		select {
		case <-sub:
		default:
		}
		close(sub)
	}
}

func observeConnections(sample engine.ConnectionsSnapshot, previous web.ConnectionStreamSnapshot, counters map[string]connectionCounters, names map[string]string) (web.ConnectionStreamSnapshot, map[string]connectionCounters) {
	at := sample.CapturedAt.UTC()
	if at.IsZero() {
		at = time.Now().UTC()
	}
	active := webConnections(sample, counters, at.Sub(previous.CapturedAt), names)
	current := snapshotCounters(sample)
	closed := previous.Closed
	var additions []web.Connection
	for _, row := range previous.Active {
		if _, ok := current[row.ID]; ok {
			continue
		}
		if additions == nil {
			additions = make([]web.Connection, 0, min(connectionHistoryLimit, len(previous.Active)+len(closed)))
		}
		row.ClosedAt = &at
		row.UploadRateBytes = 0
		row.DownloadRateBytes = 0
		additions = append(additions, retainClosedConnection(row))
		if len(additions) == connectionHistoryLimit {
			break
		}
	}
	if len(additions) > 0 {
		closed = append(additions, closed[:min(len(closed), connectionHistoryLimit-len(additions))]...)
	}
	return web.ConnectionStreamSnapshot{
		Active: active, Closed: closed, CapturedAt: at,
		DownloadTotalBytes: sample.DownloadTotal, UploadTotalBytes: sample.UploadTotal, MemoryBytes: sample.Memory,
	}, current
}

// Limit the metadata that survives the native sample. In particular, slicing a
// long controller string or chain without copying would pin its entire backing
// allocation until eviction. Active rows continue to carry the native fields.
func retainClosedConnection(row web.Connection) web.Connection {
	for _, field := range []*string{
		&row.ID, &row.Network, &row.Type, &row.Source, &row.SourceHostname, &row.Destination, &row.Host,
		&row.Rule, &row.RulePayload, &row.Outbound, &row.DNSMode, &row.SourceIP, &row.SourcePort,
		&row.DestinationIP, &row.DestinationPort,
	} {
		*field = closedField(*field)
	}
	chains := row.Chains[:min(len(row.Chains), maxClosedChains)]
	row.Chains = make([]string, len(chains))
	for i, chain := range chains {
		row.Chains[i] = closedField(chain)
	}
	return row
}

func closedField(value string) string {
	if len(value) <= maxClosedFieldBytes {
		return value
	}
	end := maxClosedFieldBytes
	for end > 0 && !utf8.RuneStart(value[end]) {
		end--
	}
	return strings.Clone(value[:end])
}
