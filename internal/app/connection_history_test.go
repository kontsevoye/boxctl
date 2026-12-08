package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/kontsevoye/boxctl/internal/engine"
	"github.com/kontsevoye/boxctl/internal/state"
	"github.com/kontsevoye/boxctl/internal/web"
)

// Use the actual controller adapters and a local native /connections socket.
// Only process management and the contents of native frames are simulated.
type historyController struct {
	*coreBackendFake
	reader   engine.Control
	sessions chan chan engine.ConnectionsSnapshot
	requests atomic.Int32
}

func (b *historyController) Connections(ctx context.Context) (engine.ConnectionsSnapshot, error) {
	return b.reader.Connections(ctx)
}

func (b *historyController) StreamConnections(ctx context.Context, interval time.Duration) (<-chan engine.ConnectionsSnapshot, error) {
	return b.reader.StreamConnections(ctx, interval)
}

func newHistoryController(t *testing.T, name string) *historyController {
	t.Helper()
	b := &historyController{coreBackendFake: newCoreBackendFake(), sessions: make(chan chan engine.ConnectionsSnapshot, 8)}
	b.capabilities.Connections = true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.requests.Add(1)
		if r.URL.Path != "/connections" || r.URL.Query().Get("interval") != "1000" {
			t.Errorf("unexpected native request %s", r.URL)
			http.NotFound(w, r)
			return
		}
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = ws.CloseNow() }()
		ctx := ws.CloseRead(r.Context())
		samples := make(chan engine.ConnectionsSnapshot, 8)
		b.sessions <- samples
		for {
			select {
			case <-ctx.Done():
				return
			case sample, open := <-samples:
				if !open {
					return
				}
				if wsjson.Write(ctx, ws, sample) != nil {
					return
				}
			}
		}
	}))
	t.Cleanup(srv.Close)
	endpoint := engine.ControllerEndpoint{BaseURL: srv.URL}
	var err error
	if name == state.EngineMihomo {
		b.reader, err = engine.NewMihomoController(endpoint, srv.Client())
	} else {
		b.reader, err = engine.NewSingBoxController(endpoint, srv.Client())
	}
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (b *historyController) nextSession(t *testing.T) chan engine.ConnectionsSnapshot {
	t.Helper()
	select {
	case samples := <-b.sessions:
		return samples
	case <-time.After(3 * time.Second):
		t.Fatal("collector did not connect")
		return nil
	}
}

func waitForHistorySample(t *testing.T, o *connectionObserver, total int64) web.ConnectionStreamSnapshot {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		snapshot, err := o.snapshot(ctx)
		if err == nil && snapshot.UploadTotalBytes == total {
			return snapshot
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("collector did not publish sample with upload total %d", total)
	return web.ConnectionStreamSnapshot{}
}

func seedHistory(t *testing.T, b *historyController, host *EngineHost) {
	t.Helper()
	o, err := host.connectionObserver()
	if err != nil {
		t.Fatal(err)
	}
	samples := b.nextSession(t)
	samples <- engine.ConnectionsSnapshot{UploadTotal: 10, Connections: []engine.Connection{
		{ID: "match", Upload: 101, Metadata: engine.ConnectionMetadata{Host: "history.example", SourceIP: "192.0.2.1"}},
		{ID: "other-client", Metadata: engine.ConnectionMetadata{Host: "history.example", SourceIP: "192.0.2.2"}},
		{ID: "other-site", Metadata: engine.ConnectionMetadata{Host: "other.example", SourceIP: "192.0.2.1"}},
	}}
	samples <- engine.ConnectionsSnapshot{UploadTotal: 20}
	waitForHistorySample(t, o, 20)
}

func TestConnectionHistoryFirstSubscriberAfterClosure(t *testing.T) {
	for _, name := range []string{state.EngineMihomo, state.EngineSingBox} {
		t.Run(name, func(t *testing.T) {
			b := newHistoryController(t, name)
			host, err := NewEngineHost(map[string]CoreBackend{name: b}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer host.Close()
			if err := host.Start(t.Context(), engine.PreparedCore{Engine: name}); err != nil {
				t.Fatal(err)
			}
			service, err := NewCoreService(&Lifecycle{}, &corePreparerFake{}, host, CoreServiceOptions{})
			if err != nil {
				t.Fatal(err)
			}
			defer service.Close()
			seedHistory(t, b, host)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			for range 2 {
				sub, err := service.StreamConnections(ctx)
				if err != nil {
					t.Fatal(err)
				}
				select {
				case snap := <-sub:
					if len(snap.Active) != 0 || len(snap.Closed) != 3 || snap.Closed[0].ID != "match" || snap.Closed[0].ClosedAt == nil || snap.Closed[0].UploadBytes != 101 {
						t.Fatalf("first event = %+v", snap)
					}
				case <-ctx.Done():
					t.Fatal("first subscriber waited for another native sample")
				}
			}
			active, err := service.Connections(ctx)
			if err != nil || len(active) != 0 {
				t.Fatalf("active list = %v, %v", active, err)
			}
			profiles, err := state.NewProfileStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			status := StatusService{Host: host, Profiles: profiles, Lifecycle: &Lifecycle{snap: LifecycleSnapshot{State: LifecycleRunning}}}
			result, err := status.Status(ctx)
			if err != nil || result.Traffic == nil || result.Traffic.UploadBytes != 20 {
				t.Fatalf("cached status traffic = %v, %v", result.Traffic, err)
			}
			if b.requests.Load() != 1 {
				t.Fatalf("native requests = %d, want one shared stream", b.requests.Load())
			}
		})
	}
}

func TestConnectionHistoryRetiresGeneration(t *testing.T) {
	mihomo := newHistoryController(t, state.EngineMihomo)
	sing := newHistoryController(t, state.EngineSingBox)
	host, err := NewEngineHost(map[string]CoreBackend{state.EngineMihomo: mihomo, state.EngineSingBox: sing}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	prepared := engine.PreparedCore{Engine: state.EngineMihomo}
	if err := host.SetAdopted(prepared.Engine); err != nil {
		t.Fatal(err)
	}
	seedHistory(t, mihomo, host)
	for _, change := range []string{"reload", "switch", "close"} {
		old, err := host.connectionObserver()
		if err != nil {
			t.Fatal(err)
		}
		sub, err := old.subscribe(t.Context()) // leave an unread event in the queue
		if err != nil {
			t.Fatal(err)
		}
		b := mihomo
		switch change {
		case "reload":
			err = host.Reload(t.Context(), prepared)
		case "switch":
			if err := host.Stop(t.Context()); err != nil {
				t.Fatal(err)
			}
			if _, err := host.connectionObserver(); !errors.Is(err, engine.ErrNotRunning) {
				t.Fatalf("stopped observer error = %v", err)
			}
			b = sing
			err = host.Start(t.Context(), engine.PreparedCore{Engine: state.EngineSingBox})
		case "close":
			err = host.Close()
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, open := <-sub; open {
			t.Fatalf("%s left a retired generation's queued event", change)
		}
		if _, err := old.snapshot(t.Context()); !errors.Is(err, web.ErrUnavailable) {
			t.Fatalf("%s left old observer readable: %v", change, err)
		}
		if change == "close" {
			break
		}
		b.nextSession(t) <- engine.ConnectionsSnapshot{UploadTotal: 30, Connections: []engine.Connection{{ID: "match", Upload: 999}}}
		fresh, err := host.connectionObserver()
		if err != nil {
			t.Fatal(err)
		}
		first := waitForHistorySample(t, fresh, 30)
		if len(first.Closed) != 0 || len(first.Active) != 1 || first.Active[0].UploadRateBytes != 0 {
			t.Fatalf("%s mixed generations: %+v", change, first)
		}
	}
}

func TestConnectionHistoryEvictsOldestClosures(t *testing.T) {
	var previous web.ConnectionStreamSnapshot
	var counters map[string]connectionCounters
	observe := func(sample engine.ConnectionsSnapshot) {
		previous, counters = observeConnections(sample, previous, counters, nil)
	}
	burst := make([]engine.Connection, connectionHistoryLimit+10)
	for i := range burst {
		burst[i].ID = fmt.Sprint(i)
	}
	observe(engine.ConnectionsSnapshot{Connections: burst})
	observe(engine.ConnectionsSnapshot{Connections: []engine.Connection{{ID: "last"}}})
	if len(previous.Closed) != connectionHistoryLimit || previous.Closed[0].ID != "0" {
		t.Fatalf("unexpected retained burst of %d rows", len(previous.Closed))
	}
	retained := previous.Closed
	observe(engine.ConnectionsSnapshot{})
	if len(previous.Closed) != connectionHistoryLimit || previous.Closed[0].ID != "last" || previous.Closed[499].ID != "498" || retained[0].ID != "0" {
		t.Fatal("latest closure failed to evict the oldest retained row or mutated a published snapshot")
	}
}

func TestConnectionHistoryReconnectsWithinGeneration(t *testing.T) {
	b := newHistoryController(t, state.EngineSingBox)
	o := newConnectionObserver(t.Context(), b, nil)
	defer o.stop()
	first := b.nextSession(t)
	first <- engine.ConnectionsSnapshot{UploadTotal: 10, Connections: []engine.Connection{{ID: "survivor"}, {ID: "gone"}}}
	waitForHistorySample(t, o, 10)
	sub, err := o.subscribe(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	close(first)
	<-sub // may receive the queued sample before disconnection drains it
	select {
	case _, ok := <-sub:
		if ok {
			t.Fatal("failed read produced a snapshot")
		}
	case <-time.After(time.Second):
		t.Fatal("broken upstream left an open downstream stream")
	}
	if _, err := o.snapshot(t.Context()); !errors.Is(err, web.ErrUnavailable) {
		t.Fatalf("disconnected snapshot error = %v", err)
	}
	second := b.nextSession(t)
	second <- engine.ConnectionsSnapshot{UploadTotal: 20, Connections: []engine.Connection{{ID: "survivor"}}}
	waitForHistorySample(t, o, 20)
	reconnected, err := o.subscribe(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got := <-reconnected
	if len(got.Closed) != 1 || got.Closed[0].ID != "gone" {
		t.Fatalf("post-reconnect closures = %+v", got.Closed)
	}
}

func TestConnectionHistoryBoundsArchivedMetadata(t *testing.T) {
	label := strings.Repeat("x", maxClosedFieldBytes-1) + "界"
	chains := slices.Repeat([]string{label}, maxClosedChains+1)
	row := retainClosedConnection(web.Connection{Host: label, RulePayload: label, Chains: chains})
	if len(row.Chains) != maxClosedChains || row.Host != row.RulePayload || row.Host != row.Chains[0] || len(row.Host) != maxClosedFieldBytes-1 || !utf8.ValidString(row.Host) || chains[0] != label {
		t.Fatal("archived fields exceeded limits, split a code point or mutated active metadata")
	}
}

func TestConnectionHistoryBoundsSlowSubscribers(t *testing.T) {
	b := newHistoryController(t, state.EngineMihomo)
	o := newConnectionObserver(t.Context(), b, nil)
	defer o.stop()
	native := b.nextSession(t)
	native <- engine.ConnectionsSnapshot{UploadTotal: 1}
	waitForHistorySample(t, o, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var slow <-chan web.ConnectionStreamSnapshot
	for range connectionSubscriberLimit {
		var err error
		slow, err = o.subscribe(ctx)
		if err != nil {
			t.Fatal(err)
		}
	}
	var public *web.PublicError
	if _, err := o.subscribe(ctx); !errors.As(err, &public) || public.Status != http.StatusTooManyRequests {
		t.Fatalf("extra stream error = %v", err)
	}
	native <- engine.ConnectionsSnapshot{UploadTotal: 2}
	native <- engine.ConnectionsSnapshot{UploadTotal: 3}
	waitForHistorySample(t, o, 3)
	if sample := <-slow; sample.UploadTotalBytes != 3 {
		t.Fatalf("stalled stream retained sample %d", sample.UploadTotalBytes)
	}
	cancel()
	select {
	case _, ok := <-slow:
		if ok {
			t.Fatal("canceled stream still open")
		}
	case <-time.After(time.Second):
		t.Fatal("canceled subscriber remained registered")
	}
	replacement, err := o.subscribe(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if sample := <-replacement; sample.UploadTotalBytes != 3 || b.requests.Load() != 1 {
		t.Fatal("new subscriber failed to reuse current sample")
	}
}

func TestConnectionHistoryReloadRejectionAndPersistenceFailure(t *testing.T) {
	b := newHistoryController(t, state.EngineMihomo)
	b.capabilities.HotReload = true
	host, err := NewEngineHost(map[string]CoreBackend{state.EngineMihomo: b}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	prepared := engine.PreparedCore{Engine: state.EngineMihomo, SourceRevision: "before"}
	if err := host.Start(t.Context(), prepared); err != nil {
		t.Fatal(err)
	}
	lifecycle := &Lifecycle{snap: LifecycleSnapshot{State: LifecycleRunning, Prepared: prepared}}
	candidate := prepared
	candidate.SourceRevision = "after"
	service, err := NewCoreService(lifecycle, &corePreparerFake{prepared: candidate}, host, CoreServiceOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	seedHistory(t, b, host)
	before := host.RuntimeEpoch()
	b.reloadErr = errors.New("native controller rejected reload")
	if err := service.Reload(t.Context()); !errors.Is(err, b.reloadErr) {
		t.Fatalf("rejection error = %v", err)
	}
	if host.RuntimeEpoch() != before || lifecycle.Snapshot().Prepared.SourceRevision != "before" {
		t.Fatal("rejected reload changed the active generation")
	}
	old, err := service.StreamConnections(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if first := <-old; len(first.Closed) != 3 {
		t.Fatalf("rejection discarded history: %+v", first)
	}

	b.reloadErr = fmt.Errorf("save record: %w", engine.ErrReloadStateNotSaved)
	err = service.Reload(t.Context())
	var public *web.PublicError
	if !errors.Is(err, b.reloadErr) || !errors.As(err, &public) || public.Code != "reload_state_not_saved" {
		t.Fatalf("persistence error = %v", err)
	}
	snap := lifecycle.Snapshot()
	if host.RuntimeEpoch() != before+1 || snap.Prepared.SourceRevision != "after" || snap.LastError == "" {
		t.Fatalf("applied reload not reflected in generation %d, lifecycle %+v", host.RuntimeEpoch(), snap)
	}
	if _, ok := <-old; ok {
		t.Fatal("old subscription survived applied reload")
	}
	o, err := host.connectionObserver()
	if err != nil {
		t.Fatal(err)
	}
	samples := b.nextSession(t)
	samples <- engine.ConnectionsSnapshot{UploadTotal: 30, Connections: []engine.Connection{{ID: "match", Upload: 999}}}
	samples <- engine.ConnectionsSnapshot{UploadTotal: 40}
	waitForHistorySample(t, o, 40)
	recovered, err := service.StreamConnections(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if first := <-recovered; len(first.Closed) != 1 || first.Closed[0].ID != "match" || first.Closed[0].UploadBytes != 999 {
		t.Fatalf("first subscriber after applied reload received %+v", first)
	}
}
