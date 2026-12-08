# Connection history

The first `connections` event from authenticated `GET /api/v1/core/connections/stream` includes the current active rows and up to **500 recent observed closures**. The manager collects these for both Mihomo and sing-box while the core runs, including periods when the panel is closed. A UI, CLI or MCP client can filter this first event by site or client immediately. If the manager has just started observing, the first request waits for the first native sample.

## What a closure means

The manager opens one Clash-compatible WebSocket and requests a one-second sampling interval. When an ID present in one successful sample disappears from the next successful sample, its last observed row moves to `closed`. Its byte counts, routing information and source hostname come from its last active sample. Its rates are zero. The `closedAt` field is the capture time of the sample that first showed it missing.

Flows that open and close between samples can be missed. During a controller outage the panel stream closes and the collector retries after one second. A failed read contributes no closures. Within the same generation, the next successful sample resumes comparison against the previous successful sample. Detection time and final observed byte counts can therefore be less precise across a gap.

Newer closure samples appear first. Closures detected together retain their previous active-list order. At capacity, newer entries evict the oldest. Entries have no time-based expiry. Archived text fields keep up to 512 UTF-8 bytes each and the first 16 proxy-chain names. These limits apply only to archived rows.

## Ownership and memory

The engine host starts one collector when it starts or adopts the running core. A successful reload, restart or engine/profile switch starts a fresh observation generation. Retiring a generation cancels and joins its reader, closes its subscribers, and discards its active baseline and history. Reused native IDs start with zero rates. Restarting the manager also clears history, including when it adopts a surviving core. All history lives in RAM. A reload rejected by the core keeps the current history. If the core applies the reload and saving its process record fails, the manager reports the error and starts history for the applied generation.

The panel replaces its table with each complete server snapshot and clears it on disconnect. If an HTTP rejection closes the event stream permanently, the panel opens a new stream after one second. Repeated failures double the delay up to 30 seconds. Leaving the page cancels pending retries.

The authenticated active-connections endpoint and the status traffic totals read the same latest sample. Subscribers share immutable snapshots. Each of up to 64 simultaneous streams keeps one pending snapshot, which a newer sample can replace if the client falls behind. Additional stream requests receive HTTP 429. Memory use follows the current active set, the native reader's bounded frame (32 MiB), and the retained closure rows. The collector performs connection-name resolution once per sample using the manager's existing bounded resolver.
