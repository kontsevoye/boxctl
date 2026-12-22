# Prometheus metrics in boxctl

Open **Settings → Panel → Prometheus**, enable export and save. Copy the
one-time token to the scraper. The exporter uses the existing management
listener. It needs no additional port, sidecar or UCI option. Export is off
by default and unavailable in management-only mode without a core service.

Use HTTPS to protect the bearer token. A panel cookie does not grant scrape
access. The optional comma-separated CIDR list checks the immediate TCP
peer, ignoring forwarded headers. Behind a reverse proxy, also restrict access
at the proxy. Leaving the list empty allows any peer with the token.

```yaml
scrape_configs:
  - job_name: boxctl
    scheme: https
    metrics_path: /metrics
    scrape_interval: 15s
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/boxctl.token
    static_configs:
      - targets: ["boxctl.lan:443"]
```

The example assumes a trusted HTTPS endpoint. `GET /metrics` returns Prometheus
text format 0.0.4. Disabled export returns 404, a denied peer 403, missing or
incorrect credentials 401, and a pending initial or replacement snapshot 503.
The handler only reads cached data. A scrape never calls the core or initiates
a delay test.

## Settings and lifetime

Authenticated `GET /api/v1/settings/metrics` returns the settings and numeric
revision. Send the complete document with that revision to `PUT` at the same
path using normal panel CSRF protection. Stale revisions return 409. The
corresponding CLI actions are `metrics.get` and `metrics.update`. Enabling
export or setting `rotateToken` to true returns a new token once in the
response. Rotation and disabling revoke the previous token. Only settings
and the SHA-256 token digest are written to `.boxctl/metrics.json` with
mode 0600. A save takes effect without restarting the proxy core.

The exporter samples status, groups and the log ring every 15 seconds. It
also consumes the existing shared connection observer. Counters live in RAM
and restart on settings save, core generation change or manager restart.
There is no on-router time-series database. A scraper must retain samples
for long-term graphs. Native counters initially include the available core
history. A small history ring, dropped log entries or changes between polls
can hide brief failures or switches.

| Mode | Background behavior |
| --- | --- |
| Native (default) | Read timestamped core history only. No extra probes. |
| Automatic | Ask the core to check nodes with absent or outdated history. |
| Active | Request a check for each eligible node on the configured schedule. |

The default freshness window or interval is 600 seconds (30–86400).
Automatic and Active use the core's delay API with one configurable HTTPS
target, default `https://www.gstatic.com/generate_204`, and a timeout of 5
seconds (1–15). Use a public target without credentials, fragments or query
parameters. Active requests can affect the core's own delay history and
selection. They measure reachability of that target, not all applications.
The collector considers up to 1024 distinct group member nodes, excluding
nested groups and direct, reject, DNS or pass-through adapters. Up to four
checks run concurrently. Sweeps do not overlap. Intervals are approximate
because scheduling follows the poll and large sweeps can take longer.

## Reading the series

- `boxctl_collection_success{source="groups"}` and
  `boxctl_collection_success{source="status"}` indicate successful reads.
  `time() - boxctl_snapshot_timestamp_seconds` gives snapshot age in seconds.
- `boxctl_core_up`, `boxctl_core_uptime_seconds`, `boxctl_uptime_seconds`,
  `boxctl_connections_active` and `boxctl_traffic_bytes_total` describe the
  running system. CPU and memory series are omitted when unavailable.
- `boxctl_group_selected{group="DIAFF-FAST"}` has the selected proxy label
  and value 1. `boxctl_group_switches_total` counts observed changes.
- `boxctl_proxy_check_fresh` is 0 for missing or stale results, with one poll
  of grace. Only fresh results emit `boxctl_proxy_up` (0 or 1). Successful
  results also emit `boxctl_proxy_delay_seconds`. Check
  `boxctl_proxy_last_check_timestamp_seconds` and
  `boxctl_proxy_last_success_timestamp_seconds` for actual measurement times.
- `boxctl_proxy_checks_total` separates success and failure by provider,
  proxy and source. Core samples are deduplicated by timestamp for each
  provider and proxy. The same check may appear under both `core` and
  `boxctl`. Select one source when calculating rates. Active mode uses the
  boxctl result for current health. Automatic uses the newer result.
  `boxctl_proxy_limit_reached` flags truncated inventories.
- `boxctl_dial_errors_total` counts recognizable Mihomo TCP/UDP dial errors
  by group and reason. A group name does not identify a failed node with
  certainty. Unsupported log formats yield no series.
- `boxctl_observed_traffic_bytes_total` counts positive byte deltas in
  observed flows. Filter by one dimension (`client`, `rule`, `outbound`,
  `domain` or `client_domain`) to avoid counting the same traffic twice.
  The first sample is a baseline. Short flows and final bytes between
  observations can be missed. Client IPs and per-proxy metrics default to
  enabled when export is on. Domain detail defaults to off. Registered
  domains use the public suffix list. Full hostnames and client/domain pairs
  can expose browsing activity to the scraper and its downstream users.
  The default cap is 512 traffic label combinations (1–4096), each with
  upload and download series. `boxctl_traffic_labels_dropped_total` counts
  skipped updates after that limit.
