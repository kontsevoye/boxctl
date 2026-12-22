# Remote logs in boxctl

Open **Settings → Panel → OpenTelemetry**. Enter the full OTLP/HTTP logs
URL, for example `https://otel.lan/v1/logs`, select a minimum severity and
enable delivery. If the receiver requires bearer authentication, enter the
token without the Bearer prefix. Use a dedicated token, separate from the
Prometheus scrape token. Save applies immediately without restarting the core.

The exporter is off by default. The manager writes one redacted JSON record
per line to stdout and keeps its local journal regardless of export status.
Remote delivery reads new entries from that journal. **Include core logs**
also forwards the panel's sanitized core stream, including captured stdout
and stderr. These records can still contain domains, client IPs, proxy names
and traffic destinations. Limit access to the receiver and its storage.

## Receiver

Use an [OTLP/HTTP JSON](https://opentelemetry.io/docs/specs/otlp/) receiver.
For Grafana Alloy, the following example assumes a local HTTPS reverse proxy
that authenticates the sender and an existing Loki writer named local.

```alloy
otelcol.receiver.otlp "boxctl" {
  http {
    endpoint = "127.0.0.1:4318"
  }
  output {
    logs = [otelcol.exporter.loki.boxctl.input]
  }
}

otelcol.exporter.loki "boxctl" {
  forward_to = [loki.write.local.receiver]
}
```

Forward POST /v1/logs to the receiver. The router must trust the TLS chain.
No redirects are followed. Plain HTTP is accepted only on a literal loopback
IP without a token. URL credentials, query strings and fragments are rejected.
A successful receiver returns HTTP 200 with an OTLP JSON response such as
`{}`. Use **Refresh status** to see delivery counters and the latest error.
Success means receiver acceptance. Check Loki separately for downstream errors.
With the Alloy configuration above, query `{job="boxctl"}` in Grafana Explore
or `{job="boxctl", level=~"WARN|ERROR"}` to focus on warnings and errors.

Records carry `service.name=boxctl`, timestamp, severity, message,
`boxctl.source` (manager or core), optional `boxctl.component` and sanitized
fields in the JSON string `boxctl.fields`. Messages are truncated after
4096 bytes and fields exceeding 4096 encoded bytes are omitted. The manager
produces INFO and above. DEBUG can include existing core debug records.

## Delivery and configuration

Each second a background worker reads up to 32 entries per source per batch
and drains further batches while behind. Each HTTP attempt has a four-second
timeout. Transport errors and HTTP 429/502/503/504 get one retry after one
second. A lost acknowledgement can cause duplicates. Partial rejection
counts towards drops without replaying the accepted records. There is no
disk spool. Failed batches and entries overwritten before filtering count
as dropped. Restart or reconfiguration discards pending entries and resets
counters. Previously retained logs are never replayed to a new destination.

Authenticated GET and PUT use `/api/v1/settings/otel`. CLI actions are
`otel.get` and `otel.update`. PUT takes the complete configuration and the
revision from GET. Stale updates return 409. Example request body:

```json
{
  "revision": 0,
  "enabled": true,
  "endpoint": "https://otel.lan/v1/logs",
  "minLevel": "info",
  "includeCore": false
}
```

An omitted or empty `token` keeps the stored token for the same endpoint.
Changing the endpoint requires a replacement token or explicit
`clearToken: true` if a token is stored. Disabling keeps the settings.
Responses expose only `hasToken`, never the secret. The manager stores the
configuration including the credential in its private state file
`otel.json` (0600). Backup export excludes it and restore preserves the
local file. A malformed file disables export with `invalid_config` status.
