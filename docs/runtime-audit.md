# OpenWrt runtime audit and DNS readiness

Boxctl’s DNS readiness check issued an A query for a fresh name under `.invalid`. In fake-IP mode, a core can allocate a synthetic IPv4 address for that query. The check now sends a TXT question and validates the transaction ID, question name, type, class and response. DNS name matching accepts differences in letter case.

## Field evidence

Read-only inspection covered OpenWrt system and kernel logs, process state, and retained current and rotated engine output. The transient symptom had cleared and earlier diagnostics had passed. The retained system log contained resolution warnings for probe-shaped names and a connection timeout. The available records showed no crash, respawn or out-of-memory kill. Log rotation limited coverage, and the retained files supplied no address-allocation history spanning the symptom. Its cause remains unknown.

## Isolated reproduction

In a loopback-only container, a client resolved a synthetic clock name and kept its numeric address across a Mihomo restart. The fixture then issued an A query shaped like the old readiness check and sent an inert UDP datagram to the saved address on port 123. A reject rule kept the datagram inside the fixture. The log label depended on the core’s mapping at the time of the datagram.

| Fixture condition | Observed outcome |
| --- | --- |
| Fake-IP persistence disabled | Mihomo reused the old address for the probe name and labeled the UDP flow with that name. |
| Fake-IP persistence enabled | The clock name retained its address and its label on the UDP flow. |
| `.invalid` excluded from fake-IP allocation | The filtered name had no IPv4 answer. A control name still received a fake address. |
| TXT readiness check with Mihomo and sing-box | Each core forwarded TXT to the fixture resolver. Boxctl accepted the observed NXDOMAIN response. After the resolver switched to SERVFAIL, it received a second TXT query and Boxctl rejected the observed SERVFAIL response. Control A queries on either side of the successful probe received consecutive fake addresses. |

These results establish the probe’s allocation side effect and one way a stale address can acquire a different log label. The field evidence does not establish that this sequence caused the reported symptom. A successful readiness exchange shows that the configured endpoint returned a matching DNS response. A resolver can answer the reserved suffix locally. Boxctl checks process state and the core controller separately.

## Verification

The fixture waits up to five seconds for Mihomo's SOCKS listener and a matching DNS TXT response before issuing the first A query. A regression test keeps SOCKS available while DNS is silent, then supplies a valid DNS response and verifies that startup can proceed. The real-core suite passed twenty consecutive runs on each of two Linux ARM64 engine pairs. The repository test target and Go vet also passed.

Run the [real-core fixture](../tests/integration/dnsreadiness/readiness_test.go) from the repository root with a local Linux ARM64 Alpine image. Set `MIHOMO_BIN` and `SING_BOX_BIN` to absolute paths to compatible Linux ARM64 executables. Use the musl sing-box build for Alpine.

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -c -o dnsreadiness.test ./tests/integration/dnsreadiness
docker run --rm --pull=never --platform linux/arm64 --network none --read-only --tmpfs /tmp \
  -e BOXCTL_DNS_FIXTURE=1 -v "$MIHOMO_BIN:/mihomo:ro" -v "$SING_BOX_BIN:/sing-box:ro" \
  -v "$PWD/dnsreadiness.test:/tests:ro" alpine:latest /tests -test.v -test.count=5 -test.timeout=90s
```

The [unit tests](../internal/engine/dns_probe_test.go) cover matching NOERROR and NXDOMAIN responses, mixed-case names, mismatched questions and transactions, malformed replies, non-DNS data, silence and SERVFAIL.
