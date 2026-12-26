---
title: "Broker isolation tutorial"
description: "Isolate WireGuard and TLS private keys in ndx-netd for privilege-separated Go services, containers, and non-Go runtimes."
type: Guide
tags: [ndx-ip, ndx-netd, broker, unix-socket, security, tutorial, hermes]
status: stable
---

<!-- ndx-ste-mode: description -->

# Broker isolation tutorial

This tutorial shows how to run `ndx-netd` as an out-of-process identity and transport broker so application processes never hold WireGuard or TLS private keys in memory.

## Use cases

Broker isolation fits three high-assurance scenarios:

- Privilege-separated containers or host users: the application runs as UID `1001` while `ndx-netd` runs under a separate daemon UID on Linux, OpenBSD, or FreeBSD.
- Non-Go runtimes (Python, Node.js, Rust, shell): applications make bounded service calls over HTTP on a local `AF_UNIX` socket without linking Go libraries.
- AI agent harnesses (such as Hermes Agent calling **NDX Sentinel**): the agent calls approved read or C2 write services without gaining a generic signing oracle or raw TCP dialer.

## Security boundary

`ndx-netd` enforces strict non-oracle guarantees:

- The broker keeps `WG` and `TLS` private keys in a `0600` state file inside a `0700` daemon-owned directory.
- The Unix domain socket uses mode `0600` owned by the client UID (`--uid`). On Linux systemd deployments, `ndx-netd.service` uses minimal `CAP_CHOWN` to `chown` the socket to `--uid` while keeping `ndx-ipd` and `ndx-relay` with empty capability sets (see [`deploy/README.md`](../deploy/README.md)).
- On Linux and OpenBSD, every connection undergoes `SO_PEERCRED` verification against `--uid`; FreeBSD and macOS (`darwin/arm64`) enforce `LOCAL_PEERCRED`.
- `broker.Server` maintains a bounded per-`(capability, generation)` HTTP/2 connection pool so distinct capabilities never share streams and revoked or rotated generations are evicted immediately.
- Every `POST` request requires a single-use `Ndx-Request-Id` nonce fetched from `GET /broker/v1/identity` within 30 seconds.
- `POST /broker/v1/call` refuses arbitrary URLs, blocks HTTP redirects, caps response bodies at 1 MiB, caps C2 JSON request bodies at 256 KiB, and caps call duration at 30 seconds.
- C1 reads allow `GET` with empty bodies only; C2 writes require `POST`, a non-read action token, a valid `OperationID` (`X-Ndx-Operation-Id`), and signed C2 capability and grant authorization.

## Step 1: Prepare directories and state file

<!-- ndx-ste-mode: procedure -->

1. Create separate daemon and socket directories with strict permissions:

```sh
sudo install -d -m 0700 -o ndx-netd -g ndx-netd /var/lib/ndx-netd
sudo install -d -m 0710 -o ndx-netd -g appuser /run/ndx-netd
```

2. Write the device state JSON to `/var/lib/ndx-netd/device.json` with mode `0600` owned by `ndx-netd`:

```json
{
  "DeviceID": "ndi:0123456789abcdef...",
  "WG": "<BASE64-32-BYTE-WG-PRIVATE-KEY>",
  "TLS": "<BASE64-32-BYTE-ED25519-TLS-SEED>",
  "Pin": {
    "OnlineMode": 0,
    "Generation": 1
  },
  "Endpoints": {
    "ndi:fedcba9876543210...": "198.51.100.20:51820"
  },
  "Port": 51820
}
```

3. Start `ndx-netd` for Mode 0 with a signed bundle:

```sh
./bin/ndx-netd serve \
  --socket /run/ndx-netd/ip.sock \
  --uid 1001 \
  --state /var/lib/ndx-netd/device.json \
  --bundle /var/lib/ndx-netd/bundle-1.ndx
```

4. For Mode 1 or Mode 2, add `Streams` (a nonempty array of HTTPS `/v3/stream` URLs), `CA`, `Cert`, and `Key` fields to `device.json` and omit `--bundle`:

```sh
./bin/ndx-netd serve \
  --socket /run/ndx-netd/ip.sock \
  --uid 1001 \
  --state /var/lib/ndx-netd/device.json
```

<!-- ndx-ste-mode: description -->

`ndx-netd` treats `device.json` as immutable after startup (never rewriting `WG`, `TLS`, or `RelaySeed` private keys) and atomically persists updated `enrollment.Pin` trust state to sibling `pin.json` (`0600`) in the same `0700` state directory before activating a new view. Legacy deployments without `pin.json` initialize from `Pin` in `device.json` and migrate automatically on first persist.
Online mode uses `snapshot.Supervisor` to rotate across `Streams` on disconnect or after 50 seconds without a complete update, enforcing the persisted `minimum_generation` floor while expired views fail closed.
Note: `Streams` replaces the removed singular `Stream` field.
On permanent trust, revocation, rollback, or quarantine failures, `ndx-netd` stops immediately.
Directory client TLS certificates reload atomically on new handshakes while preserving the provisioned SPKI.
Optional `RelayURL`, `RelayPin`, `RelaySeed`, `RelayGrantFile`, `RelayDirect`, and `RelayPeers` fields enable `ndx-relay` `HybridBind` traversal with proactive `RelayGrant` renewal (within the 60-second limit), session handle continuity, and automatic handle updates from authenticated `PeerView` streams.
Optional CLI flags on `ndx-netd serve`:

- `--ingress FILE`: enables optional `PNX1` authenticated HTTP ingress routing.
- `--metrics-listen ADDR`: exposes optional loopback-only Prometheus `0.0.4` `/metrics` (disabled by default; metrics are always available on the authenticated Unix socket at `GET /broker/v1/metrics`).
- `--log-format <text|json>` and `--log-level <debug|info|warn|error>`: configure structured `log/slog` output.

## Step 2: Call services from Go with broker.Client

The client process imports `github.com/ndx-au/ndx-ip/broker` and needs only the socket path.
`broker.Client` handles `Ndx-Request-Id` nonce acquisition automatically.

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/ndx-au/ndx-ip/broker"
)

func main() {
	client := broker.NewClient("/run/ndx-netd/ip.sock")
	defer client.Close()

	ctx := context.Background()
	summary, err := client.Summary(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("identity=%s generation=%d peers=%d\n", summary.DeviceID, summary.Generation, summary.Peers)

	res, err := client.Call(ctx, broker.Call{
		Name:        "sensor.east.ndx.internal",
		ServiceName: "inventory",
		Action:      "read",
		Consequence: 1,
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("status=%d body=%s\n", res.Status, string(res.Body))
}
```

Use `TargetDeviceID` instead of `Name` when you want to dial by canonical `ndi:` ID without DNS lookup.

For an authorized C2 write service (such as invoking an exported **NDX Sentinel** flow), supply `Method: "POST"`, `Action`, `Consequence: 2`, `OperationID`, optional clean `Path` (1 to 8 safe segments, maximum 256 bytes), and a JSON `Body` up to 256 KiB:

```go
writeRes, err := client.Call(ctx, broker.Call{
	Name:        "worker.ops.ndx.internal",
	ServiceName: "flow-invoke",
	Action:      "invoke",
	Consequence: 2,
	Method:      "POST",
	Path:        "/ops/v1/invocations",
	OperationID: "op-20261223-001",
	ContentType: "application/json",
	Body:        []byte(`{"name":"quote_summary","operation_id":"op-20261223-001"}`),
})
```

A C1 read grant cannot authorize a C2 `POST` call and returns HTTP `403`.

## Step 3: Call services from Python, TypeScript, or shell over HTTP-on-Unix

Zero-dependency thin client SDKs for Python (`sdk/python/ndx_broker`) and TypeScript (`sdk/typescript`) implement `/broker/v1/*` nonce acquisition, client-side C1/C2 request validation, 2 MiB framing caps, error mapping, and `PNX1` header verification against the pinned `broker/testdata/protocol.json` and `ingress/phc/testdata/frames.json` test vectors.

```python
from ndx_broker import BrokerClient, Call

client = BrokerClient("/run/ndx-netd/ip.sock")
me = client.identity()
resp = client.call(
    Call(
        name="sensor.east.ndx.internal",
        service_name="inventory",
        action="read",
        consequence=1,
        method="GET",
        path="/inventory",
    )
)
print(me.generation, resp.status, resp.body.decode())
```

See [`sdk/python/README.md`](../sdk/python/README.md) and [`sdk/typescript/README.md`](../sdk/typescript/README.md) for installation and full API usage.

Shell scripts and other runtimes can also talk directly to `/broker/v1/*` over the Unix socket:

<!-- ndx-ste-mode: procedure -->

1. Fetch the public identity summary and capture the `Ndx-Request-Id` header:

```sh
NONCE=$(curl -sS -D - --unix-socket /run/ndx-netd/ip.sock \
  http://broker/broker/v1/identity -o /dev/null | \
  awk -F': ' 'tolower($1)=="ndx-request-id"{gsub("\r",""); print $2}')
```

2. Send one bounded service read with that nonce within 30 seconds:

```sh
curl -sS --unix-socket /run/ndx-netd/ip.sock \
  -H "Content-Type: application/json" \
  -H "Ndx-Request-Id: $NONCE" \
  -d '{"name":"sensor.east.ndx.internal","service_name":"inventory","action":"read","consequence":1}' \
  http://broker/broker/v1/call
```

<!-- ndx-ste-mode: description -->

The JSON response contains `status`, `headers`, and base64-encoded `body`.
Every error response carries the plain-text protocol error code in the response body with a differentiated HTTP status: `403` for policy, authorization, replay, or revocation rejections (`DENIED`, `POLICY`, `REPLAY`, `REVOKED`, `TRUST`, `EQUIVOCATION`, `SCOPE`), `413` for size or nonce-capacity limits (`LIMIT`), `429` for concurrency-slot saturation (`LIMIT`), `502` for upstream transport or timeout failures (`UNAVAILABLE`), and `503` for stale or unavailable overlay state (`STALE`, `UNAVAILABLE`).

## Broker endpoints summary

| Method and path | Purpose |
|---|---|
| `GET /broker/v1/identity` | Returns public `ndi:` ID, incarnation, generation, peer count, and a fresh `Ndx-Request-Id` header |
| `GET /broker/v1/diagnostics` | Returns local lifecycle metadata for directory stream failover, generation, and relay renewal |
| `GET /broker/v1/metrics` | Returns Prometheus `0.0.4` telemetry (`ndx_netd_generation`, `ndx_netd_stale`, `ndx_netd_peers`, `ndx_netd_broker_requests_total`) |
| `GET /broker/v1/resolve?name=<fqdn>` | Resolves a viewer-scoped name and returns services and stale status |
| `POST /broker/v1/verify` | Tests a `service.ServiceRef` (and optional base64 signed evidence) against the live view |
| `POST /broker/v1/call` | Executes one authorized C1 read or C2 write over hybrid TLS 1.3 and WireGuard |
