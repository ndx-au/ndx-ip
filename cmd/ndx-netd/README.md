# ndx-netd

The broker gives one client UID access to the services of one enrolled device.
The broker keeps the WireGuard key and the TLS seed.
The client needs only the socket path.
The broker does not need the device identity seed.

## Prepare the daemon

1. Create a private directory for the daemon with mode `0700`.
2. Put the device state in a JSON file with mode `0600` in this directory.
3. Create a separate directory for the socket under a trusted path.
4. Give the daemon ownership of both directories.
5. Give the client search access to the socket directory only.
6. On Linux, OpenBSD, or FreeBSD, use a separate client UID for key isolation.

The daemon must have permission to assign the socket to the client UID.
The socket mode is `0600`.
Linux and OpenBSD verify `SO_PEERCRED` on each connection.
FreeBSD verifies `LOCAL_PEERCRED` on each connection.
Other systems support only the daemon UID and use file permissions.
Processes with the same UID can read the same private files.

## Device state

The enrollment system supplies these fields for one device in `--state`.
The daemon treats `--state` as immutable after startup and never rewrites private key material (`WG`, `TLS`, `RelaySeed`).
Instead, it atomically persists updated `enrollment.Pin` trust state to a sibling `pin.json` file (mode `0600`) in the same `0700` state directory before activation.
Legacy deployments without `pin.json` initialize from `Pin` inside `--state` and migrate automatically to `pin.json` on first persist.

| Field | Value |
| --- | --- |
| `DeviceID` | Canonical `ndi:` identifier |
| `WG` | Base64 encoding of the 32-byte WireGuard private key |
| `TLS` | Base64 encoding of the 32-byte Ed25519 transport seed |
| `Pin` | JSON representation of the independent `enrollment.Pin` |
| `Endpoints` | Map from peer `ndi:` identifiers to numeric UDP addresses with ports |
| `Port` | Local UDP port, or zero for automatic selection |
| `Streams` | Required nonempty array of HTTPS URLs for `/v3/stream` in Mode 1 or Mode 2 |
| `CA`, `Cert`, `Key` | Paths to the trusted CA, client certificate and private key in PEM format for the directory |
| `RelayURL`, `RelayPin`, `RelaySeed`, `RelayGrantFile`, `RelayDirect`, `RelayPeers` | Optional `ndx-relay` WSS and `HybridBind` fields for NAT traversal |

## Start the daemon

For Mode 0, supply the signed bundle.

```sh
ndx-netd --version
ndx-netd serve --socket /run/ndx/ip.sock --uid 1001 \
  --state /var/lib/ndx/device.json --bundle /var/lib/ndx/view.cbor
```

For Mode 1 or Mode 2, set `Pin.OnlineMode` to the enrolled mode.
Supply the directory fields in the state file.
Omit `--bundle`.

```sh
ndx-netd serve --socket /run/ndx/ip.sock --uid 1001 \
  --state /var/lib/ndx/device.json
```

The daemon waits for the first authenticated view and applies each update to the active engine.
On transient `/v3/stream` disconnects, the daemon reconnects with exponential backoff and its current `minimum_generation` floor while expired views fail closed.
On permanent trust, revocation, rollback, or quarantine errors, the daemon exits immediately.
When `RelayURL` is set, supply a fresh signed grant by atomically replacing
`RelayGrantFile` before two thirds of the current lifetime elapses. The daemon
rereads the file for renewal and refreshes peer handles from authenticated
`PeerView` updates. An unchanged file cannot extend authorization.

Online mode rotates through `Streams` on disconnect or 50 seconds without a
complete update. Keep the persisted pin across restarts. The local broker
exposes lifecycle metadata at `GET /broker/v1/diagnostics`.

## Call a service

Use `broker.NewClient(path)` in Go. Close the client after use.

```go
client := broker.NewClient("/run/ndx/ip.sock")
defer client.Close()
result, err := client.Call(ctx, broker.Call{
    Name: "provider.default.ndx.internal",
    ServiceName: "inventory", Action: "read", Consequence: 1,
})
```

Other clients can use HTTP over the Unix socket.
All paths start with `/broker/v1/`.

| Request | Result |
| --- | --- |
| `GET identity` | Public device identity, incarnation, generation and peer count |
| `GET resolve?name=provider.default.ndx.internal` | Device ID, services and discovery status |
| `POST verify` | Current decision for a JSON `service.ServiceRef` and optional base64 `evidence` |
| `POST call` | HTTP status, headers and base64 body |

Before each POST, get the `Ndx-Request-Id` header from a new identity response.
Send that header once within 30 seconds.
Use this JSON body for an inventory call.

```json
{"name":"provider.default.ndx.internal","service_name":"inventory","action":"read","consequence":1}
```

To use a device ID, replace `name` with `target_device_id`.
A stale discovery result cannot authorize a call.
The broker compares evidence with the exact signed grant or capability in the current view.
Each approved call uses HTTP/2 over hybrid TLS 1.3 and WireGuard.
C1 reads send `GET /<service_name>` or a validated clean path with an empty body.
C2 writes require `POST`, a non-read action, `operation_id` (`X-Ndx-Operation-Id`), an optional JSON body up to 256 KiB, and signed C2 authorization.
The broker rejects redirects as dial targets and never follows them.
It limits each response body to 1 MiB and each call to 30 seconds.
Policy, authorization, replay, and revocation failures return HTTP 403.
Size or nonce-capacity limits return HTTP 413 (`LIMIT`) and concurrency saturation returns HTTP 429 (`LIMIT`).
Upstream transport or timeout failures return HTTP 502 (`UNAVAILABLE`), and stale or unavailable views return HTTP 503 (`STALE` or `UNAVAILABLE`).
All error responses carry the plain-text wire error code in the body.

## Forward verified inbound requests

Ingress is opt-in. Use `--socket` alone for the outbound broker, `--ingress`
alone for inbound forwarding, or both for one shared engine. Keep the routing
file and target socket directory under trusted ownership. For example, save
the following JSON in `/etc/ndx/ingress.json`.

```json
{
  "services": [
    {"name":"inventory","action":"read","consequence":1,"port":443,"protocol":6,
     "target":"/run/app/inventory.sock","expected_target_uid":1002},
    {"name":"jobs","action":"invoke","consequence":2,"port":8443,"protocol":6,
     "target":"/run/app/jobs.sock","expected_target_uid":1002}
  ]
}
```

```sh
ndx-netd serve --state /var/lib/ndx/device.json --bundle /var/lib/ndx/view.cbor \
  --ingress /etc/ndx/ingress.json
```

Each entry selects one signed TCP service, action and consequence on a distinct
overlay port. A route without an admitted caller waits for a matching view.
The daemon checks each request against the current inbound grant. A fatal
directory error stops all listeners. The optional `expected_target_uid` checks
kernel credentials on every connected Unix socket before sending any bytes.
The receiving service must also authenticate the daemon UID.

### PNX1 wire contract

Use one Unix stream per request. Each direction sends the four ASCII bytes
`PNX1`, a big-endian unsigned 32-bit metadata length, UTF-8 JSON metadata,
a big-endian unsigned 64-bit body length and exactly that many raw bytes.
The metadata limit is 16 KiB in each direction. Reject duplicate, missing
or unknown fields, malformed UTF-8, nulls and trailing bytes.

The [fixture corpus](../../ingress/phc/testdata/frames.json) encodes each entire
frame in standard base64 under `frame_base64`, alongside its direction and
expected validity. The [metadata types](../../ingress/phc/codec.go) define
the exact case-sensitive keys. All fields are required except `operation_id`,
which must appear only on C2 and is mandatory there.

* `peer` carries a canonical device ID, four lowercase 64-digit hex identifiers,
  a canonical unsigned decimal string `generation` and numeric Unix seconds
  `expires_at`. The service fields match the configured route.
* `request` carries the method, a clean broker path, empty `query`, headers
  and the C2 operation ID from `X-Ndx-Operation-Id`. The top-level
  `remaining_ms` is the remaining request budget in milliseconds, up to 30000.
  C1 accepts GET with zero bytes. C2 accepts POST with up to 256 KiB.
  The target enforces application routes, payload validation and deduplication.
* Responses carry numeric `status` and `headers`, with up to 1 MiB of body.
  Redirects are rejected. Header keys are lowercase and values are arrays of
  strings. Requests allow `accept`, `content-type`, `if-none-match`, `if-match`
  and `x-request-id`. Responses allow `content-type`, `etag`, `cache-control`,
  `retry-after`, `x-request-id` and `x-ndx-operation-id`.

Start dispatch at the declared request length. The daemon keeps its write
half open and closes on cancellation. Watch for EOF or reset during dispatch
and abort work immediately. After one response the target must close its
write half so the daemon can rule out trailing data.
