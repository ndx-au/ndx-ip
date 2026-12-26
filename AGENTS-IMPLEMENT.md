# AGENTS-IMPLEMENT.md — Implementing and Integrating `ndx-ip`

This guide is written for AI coding agents integrating `github.com/ndx-au/ndx-ip` into external Go services, sidecars, non-Go runtimes, or extending `ndx-ip` itself. For human tutorials and operational playbooks, see [docs/index.md](docs/index.md).

---

## 1. Quick Orientation & Hard Invariants

- **Module:** `github.com/ndx-au/ndx-ip` (Apache-2.0, public repository — **never** commit internal hostnames, private lab wiring, or secrets).
- **Toolchain:** Go `1.27.1+` (uses stdlib `crypto/mldsa`, `crypto/mlkem`, `crypto/ed25519`, and hybrid PQ TLS 1.3 `tls.X25519MLKEM768` / `tls.SecP384r1MLKEM1024`).
- **Build constraint:** Everything in `core/`, `overlay/`, `enrollment/`, `relay/`, `directory/`, `broker/`, and `cmd/*` MUST compile cleanly with `CGO_ENABLED=0` across `linux/{amd64,arm64}`, `openbsd/{amd64,arm64}`, `freebsd/{amd64,arm64}`, and `darwin/arm64`.
- **Broker peer-UID isolation & managed online lifecycle:** `broker/` uses pure-stdlib kernel peer-credential verification on Linux (`SO_PEERCRED`), OpenBSD (`SO_PEERCRED` via libc-safe `syscall.GetsockoptIPv6Mreq`), and FreeBSD (`LOCAL_PEERCRED` / `xucred`). Other platforms fall back to same-UID checks. `cmd/ndx-netd` online state requires `Streams []string` (breaking change: singular `Stream` removed), uses `snapshot.Supervisor` for multi-endpoint failover with 50s stall detection and monotonic generation floor (halting immediately on `ROLLBACK`, `REVOKED`, `EQUIVOCATION`, or `TRUST`), reloads TLS certificates atomically via `consensus.ReloadingTLS`, exposes `GET /broker/v1/diagnostics`, and supports `relay.HybridBind` (`RelayURL`, `RelayPin`, `RelaySeed`, `RelayGrantFile`, `RelayDirect`, `RelayPeers`) with proactive `RelayGrant` renewal and automatic handle refresh from `PeerView.Handles`. Cross-platform runtime and 18/18 test packages are verified on Linux (`amd64`), macOS (`arm64`), and OpenBSD 8.0 (`amd64`).
- **Import boundaries (`boundary_test.go`):**
  - `core/*` MUST NOT import `overlay/*`, `relay`, `directory/*`, `enrollment`, or `cmd/*`.
  - `overlay/*` MUST NOT import `relay`, `directory/*`, or `cmd/*`.
  - External imports are strictly allowlisted per package in `boundary_test.go`:
    - `github.com/fxamacker/cbor/v2` -> `core/wire` ONLY.
    - `golang.zx2c4.com/wireguard/*` -> `overlay/transport` ONLY (except `wireguard/conn` also allowed in `relay` / `cmd/ndx-relay`).
    - `github.com/coder/websocket` -> `relay` and `cmd/ndx-relay` ONLY.
    - `go.etcd.io/raft/v3`, `go.etcd.io/bbolt`, `github.com/miekg/dns`, `google.golang.org/protobuf/proto` -> `directory/*` and `cmd/ndx-ipd` ONLY.
  - `go.mod` MUST NEVER contain local filesystem `replace` directives (`TestNoLocalModuleReplacements`).
- **Identity sovereignty:** Never reuse an application's commercial license key, marketplace instance key (`inst_*` in NDX Sentinel), or TLS server key as an NDX-IP `ndi:` genesis identity key.

---

## 2. Architecture & Integration Decision Tree

Pick the integration seam that matches the target host and privilege model:

1. **Embedded Go process (`overlay/transport.Engine`):**
   - Best when the application is pure Go (`CGO_ENABLED=0`), needs zero public TCP admin ports, and can hold its own `WG` (32-byte X25519) + `TLS` (32-byte Ed25519) transport keys in a `0600` file.
   - Reference production integration: **NDX Sentinel** (`internal/mesh/`).
2. **Privilege-separated sidecar or non-Go runtime (`broker.Client` + `cmd/ndx-netd`):**
   - Best when the application runs in Python/Node/Rust/containers, or when an AI agent harness (e.g., Hermes Agent) must call authorized C1 read or C2 write services without touching `WG`/`TLS` private keys or getting a generic signing/dial oracle.
   - `ndx-netd` exposes `GET /broker/v1/identity`, `GET /broker/v1/diagnostics`, `GET /broker/v1/resolve`, `POST /broker/v1/verify`, and `POST /broker/v1/call` (authorized C1 `GET` reads and C2 `POST` writes with mandatory `OperationID` / `X-Ndx-Operation-Id`, optional clean `Path` up to 8 segments / 256 bytes, and JSON body <= 256 KiB over HTTP/2). Inbound listeners over the broker still require future upstream multiplexing.
3. **NAT-trapped / outbound-only peers (`relay.Client` + `relay.HybridBind`):**
   - Inject `*relay.HybridBind` into `transport.Config.Bind` so `overlay/transport` never imports `relay`.
   - Each peer gets a distinct synthetic IPv6 `AddrPort` in `relay.PeerPath` AND the identical `AddrPort` in `transport.Config.Endpoints`.
4. **Control-plane distribution mode:**
   - **Mode 0:** Offline `StaticBundle` (`enrollment.Network.Build(now)` -> `transport.Open(cfg, bundle)` -> live updates via `engine.ApplyBundle(next)`).
   - **Mode 1 / Mode 2:** Online `ndx-ipd` (`enrollment.Network.OnlineRecords(mode, gen, prev, tombs, now)` -> `snapshot.Follow` -> `engine.ApplyView(raw)`).

---

## 3. Go Implementation Patterns (Verified Signatures)

### Pattern A: Embedding a Custom HTTP/2 Service on `transport.Engine`

```go
// 1. Open engine with atomic Pin persistence.
engine, err := transport.Open(transport.Config{
    Device:    localDeviceID, // w.ID parsed from ndi:... via identity.ParseDeviceID
    WG:        wgPriv32,      // 32-byte X25519 private key
    TLS:       tlsSeed32,     // 32-byte Ed25519 seed (SPKI pinned in IPNodeRecord.TLS)
    Pin:       pin,           // enrollment.Pin loaded from rollback-resistant storage
    Persist:   atomicSavePin, // MUST persist before route activation!
    Endpoints: endpoints,     // map[w.ID]netip.AddrPort (direct UDP or HybridBind synthetic IPv6)
    Bind:      customBind,    // nil -> conn.NewDefaultBind(); or *relay.HybridBind; or transport.PipeBind
    Port:      listenPort,    // 0 for ephemeral UDP port
}, bundleBytes)
```

**Server-side listener with verified caller identity (`AcceptVerified` + `http2.Server`):**
- Always check `tls.ConnectionState` in addition to `Engine`'s built-in checks if you wrap `net.Conn` with `golang.org/x/net/http2.Server`:
  - `cs.Version == tls.VersionTLS13`
  - `cs.NegotiatedProtocol == "h2"`
  - `!cs.DidResume`
  - `cs.CurveID == tls.X25519MLKEM768 || cs.CurveID == tls.SecP384r1MLKEM1024`
- Use `ln, err := engine.Listen(ref)` followed by `conn, verified, err := ln.AcceptVerified()`.
- `verified` is a `service.VerifiedService` containing:
  - `verified.Peer.Device` (`w.ID` — format with `identity.DeviceID(verified.Peer.Device).String()` -> `ndi:...`)
  - `verified.Peer.Incarnation`, `verified.Peer.SPKI`, `verified.Peer.Address`
  - `verified.Capability`, `verified.Grant`, `verified.Network`, `verified.Generation`, `verified.Expires`
- **Critical:** `Engine` binds `verified.Capability` into the TLS SNI (`%x.%x.ndx.internal`) and verifies the exact peer SPKI. However, your HTTP handler MUST STILL enforce the expected HTTP method, path, JSON body schema, and application-level authorization!
- **Generic byte-transparent TCP streams (`DialStream` / `ListenStream`):** For non-HTTP TCP wire protocols (PostgreSQL, Valkey, NATS, etc.), use `engine.DialStream(ctx, ref)` and `engine.ListenStream(ref)` (`ref.Protocol == 6`). These negotiate ALPN `transport.StreamALPN` (`"ndx-stream-v1"`) with strict cross-ALPN isolation from `"h2"`, while enforcing the identical WireGuard, hybrid PQ TLS 1.3, capability SNI, and live revocation teardown guarantees. Use `enrollment.Network.AddServiceSpec` and `GrantServiceSpec` to issue custom non-`"read"` stream services (e.g., `name: "postgres"`, `port: 5432`, `actions: {"connect"}`, `class: 1`).

### Pattern B: Supporting Custom C2 Write Services (Beyond `enrollment.Network.AddService`)

`enrollment.Network.AddService` and `GrantService` are helper builders scoped to C1 read services (`Actions: ["read"]`, `Class: 1`). If your application needs C2 write services (for example, NDX Sentinel's `flow-invoke` or `event-publish`):
1. Issue a `wire.ServiceRecord` (kind `35`) with the write verb (e.g., `Actions: w.Verbs{"invoke"}`) and `Class: 2` on its own distinct port and token name (use hyphenated wire tokens such as `flow-invoke`; `wire.Token` rejects dots!).
2. Issue matching `SiteAuthorityCert` (kind `7`), `AuthorityLease` (kind `6`, `Rights: {36, 37}`), `ServiceGrant` (kind `36`), and `IPCapability` (kind `37`) whose `Scope.Actions` includes `"invoke"` and `Scope.Consequence >= 2`.
3. On the server side, verify BOTH the live `ServiceGrant` AND `IPCapability` in `engine.Snapshot()` for the active TLS session's `VerifiedService`, enforce idempotency (`operation_id` -> durable ledger), and map `verified.Peer.Device` + `verified.Capability` into a **narrowed** execution context (NEVER ambient operator/admin policy).

### Pattern C: Dialing a Remote Service with Local Name Resolution

```go
res := resolver.Resolver{
    Snapshot:      engine.Snapshot,
    Suffix:        "ndx.internal",
    DNSStaleGrace: 5 * time.Minute, // Draft DNS cap is 300s; use <0 to disable stale Discover.
}
// Use Lookup (fail-closed on expiry) for authorization; NEVER Discover!
ans, err := res.Lookup("worker.ops.ndx.internal", uint64(time.Now().Unix()))
if err != nil {
    return err // Expect STALE or DENIED
}
ref := service.ServiceRef{
    Provider: ans.Device,
    Name:     "inventory",
    Action:   "read",
    Protocol: 6,
    Port:     443,
    Class:    1,
}
conn, verified, err := engine.Dial(ctx, ref)
```

### Pattern D: Online Directory Streaming (`Mode 1` / `Mode 2`)

```go
// 1. Open engine from initial framed records returned by GET /v3/view or bootstrap:
engine, err := transport.OpenView(cfg, initialRecords)

// 2. Keep engine updated via snapshot.Supervisor across one or more /v3/stream origins:
tlsCfg, certs, err := consensus.ReloadingTLS(certPath, keyPath, caPool)
if err != nil { return err }
_ = certs // certs.NotAfterUnix() reports current leaf expiry; SPKI must stay unchanged on reload.
var protos http.Protocols
protos.SetHTTP2(true)
httpClient := &http.Client{
    Transport: &http.Transport{
        Protocols:       &protos,
        TLSClientConfig: tlsCfg,
    },
}
sup := &snapshot.Supervisor{
    Streams:           []string{"https://dir1.example:9443/v3/stream", "https://dir2.example:9443/v3/stream"},
    MinimumGeneration: pin.Generation,
    StallTimeout:      50 * time.Second, // Default 50s stall detection triggers failover.
}
err = sup.Run(ctx, httpClient, func(raw [][]byte) error {
    return engine.ApplyView(raw)
})
```
- **Multi-endpoint failover & terminal halts:** `snapshot.Supervisor` rotates across `Streams` with jittered backoff on disconnects or 50s stalls, enforces a monotonic `minimum_generation` floor, exposes `sup.Diagnostics() snapshot.Status`, and halts immediately without retry on terminal trust errors (`ROLLBACK`, `REVOKED`, `EQUIVOCATION`, `TRUST`, or certificate verification failure).
- **Atomic TLS certificate reload (`consensus.ReloadingTLS`):** Both `ndx-ipd` (server/voter) and `ndx-netd` (client) reload cert/key pairs atomically on new handshakes while preserving the provisioned SPKI. Invalid or partial rotations leave the current unexpired pair active.
- **Strict bootstrap validation & diagnostics (`ndx-ipd`):** `ndx-ipd` validates bootstrap roles and signing identity before opening durable storage, and exposes authenticated `GET /v3/diagnostics` for lifecycle metadata.
- **Same-generation renewal vs generation bump:** `ApplyView` keeps active connections alive ONLY when the signed object set and generation are unchanged (fresh `PeerView` renewal). Any generation advance immediately drops old streams before activating the new admission table.
- **Storage & WAL behavior (`ndx-ipd`):** `directory/state.Store` seals an authenticated `tip` record via HKDF-SHA256 on every commit for `O(1)` restarts while keeping full `archive` and `checkpoints` buckets; call `Store.VerifyArchive()` for full genesis-to-tip audits. In Mode 2, `directory/consensus.Node` safely compacts the Raft WAL in bbolt only behind the minimum matched index of all static voters (retaining >= 16 entries) so offline voters still catch up without remote snapshots.
- **Disconnect handling:** If `snapshot.Follow` returns an error, do NOT trust cached routes beyond `table.Expires()`. Reconnect with `minimum_generation` set to your persisted `Pin.Generation`.

### Pattern E: Outbound-Only NAT Traversal via `relay.HybridBind`

```go
rc, err := relay.NewClient(relay.ClientConfig{
    URL:   "wss://relay.example:8443/v1/relay", // Must be wss:// and exact path /v1/relay
    Pin:   relaySPKISHA256,                     // w.ID
    Key:   ed25519DeviceKey,                    // Single Ed25519 key (Algorithm == 1)
    Grant: fetchFreshSignedRelayGrant,          // Max lifetime 60s; called on every reconnect
})
if err != nil { return err }
if err := rc.Connect(ctx); err != nil { return err }

// Distinct synthetic IPv6 AddrPort per peer (bind identity ONLY, not overlay ULA or host route).
peerSynth := netip.MustParseAddrPort("[fd00::1001]:51820")
hb, err := relay.NewHybridBind(rc, conn.NewDefaultBind(), []relay.PeerPath{
    {Address: peerSynth, Handle: peerOpaqueHandle, Direct: "198.51.100.20:51820"},
})
// Pass hb to transport.Config.Bind and Endpoints: map[w.ID]netip.AddrPort{peerID: peerSynth}.
```
- **When `Direct` is empty (`""`) and `directBind == nil`:** `HybridBind` runs in pure relay-only mode (zero UDP sockets opened!).
- **Proactive `RelayGrant` renewal & handle continuity:** `relay.Client` automatically renews `RelayGrant` before expiry (preserving the 60-second maximum grant lifetime) by calling `ClientConfig.Grant`. On `ndx-relay`, a fresh authenticated connection for the same device and proof key retains its live session handle while rechecking peer permissions for queued traffic.
- **Handle updates:** When a peer reconnects to `ndx-relay` with a new handle, update via `hb.UpdateHandle(peerSynth, newHandle)` ONLY from an authenticated `PeerView` (`Handles` field).
- **Rotated device keys in `ndx-relay`:** Populate `relay.Enrollment.Rotations` (`[]relay.Rotation{Record, Incarnation, Binding}`) in `relay.Trust`; `Trust.Check` verifies the ordered rotation chain via `core/identity`, binds `IPNodeRecord.Incarnation` to the latest rotation, and rejects superseded pre-rotation keys.
- **Direct confirmation:** NEVER call `hb.ConfirmDirect(peerSynth)` upon receiving raw unauthenticated UDP datagrams. `HybridBind` automatically confirms direct progress when WireGuard sends a handshake response (type 2) or encrypted transport packet (type 4) over the adopted endpoint.

### Pattern F: Broker IPC (Go & Non-Go Clients via `ndx-netd`)

**Go client:**
```go
c := broker.NewClient("/run/ndx-netd/ip.sock")
defer c.Close()
// C1 read:
resp, err := c.Call(ctx, broker.Call{
    Name:        "provider.default.ndx.internal", // Or TargetDeviceID: "ndi:..."
    ServiceName: "inventory",
    Action:      "read",
    Consequence: 1,
})
// C2 write (requires signed C2 ServiceRecord + ServiceGrant + IPCapability):
writeResp, err := c.Call(ctx, broker.Call{
    Name:        "worker.ops.ndx.internal",
    ServiceName: "flow-invoke",
    Action:      "invoke",
    Consequence: 2,
    Method:      "POST",
    Path:        "/ops/v1/invocations",
    OperationID: "op-20261223-001",
    ContentType: "application/json",
    Body:        []byte(`{"name":"quote_summary"}`),
})
```
**Non-Go HTTP-over-Unix protocol (`/broker/v1/`):**
1. `GET http://broker/broker/v1/identity` -> read JSON `Summary` AND capture the `Ndx-Request-Id` response header.
2. Within 30 seconds, issue ONE `POST http://broker/broker/v1/call` (or `/broker/v1/verify`) with header `Ndx-Request-Id: <nonce>` and `Content-Type: application/json`.
3. Reuse of a nonce or missing header returns HTTP `403` (`REPLAY` or `DENIED`). Broker HTTP error statuses preserve the plain-text wire error code in the body: `403` (`DENIED`/`POLICY`/`REPLAY`/`REVOKED`/`TRUST`/`EQUIVOCATION`/`SCOPE`), `413` (`LIMIT`), `429` (concurrency `LIMIT`), `502` (upstream transport/timeout as `UNAVAILABLE`), and `503` (`STALE`/`UNAVAILABLE`).
4. C1 rules: `action: "read"`, `method: ""|"GET"`, empty `body`/`operation_id`/`content_type`. C2 rules: `method: "POST"`, non-read lowercase `action` token, `operation_id` matching `^[A-Za-z0-9._:-]{1,128}$` (forwarded as `X-Ndx-Operation-Id`), `body` <= 256 KiB (base64 in JSON), `content_type: ""|"application/json"`, optional `path` (`/` + 1..8 safe segments, <= 256 B).
5. `Response` JSON fields: `status` (int), `headers` (`map[string][]string`), `body` (base64 bytes). Max response body: `1 MiB`; max call timeout: `30s`; 3xx redirects are rejected.

---

## 4. Wire Error Handling Contract (`core/wire.Code`)

Check protocol errors with `errors.As(err, &wireErr)`:

| Code | Agent Implementation Rule |
|---|---|
| `EQUIVOCATION` | **HALT.** Persist `Pin.Quarantined = true` and `Pin.Conflicts` immediately. Never clear quarantine automatically; escalate to operator recovery. |
| `ROLLBACK` | **REJECT.** Keep existing `Pin.Generation` and `Pin.Checkpoint`. Never overwrite `pin.json` with a lower generation. |
| `REVOKED` | **TEAR DOWN.** Close all sessions for the revoked peer (or shut down the local overlay if the local device was revoked). |
| `STALE` | **FAIL CLOSED** for `Dial`, `Listen`, `AcceptVerified`, `Verify`, and `resolver.Lookup`. Only `resolver.Discover` and `directory/dns` may return TTL-0 positive answers inside `DNSStaleGrace`. |
| `POLICY` | **DROP.** Triggered by classical TLS fallback, algorithm downgrade, invalid endpoint, or missing dual signature on root/authority records. |
| `DENIED` / `SCOPE` | **REFUSE.** Never retry with elevated privileges or fall back to an unauthenticated HTTP/TCP transport. |
| `LIMIT` / `ENCODING` / `UNSUPPORTED` | **REJECT INPUT.** Do not parse partial CBOR or accept non-canonical maps/integers. |
| `REPLAY` | **REJECT.** Fetch a fresh `Ndx-Request-Id` (broker) or reject conflicting duplicate `operation_id` (application layer). |

---

## 5. Sandbox & Testing Playbook for Agents

When running inside restricted coding sandboxes that block loopback UDP/TCP or `AF_UNIX` binds (`EPERM`):
- **Use injectable transports for unit tests:**
  - `transport.PipeBind(r, w)` runs real `wireguard-go` + `gvisor/netstack` + real hybrid PQ TLS 1.3 + HTTP/2 over `os.Pipe()` without opening any host sockets!
  - `relay.ClientConfig.DialContext` and `relay.Server.Serve(pipeListener)` test full `ndx-relay.v1` + `HybridBind` without TCP sockets!
  - `broker.NewClientDialer(netPipeDialer)` tests full `/broker/v1/*` IPC without `AF_UNIX` binds!
- **Qualify on a socket-enabled host before marking work complete:** Always run real loopback UDP (`TestStaticDemo/udp`), real TCP relay (`TestRelayOverlayEndToEnd/tcp`), real Raft/DNS sockets, and real `AF_UNIX` `0600` + `SO_PEERCRED` (`TestSocket`) with **0 skips and 0 failures**.
- **Required negative-control tests for every integration:**
  1. Classical-only TLS 1.3 client (`CurvePreferences: []tls.CurveID{tls.X25519}`) MUST be rejected.
  2. Unauthorized third peer (enrolled in network, no grant) MUST fail admission and dial.
  3. Reverse initiation (provider dialing client without reciprocal grant) MUST fail with `DENIED`.
  4. Unexported/unlisted service or mismatched HTTP path MUST fail with `403` / `DENIED` / `SCOPE`.
  5. Live revocation (`ApplyBundle` or `ApplyView` at generation `N+1`) MUST terminate an active HTTP/2 stream and reject reconnects.
  6. Bundle replay (generation `N` after `N+1`) MUST fail with `ROLLBACK`.
  7. Conflicting `DeviceIncarnation` MUST set `Pin.Quarantined = true` and persist conflict evidence.
  8. Static binary build check: `CGO_ENABLED=0 go build` + `readelf -d` shows no dynamic section.

---

## 6. Anti-Patterns (Never Do These)

- **Never omit `transport.Config.Persist`** in long-lived services; losing `Pin.Generation` or `Pin.Quarantined` across restarts defeats rollback and clone protection.
- **Never fall back to direct HTTP or classical TLS** when the overlay or hybrid PQ handshake fails.
- **Never treat `broker.Client` as a generic signing or raw TCP proxy** — it intentionally refuses arbitrary dials and arbitrary payloads.
- **Never put dots in `wire.Token` service names** (use `health-read`, `flow-invoke`, etc.).
- **Never import `directory/` or `relay/` from `overlay/` or `core/`** — `TestPackageBoundaries` will fail CI.
- **Never store `enrollment.Network` or `state.json` on runtime nodes or in Git** — keep issuer seeds offline and distribute only public signed records + per-node transport secrets.
- **Never reuse `enrollment.Pin` from an untrusted bundle sender after bootstrap** — always keep the local monotonically updated pin.
