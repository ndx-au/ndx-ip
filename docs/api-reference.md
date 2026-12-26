---
title: "API and CLI reference"
description: "Reference for ndx-ip Go packages, protocol wire kinds, error codes, trust pins, and CLI commands."
type: Reference
tags: [ndx-ip, reference, api, cli, wire-format, error-codes]
status: stable
---

<!-- ndx-ste-mode: description -->

# API and CLI reference

This reference documents the public Go packages, CBOR wire record kinds, deterministic error codes, and CLI executables in `github.com/ndx-au/ndx-ip`.

## Package layout and boundaries

`boundary_test.go` enforces strict compile-time import rules across the repository:

| Package | Role | Approved external dependencies |
|---|---|---|
| `core/wire` | Canonical CBOR framing, types, and `Error` codes | `github.com/fxamacker/cbor/v2` |
| `core/crypto` | Ed25519, Go stdlib `crypto/mldsa`, dual policy, 2-of-3 Shamir recovery | Standard library only |
| `core/identity` | 256-bit `ndi:` genesis identity and key rotation chains | Standard library only |
| `core/authority` | Root zone keys, site certificates, and authority leases | Standard library only |
| `core/capability` | Capability attenuation and resource scope evaluation | Standard library only |
| `core/revocation` | Monotonic checkpoints, tombstones, and sequence floors | Standard library only |
| `enrollment` | Offline `Network` issuer, `Pin` state, Mode 0 bundles, Mode 1/2 zones | Standard library only |
| `overlay/address` | Deterministic RFC 4193 IPv6 ULA `/48` and `/128` allocation | Standard library only |
| `overlay/admission` | Immutable viewer-scoped peer and service admission tables | Standard library only |
| `overlay/resolver` | Local `<node>.<site>.ndx.internal` `Lookup` and `Discover` | Standard library only |
| `overlay/service` | `Overlay`, `Listener`, `ServiceRef`, `PeerIdentity`, `VerifiedService` | Standard library only |
| `overlay/transport` | Pure-Go `Engine`, packet filter, live peer/flow diffing, `PQ_STRICT` (`PQPSKProvider` / `RosenpassFileProvider`), mandatory hybrid PQ TLS 1.3 | `golang.zx2c4.com/wireguard` (`gvisor/netstack`) |
| `relay` | Encrypted WSS `Server` (pre-compiled `Trust`, `DrainAndWait`), `Client` (proactive grant renewal), and dynamic `HybridBind` | `github.com/coder/websocket`, `wireguard/conn` |
| `directory/*` | `bbolt` archive (`O(1)` compacted cold sync), `etcd/raft` Mode 2 (`ConfChange` voter replacement), `snapshot.Supervisor`, `/v3/*`, `miekg/dns` | `etcd/raft/v3`, `bbolt`, `miekg/dns`, `protobuf` |
| `broker` | `AF_UNIX` `0600` (`SO_PEERCRED` / `LOCAL_PEERCRED`), bounded per-`(capability, generation)` HTTP/2 pool, `/broker/v1/*` | Standard library only |
| `ingress/phc` | Authenticated `PNX1` binary-framed HTTP ingress codec and verification | Standard library only |
| `internal/telemetry` | Pure-stdlib `log/slog` configuration and Prometheus `0.0.4` metrics renderer | Standard library only |
| `internal/tlsreload` | Atomic SPKI-pinned PEM certificate hot reloader shared across daemons | Standard library only |
| `sdk/python`, `sdk/typescript` | Zero-dependency thin `/broker/v1/` and `PNX1` client SDKs verified against pinned protocol vectors | Zero third-party runtime deps |

`core/*` packages never import `overlay/*`, `relay`, `directory/*`, `enrollment`, or `cmd/*`.
`overlay/*` packages never import `relay`, `directory/*`, or `cmd/*`.

## Wire record kinds

Core records use kinds `1` through `11`.
IP profile records use kinds `32` through `44`.

| Kind | Go struct | Purpose |
|---|---|---|
| `1` | `GenesisIdentityDoc` | Permanent 256-bit `ndi:` device identity genesis |
| `2` | `KeyRotation` | Epoch-based device key rotation |
| `3` | `DeviceIncarnation` | Binds one active instance nonce to a transport binding |
| `4` | `RootZoneKey` | Customer root Ed25519 + ML-DSA-87 trust anchor |
| `5` | `SiteOpKey` | Site operator signing key for one subnet |
| `6` | `AuthorityLease` | Time-bounded delegation of issuing rights |
| `7` | `SiteAuthorityCert` | Root-signed site certificate and scope ceiling |
| `8` | `RecoveryRecord` | Root recovery evidence record |
| `9` | `Capability` | Base capability delegation |
| `10` | `RevocationTombstone` | Permanent signed withdrawal of an object or device |
| `11` | `AuthorityCheckpoint` | Monotonic root-signed generation, floors, and denied IDs |
| `32` | `NetworkManifest` | Network ID, ULA prefix, sites, mode, directory keys, relays |
| `33` | `IPNodeRecord` | Binds device incarnation, label, IPv6 ULA, and TLS SPKI |
| `34` | `TransportKeyBinding` | Binds WireGuard X25519 public key and overlay IPv6 address |
| `35` | `ServiceRecord` | Declares a node's service name, protocol, port, verbs, and class |
| `36` | `ServiceGrant` | Site-signed authorization granting a client access to one service |
| `37` | `IPCapability` | Attenuated capability referencing a `ServiceGrant` and `ServiceRecord` |
| `38` | `EndpointHint` | Optional outer UDP IP and port hint |
| `39` | `RelayGrant` | Short-lived (<= 60s) authorization to connect to a pinned `ndx-relay` |
| `40` | `PeerView` | Viewer-scoped live object list, routes, and relay handles |
| `41` | `ZoneDelta` | Linked differential update between generations |
| `42` | `ZoneCheckpoint` | Signed directory snapshot anchor |
| `43` | `StaticBundle` | Root-signed Mode 0 offline bundle manifest |
| `44` | `RelayProof` | Device proof binding relay challenge, grant ID, and TLS exporter |

## Deterministic error codes (`core/wire.Code`)

Every protocol failure returns `*wire.Error` with one of 15 canonical codes:

| Code | Meaning | Required caller action |
|---|---|---|
| `LIMIT` | Wire size, record count, or depth limit exceeded | Reject input and log framing failure |
| `ENCODING` | Non-canonical CBOR or malformed binary structure | Reject input fail-closed |
| `UNSUPPORTED` | Unknown version, suite, or record kind | Reject input fail-closed |
| `POLICY` | Algorithm policy downgrade, classical TLS, or invalid endpoint | Drop connection immediately |
| `SIGNATURE` | Cryptographic signature mismatch or missing dual signature | Reject record fail-closed |
| `TRUST` | Unknown trust anchor, root mismatch, or key binding error | Reject and retain existing trust pin |
| `DENIED` | Missing grant, reverse initiation, or unauthorized peer/service | Refuse dial or close stream |
| `EQUIVOCATION` | Conflicting device incarnation detected | Persist `Pin.Quarantined = true` and alert operators |
| `ROLLBACK` | Lower generation, missing checkpoint link, or dropped tombstone | Reject update and retain current floor |
| `REVOKED` | Local device or target object appears in `Denied` or tombstones | Close active streams and halt access |
| `STALE` | Record or view outside validity window (`Start <= now < End`) | Refuse authorization; allow `Discover` only inside grace |
| `SCOPE` | Requested action, resource, consequence, or locality exceeds ceiling | Reject operation fail-closed |
| `REPLAY` | Reused nonce or conflicting duplicate operation | Reject request fail-closed |
| `COLLISION` | Duplicate site label, subnet, node label, service, port, or TLS pin | Reject provisioning change |
| `UNAVAILABLE` | Inactive overlay, missing snapshot, or closed engine | Retry after engine activation |

## Core Go interfaces (`overlay/service`)

```go
type ServiceRef struct {
	Provider     w.ID
	Name, Action w.Token
	Port         w.Port
	Protocol     w.Protocol
	Class        w.Class
}

type Overlay interface {
	Identity() (PeerIdentity, error)
	Verify(ServiceRef) (VerifiedService, error)
	Dial(context.Context, ServiceRef) (net.Conn, VerifiedService, error)
	Listen(ServiceRef) (Listener, error)
	Close() error
}
```

Both `*transport.Engine` (embedded mode) and `*broker.Client` (out-of-process broker mode) satisfy `service.Overlay`.
For raw byte-transparent TCP protocols (such as PostgreSQL via `ndx-pg`), `*transport.Engine` also exposes `DialStream` and `ListenStream` using ALPN `transport.StreamALPN` (`ndx-stream-v1`) with strict isolation from HTTP/2 (`h2`).
`*transport.Engine` additionally exposes `SetEndpoints` for live endpoint updates and supports `wire.ProfilePQStrict` (`Profile == 2`) through `transport.PQPSKProvider` and the pure-Go `transport.RosenpassFileProvider`.

## CLI command summary

| Binary | Primary commands and flags |
|---|---|
| `ndxctl` | `--version`, `[-dir PATH] init [--recovery]`, `site create <label> <subnet>`, `enroll <site> <node>`, `grant <client> <provider>`, `bundle build`, `bundle verify <file>`, `recover <share1> <share2>`, `demo [--pipes]` |
| `ndx-ipd` | `--version`, `serve --mode <1\|2> --data-dir PATH --listen ADDR [--dns-listen ADDR] --tls-cert FILE --tls-key FILE --bootstrap FILE [--raft-id N --raft-peers LIST] [--raft-join] [--log-format text\|json] [--log-level LEVEL]` (`GET /v3/view`, `GET /v3/stream`, `GET /v3/diagnostics`, `GET /v3/metrics`, `POST /v3/records`, `POST /v3/rollback`, `POST /v3/mappings`, `POST /v3/admins`, `POST /v3/voters`) |
| `ndx-relay` | `--version`, `serve --listen ADDR --tls-cert FILE --tls-key FILE --pin HEX --network HEX --trust FILE [--max-connections N] [--diagnostics-spki HEX] [--diagnostics-ca FILE] [--log-format text\|json] [--log-level LEVEL]` (`WSS /v1/relay`, `GET /diagnostics`, `GET /metrics`, `SIGHUP` trust reload, `SIGTERM` graceful drain) |
| `ndx-netd` | `--version`, `serve --socket PATH --uid N --state FILE [--bundle FILE] [--ingress FILE] [--metrics-listen ADDR] [--log-format text\|json] [--log-level LEVEL]` (`/broker/v1/{identity,diagnostics,metrics,resolve,verify,call}`) |
