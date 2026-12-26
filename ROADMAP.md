# ndx-ip Roadmap

Plan revision: 2026-12-25 (updated from 2026-12-23 baseline per [overhaul audit](docs/overhaul-audit.md)). Product intent: [README.md](README.md). Workflow: [AGENTS.md](AGENTS.md). Session history: [.progress/README.md](.progress/README.md).

## Scope and Exclusions

- **In scope:** Standalone Apache-2.0 Go reference implementation of the **NDX-IP `v3.0-draft`** sovereign IPv6 overlay, capability-gated WireGuard networking SDK, encrypted WSS relay (`ndx-relay`), Mode 0/1/2 directory & `*.ndx.internal` DNS server (`ndx-ipd`), CLI (`ndxctl`), out-of-process identity/transport broker & `PNX1` HTTP/2 ingress (`ndx-netd`), production operability/hardening, `PQ_STRICT` WireGuard PSK transport, and thin `/broker/v1/` client SDKs.
- **Out of scope:** Proprietary application orchestration, commercial licensing/DRM, custom post-quantum key-exchange inventions, and LoRa/RF radio protocols.

## Plan Changelog & Rationale

- **2026-12-25 (Overhaul update — [docs/overhaul-audit.md](docs/overhaul-audit.md)):** Preserved all original Milestone (`M0`–`M4`) and Phase (`P00`–`P08`) IDs and historical scope. Recorded completion status for `P00`–`P07` (including Wave 1 managed online lifecycle and opt-in `PNX1` ingress landed in `.progress/general/G000008` and `G000009`). Refined `P08` to evaluate adopting an established pure-Go PQ-PSK provider (`cunicu.li/go-rosenpass` or standardized FIPS 203 ML-KEM WireGuard PSK) behind an internal boundary-checked interface. Added Milestones `M5`–`M7` (`P09`–`P13`) to remediate every Blocker, Major, and Minor audit finding before production Mode 1/2 and `ndx-relay` scale-out.

## Milestones

### M0 — Repository Bootstrap & Dependency Guardrails (Implemented via `M000.001`)

Establish the Go module (`github.com/ndx-au/ndx-ip`), package layout, `CGO_ENABLED=0` static build check, import-boundary guard, and GitHub Actions CI on `ubuntu-latest`.

- **Phases:** P00
- **Release criterion:** Static `CGO_ENABLED=0` build, `go test ./...`, `gofmt -l`, and package-boundary tests pass locally and in CI.

### M1 — Core Verification Engine & Mode 0 CLI (`ndxctl`) (Implemented via `M001.001`, `F000001`)

Implement canonical CBOR encoding/decoding, 256-bit genesis identity, algorithm-agile Ed25519 + ML-DSA-87 dual-signature verification, capability attenuation, monotonic revocation evaluation, pinned conformance vector verification, and `ndxctl` Mode 0 signed bundle + 2-of-3 recovery tooling.

- **Phases:** P01, P02
- **Depends on:** M0
- **Release criterion:** 100% pass rate on pinned `v3.0-draft` positive and negative conformance vectors; `ndxctl` generates verified Mode 0 bundles and round-trips 2-of-3 encrypted root recovery.

### M2 — Embedded IPv6 Overlay & Mode 0 Proving Demo (Implemented via `M002.001`–`002`, `G000005`)

Implement `overlay/` (`wireguard-go` + `gvisor/netstack` RFC 4193 IPv6 ULA, capability-gated peer admission, stateful default-deny L4 service policy, mandatory hybrid PQ TLS 1.3 `X25519MLKEM768` / `SecP384r1MLKEM1024`, local resolver) and qualify the Mode 0 proving demo.

- **Phases:** P03, P04
- **Depends on:** M1
- **Release criterion:** Two unprivileged static `CGO_ENABLED=0` Linux processes communicate over embedded IPv6 WireGuard + hybrid TLS in Mode 0 with zero public ports, unauthorized peers rejected, classical TLS fallback rejected, and revoked peers terminated.

### M3 — Encrypted WSS Relay & Mode 1/2 Directory (`ndx-relay`, `ndx-ipd`) (Implemented via `M003.001`–`004`, `G000003`, `G000006`, `G000009`)

Implement `relay/` (`ndx-relay.v1` WSS + `HybridBind` distinct relay endpoints) and `directory/` (Mode 1 single-node `ndx-ipd` + Mode 2 `etcd/raft` HA + `bbolt` + `miekg/dns` `*.ndx.internal` + scoped `PeerView` + streaming `ZoneDelta`).

- **Phases:** P05, P06
- **Depends on:** M2
- **Release criterion:** Outbound-only peers communicate via `ndx-relay` without exposing listeners; Mode 1 and 3-node Mode 2 clusters enforce monotonic revocation, forward-only rollbacks, `serve-stale` DNS vs fail-closed auth, and warm/cold resolver parity.

### M4 — High-Assurance Broker (`ndx-netd`) & Strict PQ Transport Qualification (`P07` implemented via `M004.001`–`002`, `G000008`–`009`; `P08` open)

Implement the separate-UID out-of-process `ndx-netd` identity/transport broker (plus opt-in `PNX1` HTTP/2 ingress and optional host TUN/split-DNS proxy) and qualify an established pure-Go WireGuard PQ-PSK provider for `PQ_STRICT` mode.

- **Phases:** P07, P08
- **Depends on:** M3 (recommended: complete M5 before closing P08)
- **Release criterion:** Broker-isolated client authenticates services without access to identity/WireGuard private keys or unrestricted signing/dialing; `PQ_STRICT` blocks application traffic until verified PQ-PSK session activation.

### M5 — Online Security & Concurrency Hardening (Audit Theme A)

Eliminate all Blocker and high-risk Major security, crash, and concurrency defects identified in [docs/overhaul-audit.md](docs/overhaul-audit.md) across online pin enforcement, relay framing/locking, Raft read barriers, overlay accept paths, daemon secret hygiene, and race/fuzz CI coverage.

- **Phases:** P09, P10
- **Depends on:** M4 (P07)
- **Release criterion:** Online equivocation and local-device revocation immediately tear down sessions and persist quarantine/revocation pins; `relay.Client` rejects malformed control frames without panicking; `relay.Server` validates sessions in `O(1)` outside global ML-DSA-87 verification; Raft `Barrier()` never drops premature `ReadStates`; `AcceptVerified` is immune to single-peer handshake stalling; `cmd/ndx-relay` tests and Linux `go test -race` pass in CI.

### M6 — Day-2 Production Operability & Scale (Audit Theme B)

Remove structural scaling cliffs and restart-only operational limits in Mode 1/2 directories, relays, and long-lived overlay daemons so fleets operate continuously across thousands of generations, dynamic peer enrollment, and credential rotation.

- **Phases:** P11, P12
- **Depends on:** M5
- **Release criterion:** Cold sync succeeds in `O(1)` past 5,000+ generations via protocol-aligned compacted authority checkpoints; `ndx-ipd` derives viewers dynamically and updates relay handles without restart; `ndx-relay` hot-reloads TLS certificates and `relay.Trust` and drains cleanly; `Engine` updates peer endpoints and diffs WireGuard peers without dropping unrelated healthy streams.

### M7 — Release Engineering, Observability & Multi-Language Broker SDKs (Audit Theme D)

Ship production operational tooling, structured telemetry, reproducible tagged static releases, external multi-host/separate-UID qualification, and thin non-Go `/broker/v1/` clients validated against pinned protocol fixtures.

- **Phases:** P13
- **Depends on:** M6, M4 (P08)
- **Release criterion:** Tagged static releases (`v0.1.0`+) publish reproducible checksums across all 7 targets with `-ldflags` stamped versions; all daemons emit structured `log/slog` logs and Prometheus metrics; external qualification passes across separate UIDs, multi-host NAT, and native BSD/macOS; thin broker clients pass `broker/testdata/protocol.json`.

## Phases

### P00 — Bootstrap Go module, CI, and boundary checks

- **Milestone and entry conditions** — M0. No predecessor gate.
- **Outcome and scope** — Create `go.mod`, directory skeleton (`core/`, `overlay/`, `directory/`, `relay/`, `enrollment/`, `cmd/{ndx-ipd,ndx-relay,ndx-netd,ndxctl}`, `conformance/`), static build/test GitHub workflow on `ubuntu-latest`, and an automated package-boundary test ensuring `core/` and `overlay/` never import `directory/` or `cmd/`.
- **Exit gates** — `CGO_ENABLED=0 go build ./...`, `go test ./...`, and boundary checks pass with zero warnings.
- **Known-bad control** — A temporary test fixture importing `directory/` from `overlay/` must fail the package-boundary check.

### P01 — Core wire codec, identity, authority, and PQ-agile signatures

- **Milestone and entry conditions** — M1. P00 complete and pinned `NDX-Protocol-docs` `v3.0-draft` Core vectors available.
- **Outcome and scope** — Implement `core/wire`, `core/identity`, `core/authority`, and `core/crypto` (Ed25519 + ML-DSA-87 dual-signature policy enforcement, canonical CBOR via `fxamacker/cbor/v2`, 256-bit `device_id` & `cap_id`, `DeviceIncarnation`, `AuthorityLease`, downgrade rejection).
- **Exit gates** — Every pinned Core positive and negative conformance vector passes in `conformance/`.
- **Known-bad control** — Non-canonical CBOR, missing second signature under dual policy, or mutated signed fields must fail verification.

### P02 — Capability/revocation evaluator and `ndxctl` Mode 0 tooling

- **Milestone and entry conditions** — M1. P01 complete.
- **Outcome and scope** — Implement `core/capability`, `core/revocation`, `enrollment/`, and `cmd/ndxctl` (network genesis, 2-of-3 encrypted Shamir recovery package create/reconstruct, site delegation, device enrollment, Mode 0 signed static bundle generation & verification).
- **Exit gates** — End-to-end `ndxctl` test creates a network, delegates a site, enrolls two nodes, generates a verified Mode 0 bundle, and recovers root material from any 2 of 3 shares while failing with 1 share.
- **Known-bad control** — Escalating capability attenuation, expired delegation, or 1-of-3 share reconstruction must fail closed.

### P03 — Embedded IPv6 WireGuard overlay and mandatory hybrid TLS

- **Milestone and entry conditions** — M2. P02 complete.
- **Outcome and scope** — Implement `overlay/{address,admission,transport,resolver,service}` using `wireguard-go` + `gvisor/netstack`, RFC 4193 ULA `/48` + site subnet + 64-bit IID derivation, capability-gated peer admission, stateful default-deny L4 service ACL, local snapshot resolver, and mandatory hybrid TLS 1.3 (`X25519MLKEM768` / `SecP384r1MLKEM1024`) with explicit negotiated-group verification.
- **Exit gates** — Unit and integration tests prove end-to-end dial/listen over embedded netstack with verified hybrid TLS and peer identity binding.
- **Known-bad control** — Attempting a classical-only TLS handshake or dialing an unauthorized service/peer must be rejected.

### P04 — Mode 0 static Alpine proving demo and negative security gates

- **Milestone and entry conditions** — M2. P03 complete.
- **Outcome and scope** — Build a static `CGO_ENABLED=0` demonstration/integration harness verifying two independent unprivileged processes exchanging authorized RPCs over embedded IPv6 WireGuard + hybrid TLS in Mode 0 with zero public ports, plus live revocation cut-off and clone equivocation quarantine tests.
- **Exit gates** — Static ELF verification (`ldd` reports static / no dynamic glibc deps), two independent processes communicate cleanly over Mode 0 bundle, unauthorized peer cannot establish service session, and higher-seq revocation bundle terminates active session.
- **Known-bad control** — Presenting a rolled-back bundle sequence or an unauthorized peer identity must be rejected and quarantined.

### P05 — Encrypted WSS relay (`ndx-relay`) and `HybridBind`

- **Milestone and entry conditions** — M3. P04 complete.
- **Outcome and scope** — Implement `relay/` (`ndx-relay.v1` TLS 1.3 WebSocket binary framing, opaque session handles, expiring `RelayGrant` auth, bounded queues/rate limits, zero plaintext/durable state) and `HybridBind` integrating direct UDP + WSS relay into `wireguard-go`'s `conn.Bind` with distinct per-peer relay endpoint identities.
- **Exit gates** — Two outbound-only overlay nodes with direct UDP blocked communicate cleanly through `ndx-relay` with verified hybrid TLS end-to-end and smooth failover/recovery.
- **Known-bad control** — Spoofed source handles, oversized datagrams (> 2048 B), or expired `RelayGrant` tokens must be rejected by `ndx-relay`.

### P06 — Mode 1/2 directory (`ndx-ipd`) and `*.ndx.internal` DNS

- **Milestone and entry conditions** — M3. P05 complete.
- **Outcome and scope** — Implement `directory/{state,consensus,snapshot,dns}` and `cmd/ndx-ipd` with Mode 1 single-node and Mode 2 `etcd/raft` HA consensus over `bbolt`, scoped `PeerView` compilation, streaming `ZoneDelta` push, forward-only rollback preserving full revocation history, and `miekg/dns` authoritative `*.ndx.internal` serving (`NXDOMAIN` vs `NODATA`, `serve-stale` DNS vs fail-closed auth).
- **Exit gates** — 3-node Raft cluster survives 1-node loss, streams sub-second revocations to live overlays, and passes warm vs cold resolver rollback parity checks.
- **Known-bad control** — A snapshot missing a manifest site, containing a tombstone gap, or regressing `snapshot_seq` must be rejected by resolvers.

### P07 — Out-of-process broker (`ndx-netd`)

- **Milestone and entry conditions** — M4. P06 complete.
- **Outcome and scope** — Implement `cmd/ndx-netd` exposing capability-scoped `Overlay` / `IdentityProvider` / `AuthorityVerifier` over a locked Unix domain socket (never a generic signing or raw-dial oracle), plus optional host TUN/split-DNS service adapters.
- **Exit gates** — Client process authenticates and calls authorized overlay services without holding `ndi:` or WireGuard private keys in its address space.
- **Known-bad control** — Requests to sign arbitrary unapproved payloads or dial unauthorized destinations through the broker socket must fail closed.

### P08 — Strict PQ WireGuard transport (`PQ_STRICT`) qualification

- **Milestone and entry conditions** — M4. P06 complete (recommended: P09–P10 complete first). External qualification: evaluate and pin an audited pure-Go PQ-PSK provider (`cunicu.li/go-rosenpass` or standardized FIPS 203 ML-KEM WireGuard PSK module) compatible with `CGO_ENABLED=0` across all 7 target platforms and allowlisted in `boundary_test.go`.
- **Outcome and scope** — Integrate an established pure-Go WireGuard PQ-PSK provider behind an internal interface in `overlay/transport` and wire it into the admission controller's `PQ_STRICT` state machine so zero application traffic flows until a fresh PQ-established PSK session is active and rotating via `wireguard-go` (`IpcSet("preshared_key=...")`). Never invent a custom PQ key-exchange protocol. (Traceability: original M4 scope + [docs/overhaul-audit.md](docs/overhaul-audit.md) Theme C.)
- **Exit gates** — End-to-end `PQ_STRICT` integration test verifies PSK activation, periodic rotation without dropping healthy streams, static `CGO_ENABLED=0` cross-builds across all 7 targets, and fail-closed blocking when the PQ-PSK provider is unavailable.
- **Known-bad control** — Disabling or poisoning the PQ-PSK provider under `PQ_STRICT` must block all application traffic rather than silently falling back to classical WireGuard.

#### Workslice mappings

| Slice ID | Issue | Outcome | Depends on |
| --- | --- | --- | --- |
| `P08-S01` | [#20](https://github.com/ndx-au/ndx-ip/issues/20) | Author `PQ_STRICT` architecture ADR (`0003`) and enforce PQ-PSK/no-`replace` boundaries | — |
| `P08-S02` | [#21](https://github.com/ndx-au/ndx-ip/issues/21) | Add `ProfilePQStrict` (`Profile 2`) constants, downgrade-safe enrollment verification, and admission exposure | — |
| `P08-S03` | [#22](https://github.com/ndx-au/ndx-ip/issues/22) | Implement fail-closed `PQ_STRICT` Engine/filter state machine, `PQPSKProvider` interface, and live `wireguard-go` PSK rotation | `P08-S01`, `P08-S02` |
| `P08-S04` | [#23](https://github.com/ndx-au/ndx-ip/issues/23) | Add pure-Go `RosenpassFileProvider` adapter, end-to-end `PQ_STRICT` integration tests, and known-bad controls | `P08-S03` |
| `P08-S05` | [#24](https://github.com/ndx-au/ndx-ip/issues/24) | Integrated `P08` phase-exit verification, 7-target cross-build gates, and known-bad controls | `P08-S01`, `P08-S02`, `P08-S03`, `P08-S04` |

### P09 — Online trust-pin enforcement, relay crash/lock fixes, and Raft `ReadStates` repair

- **Milestone and entry conditions** — M5. P07 complete and [docs/overhaul-audit.md](docs/overhaul-audit.md) published. Sync local `main` with remote `origin/main` before opening workslice branches.
- **Outcome and scope** — Remediate critical security, crash, and consensus correctness defects from Theme A:
  - Propagate and persist `Pin.Quarantined`, `Pin.Conflicts`, and local-revocation generation updates on `EQUIVOCATION` and local-device `REVOKED` across `enrollment/online.go`, `overlay/admission.CompileView`, and `overlay/transport.{OpenView,ApplyView}`, calling `e.block()` immediately and rejecting subsequent `ApplyView` calls while quarantined (Audit Blocker #1).
  - Add strict `len(parts) != 2` and reason/delay bounds validation in `relay/client.go` (`DRAIN` type-6 handling) plus fuzz/unit tests covering malformed control frames `1..6` (Audit Blocker #3).
  - Queue premature `rd.ReadStates` (`r.Index > n.applied`) in `directory/consensus/node.go` until applied, deduplicate in-flight `proposeFloor()` proposals, check `h.clients.Load(to)` before allocating `http.Client`/`tls.Config` in `directory/consensus/link.go`, and close pooled clients on `Node.Close()` (Audit Major #4, Minor #11).
  - Pre-compile and verify `relay.Trust` into an immutable indexed snapshot inside `Server.SetTrust` outside the global forwarding mutex `s.mu` so per-second session checks run in `O(1)` without blocking packet forwarding (Audit Major #5).
  - Align `overlay/resolver.Resolver` default `DNSStaleGrace` to `300s` (rejecting `> 300s`) and refresh `consensus.Certificates.NotAfterUnix()` before reporting diagnostics (Audit Minor #9, #10).
- **Exit gates** — Regression tests prove online equivocation persists quarantine across restart, online local revocation tears down active HTTP/2 streams immediately, malformed `DRAIN` frames return `DENIED` with zero panic, Mode 2 follower `Barrier()` completes under burst load without 5s timeouts, and relay forwarding latency/throughput does not stall behind ML-DSA-87 verification.
- **Known-bad control** — Skipping `e.block()`/`e.persist()` on online revocation/equivocation, sending a 0- or 1-element CBOR `DRAIN` payload, dropping a follower `ReadState` with `r.Index > n.applied`, or requesting stale discovery at `expires + 301s` must each fail their respective checks.

#### Workslice mappings

| Slice ID | Issue | Outcome | Depends on |
| --- | --- | --- | --- |
| `P09-S01` | [#8](https://github.com/ndx-au/ndx-ip/issues/8) | Enforce and persist online `EQUIVOCATION` quarantine and local-device `REVOKED` teardown | — |
| `P09-S02` | [#9](https://github.com/ndx-au/ndx-ip/issues/9) | Harden `relay.Client` `DRAIN` frame bounds and add control-frame fuzz/unit tests | — |
| `P09-S03` | [#11](https://github.com/ndx-au/ndx-ip/issues/11) | Pre-compile `relay.Trust` snapshot outside forwarding lock in `relay.Server` | `P09-S02` |
| `P09-S04` | [#10](https://github.com/ndx-au/ndx-ip/issues/10) | Queue premature Raft `ReadStates`, deduplicate floor proposals, and fix `HTTPS` link client lifecycle | — |
| `P09-S05` | [#12](https://github.com/ndx-au/ndx-ip/issues/12) | Align `overlay/resolver` 300s stale-grace cap and refresh `consensus.Certificates.NotAfterUnix()` | `P09-S04` |
| `P09-S06` | [#13](https://github.com/ndx-au/ndx-ip/issues/13) | Integrated `P09` phase-exit verification, cross-build gates, and known-bad controls | `P09-S01`, `P09-S02`, `P09-S03`, `P09-S04`, `P09-S05` |

### P10 — Async overlay accept, daemon hygiene, and race/CLI test gates

- **Milestone and entry conditions** — M5. P09 complete.
- **Outcome and scope** — Complete Theme A hardening across daemon safety, ergonomics, and CI verification:
  - Move `Engine.secure()` TLS handshakes off the synchronous `AcceptVerified` loop onto bounded concurrent workers feeding an accept queue so one stalled TCP peer cannot block other authorized peers (Audit Major #8a).
  - Enforce `0600` + owner-UID + `DisallowUnknownFields` validation on `ndx-ipd --bootstrap` matching `ndx-netd` (Audit Major #7a).
  - Change `internal/version.Version` from `const` to `var` for `-ldflags -X` stamping; map `broker` transient/limit errors (`UNAVAILABLE`, `STALE`, `LIMIT`, upstream timeout) to distinct HTTP statuses (`503`/`413`/`502`) while keeping wire error codes; separate immutable key material (`WG`, `TLS`, `RelaySeed`) from frequently rewritten `pin.json` in `ndx-netd` (Audit Minor #12).
  - Add direct unit/integration tests for `cmd/ndx-relay` (lifting 0.0% coverage) and add a Linux `CGO_ENABLED=1 go test -race` + fuzz-corpus CI job in `.github/workflows/test.yml` while keeping the `CGO_ENABLED=0` static/socket/cross-build gates intact (Audit Major #6d, Gap #4).
- **Exit gates** — Slow/stalled peer TCP connect test proves concurrent healthy peers still complete `AcceptVerified` within bounded latency; `ndx-ipd` refuses world-readable `0644` `--bootstrap`; `cmd/ndx-relay` tests, `go test -race ./...`, and `CGO_ENABLED=0` CI checks all pass with zero skips.
- **Known-bad control** — A single stalled TCP peer holding open a connection before TLS `ClientHello` must not delay an independent peer's `AcceptVerified` beyond the target bound; passing a `0644` bootstrap file to `ndx-ipd` must fail closed before opening `directory.db`; introducing a deliberate data race in a control harness must fail the `-race` CI check.

#### Workslice mappings

| Slice ID | Issue | Outcome | Depends on |
| --- | --- | --- | --- |
| `P10-S01` | [#14](https://github.com/ndx-au/ndx-ip/issues/14) | Move `Engine.secure()` TLS handshakes onto bounded async workers in `AcceptVerified` | — |
| `P10-S02` | [#15](https://github.com/ndx-au/ndx-ip/issues/15) | Enforce `0600`, owner-UID, and `DisallowUnknownFields` validation on `ndx-ipd --bootstrap` | — |
| `P10-S03` | [#16](https://github.com/ndx-au/ndx-ip/issues/16) | Make `version.Version` stampable via `-ldflags -X` and differentiate `broker` HTTP error statuses | — |
| `P10-S04` | [#17](https://github.com/ndx-au/ndx-ip/issues/17) | Separate immutable key material from mutable `pin.json` in `cmd/ndx-netd` with backward-compatible migration | — |
| `P10-S05` | [#18](https://github.com/ndx-au/ndx-ip/issues/18) | Add `cmd/ndx-relay` test suite and Linux `CGO_ENABLED=1` race + fuzz-seed CI job | `P10-S01`, `P10-S02`, `P10-S03`, `P10-S04` |
| `P10-S06` | [#19](https://github.com/ndx-au/ndx-ip/issues/19) | Integrated `P10` phase-exit verification, cross-build gates, and known-bad controls | `P10-S01`, `P10-S02`, `P10-S03`, `P10-S04`, `P10-S05` |

### P11 — Compacted authority checkpoints and dynamic `ndx-ipd` operations

- **Milestone and entry conditions** — M6. P10 complete. External qualification: coordinate wire record format and conformance test vectors for compacted authority checkpoints with `NDX-Protocol-docs` (`v3.0-draft`) before finalizing wire serialization. (Verified 2026-12-26 against `ndx-au/NDX-Protocol-docs@49ad019` / pinned `3e30f3b`: `v3.0-draft` already specifies compacted cold sync via cumulative root-signed `AuthorityCheckpoint` + root-signed `NetworkManifest.Minimum` / trusted checkpoint ID anchor; zero new wire record kinds required.)
- **Outcome and scope** — Eliminate Mode 1/2 scaling cliffs and startup-frozen directory state from Theme B:
  - Implement protocol-aligned compacted `AuthorityCheckpoint` epoch snapshots in `core/`, `enrollment/online.go`, and `directory/state/store.go` so cold sync and reconnecting clients verify history in `O(1)` size and time past 4,096+ generations while preserving cumulative `Denied`, `Floors`, and tombstone proofs (Audit Blocker #2).
  - Derive `snapshot.API.Viewers` dynamically from the active verified `IPNodeRecord` set instead of a static startup `bootstrap.json` map; add authenticated runtime management for short-lived relay handle `Mappings` and admin rotation without restarting `ndx-ipd` (Audit Major #7b).
  - Qualify controlled Mode 2 `etcd/raft` voter replacement (`ConfChange` / static-to-managed membership migration) with documented runbook and backup/restore verification (Audit Gap #1).
- **Exit gates** — Cold sync test at generation `5,000+` completes in bounded transfer size and latency with full revocation parity against a warm subscriber; enrolling a new device or updating relay handles works live on a running Mode 2 cluster without process restart.
- **Known-bad control** — A compacted checkpoint omitting any historical `Denied` entry or lowering any stream `Floor` must fail verification with `ROLLBACK`; an unauthenticated or non-viewer SPKI attempting `/v3/stream` or mapping updates must fail with HTTP `403`.

#### Workslice mappings

| Slice ID | Issue | Outcome | Depends on |
| --- | --- | --- | --- |
| `P11-S01` | [#25](https://github.com/ndx-au/ndx-ip/issues/25) | Author compacted checkpoint & dynamic `ndx-ipd` operations ADR (`0004`) confirming `v3.0-draft` wire compatibility | — |
| `P11-S02` | [#26](https://github.com/ndx-au/ndx-ip/issues/26) | Implement `v3.0-draft` compacted `AuthorityCheckpoint` verification in `core/revocation` and `enrollment` | `P11-S01` |
| `P11-S03` | [#27](https://github.com/ndx-au/ndx-ip/issues/27) | Implement `O(1)` compacted cold-sync serving in `directory/state` and `directory/snapshot` past `5,000+` generations | `P11-S02` |
| `P11-S04` | [#28](https://github.com/ndx-au/ndx-ip/issues/28) | Derive `snapshot.API.Viewers` dynamically from `IPNodeRecord`s and add runtime relay `Mappings` and admin rotation in `ndx-ipd` | `P11-S03` |
| `P11-S05` | [#29](https://github.com/ndx-au/ndx-ip/issues/29) | Implement controlled Mode 2 `etcd/raft` voter replacement (`ConfChange`), recovery tests, and operational runbook | `P11-S04` |
| `P11-S06` | [#30](https://github.com/ndx-au/ndx-ip/issues/30) | Integrated `P11` phase-exit verification, 7-target cross-build gates, and known-bad controls | `P11-S01`, `P11-S02`, `P11-S03`, `P11-S04`, `P11-S05` |

### P12 — Hot-reloadable `ndx-relay` and live-diffing `overlay/transport`

- **Milestone and entry conditions** — M6. P10 complete (may run in parallel with P11; full dynamic relay-handle integration joins with P11).
- **Outcome and scope** — Deliver zero-downtime day-2 relay and overlay lifecycle operations from Theme B & Theme C ergonomics:
  - Wire `consensus.ReloadingTLS` (or shared atomic reloader), `SIGHUP`/atomic `--trust` reload calling `Server.SetTrust`, graceful `Drain(delay)` flush wait before `Server.Close()`, and authenticated `/diagnostics` into `cmd/ndx-relay` (Audit Major #6).
  - Add `Engine.SetEndpoints` and `HybridBind.UpsertPeer` driven by verified views so `ndx-netd` and embedded SDK users can connect newly granted Mode 1/2 peers without restart; diff WireGuard peers on generation bumps so unaffected peers and active streams survive unrelated network mutations (Audit Major #8b, #8c).
  - Evaluate and add optional per-`(capability, generation)` HTTP/2 connection pooling in `broker.Server` (preserving strict cross-capability isolation) and authenticated direct endpoint refresh/discovery probes in `HybridBind` (Audit Theme C ergonomics).
- **Exit gates** — Live `ndx-relay` cert rotation and `SIGHUP` trust update revoke a targeted peer and admit a new peer without dropping unaffected relayed tunnels; SIGTERM transmits `DRAIN` frames before closing sockets; generation bump revoking Peer B leaves Peer A's active HTTP/2 stream uninterrupted while terminating Peer B immediately.
- **Known-bad control** — Triggering a generation bump that revokes Peer B must still terminate Peer B's active stream immediately (proving peer diffing never leaks revoked sessions); rotating `ndx-relay` with a mismatched SPKI cert or invalid trust JSON must leave the valid active pair/trust intact and fail closed.

#### Workslice mappings

| Slice ID | Issue | Outcome | Depends on |
| --- | --- | --- | --- |
| `P12-S01` | [#31](https://github.com/ndx-au/ndx-ip/issues/31) | Extract `internal/tlsreload` and add hot-reloadable TLS, `SIGHUP` trust reload, graceful `Drain` flush, and authenticated `/diagnostics` to `ndx-relay` | — |
| `P12-S02` | [#32](https://github.com/ndx-au/ndx-ip/issues/32) | Add `HybridBind` `UpsertPeer`/`RemovePeer`, authenticated direct endpoint refresh/discovery, and hardened forged-UDP checks | `P12-S01` |
| `P12-S03` | [#33](https://github.com/ndx-au/ndx-ip/issues/33) | Implement `Engine.SetEndpoints`, live per-peer/flow/session diffing on generation bumps (preserving `PQ_STRICT`), and safe `Engine.Close` teardown | — |
| `P12-S04` | [#34](https://github.com/ndx-au/ndx-ip/issues/34) | Wire dynamic Mode 1/2 peer and relay endpoints from verified views in `cmd/ndx-netd` | `P12-S02`, `P12-S03` |
| `P12-S05` | [#35](https://github.com/ndx-au/ndx-ip/issues/35) | Add bounded per-`(capability, generation)` HTTP/2 connection pooling in `broker.Server` with strict isolation and immediate eviction | `P12-S03` |
| `P12-S06` | [#36](https://github.com/ndx-au/ndx-ip/issues/36) | Integrated `P12` phase-exit verification, 7-target cross-build gates, and known-bad controls | `P12-S01`, `P12-S02`, `P12-S03`, `P12-S04`, `P12-S05` |

### P13 — Structured observability, reproducible releases, and thin broker SDKs

- **Milestone and entry conditions** — M7. P08, P11, and P12 complete. External qualification: multi-host NAT environment, two-account separate-UID Unix host, and native OpenBSD/FreeBSD/macOS test hosts.
- **Outcome and scope** — Ship production operations, telemetry, release packaging, and cross-language broker adoption from Theme D:
  - Add structured `log/slog` logging and Prometheus metrics endpoints across `ndx-ipd`, `ndx-relay`, and `ndx-netd` (session counts, handshake/renewal failures, Raft leader/applied index, relay forwarding drops, cert/grant expiry gauges).
  - Configure reproducible tagged static releases (`v0.1.0`+) across all 7 targets with `-ldflags -X` version stamping, SHA-256 checksums, and systemd + OpenBSD/FreeBSD `rc.d` service unit templates.
  - Execute and record external qualification drills: separate-UID `ndx-netd` against a live Mode 2 Raft failover, multi-host NAT traversal via `ndx-relay`, and native OpenBSD/FreeBSD/macOS socket suites.
  - Publish thin non-Go `/broker/v1/` client libraries (Python and TypeScript, plus optional Rust) verified directly against `broker/testdata/protocol.json` and `ingress/phc/testdata/frames.json`.
- **Exit gates** — Tagged release build produces verified static binaries (`readelf -d` / platform equivalent) with matching version output and checksums; Prometheus scrape and `slog` output cover all three daemons; all thin broker clients pass every positive and negative vector in `broker/testdata/protocol.json`; external qualification reports recorded in `.progress/`.
- **Known-bad control** — Thin broker clients reusing an `Ndx-Request-Id` nonce, attempting a C2 write without `operation_id`, or targeting an unauthorized service must fail closed with `403` / `REPLAY` / `DENIED`; separate-UID unauthorized local user connecting to the broker socket must be rejected by kernel peer-credential verification.

#### Workslice mappings

| Slice ID | Issue | Outcome | Depends on |
| --- | --- | --- | --- |
| `P13-S01` | [#37](https://github.com/ndx-au/ndx-ip/issues/37) | Add pure-stdlib `log/slog` structured logging and Prometheus metrics endpoints across `ndx-ipd`, `ndx-relay`, and `ndx-netd` | — |
| `P13-S02` | [#38](https://github.com/ndx-au/ndx-ip/issues/38) | Add reproducible 7-target static release builder, release workflow, and systemd/BSD service unit templates | `P13-S01` |
| `P13-S03` | [#39](https://github.com/ndx-au/ndx-ip/issues/39) | Implement thin Python and TypeScript `/broker/v1/` client SDKs verified against pinned protocol fixtures and live `ndx-netd` | — |
| `P13-S04` | [#40](https://github.com/ndx-au/ndx-ip/issues/40) | External qualification drills: separate-UID `ndx-netd` + Mode 2 failover, multi-host NAT via `ndx-relay`, and native BSD/macOS suites *(externally owned execution)* | `P13-S01`, `P13-S02`, `P13-S03` |
| `P13-S05` | [#41](https://github.com/ndx-au/ndx-ip/issues/41) | Integrated `P13` phase-exit verification, release/SDK/telemetry gates, and honest external-qualification status | `P13-S01`, `P13-S02`, `P13-S03`, `P13-S04` |
