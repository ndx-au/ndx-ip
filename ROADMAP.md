# ndx-ip Roadmap

Plan revision: 2026-12-23. Product intent: [README.md](README.md). Workflow: [AGENTS.md](AGENTS.md). Session history: [.progress/README.md](.progress/README.md).

## Scope and Exclusions

- **In scope:** Standalone Apache-2.0 Go reference implementation of the **NDX-IP `v3.0-draft`** sovereign IPv6 overlay, capability-gated WireGuard networking SDK, encrypted WSS relay (`ndx-relay`), Mode 0/1/2 directory & `*.ndx.internal` DNS server (`ndx-ipd`), CLI (`ndxctl`), and optional out-of-process identity/transport broker (`ndx-netd`).
- **Out of scope:** Proprietary application orchestration, commercial licensing/DRM, and LoRa/RF radio protocols.

## Milestones

### M0 — Repository Bootstrap & Dependency Guardrails

Establish the Go module (`github.com/ndx-au/ndx-ip`), package layout, `CGO_ENABLED=0` static build check, import-boundary guard, and GitHub Actions CI on `ubuntu-latest`.

- **Phases:** P00
- **Release criterion:** Static `CGO_ENABLED=0` build, `go test ./...`, `gofmt -l`, and package-boundary tests pass locally and in CI.

### M1 — Core Verification Engine & Mode 0 CLI (`ndxctl`)

Implement canonical CBOR encoding/decoding, 256-bit genesis identity, algorithm-agile Ed25519 + ML-DSA-87 dual-signature verification, capability attenuation, monotonic revocation evaluation, pinned conformance vector verification, and `ndxctl` Mode 0 signed bundle + 2-of-3 recovery tooling.

- **Phases:** P01, P02
- **Depends on:** M0
- **Release criterion:** 100% pass rate on pinned `v3.0-draft` positive and negative conformance vectors; `ndxctl` generates verified Mode 0 bundles and round-trips 2-of-3 encrypted root recovery.

### M2 — Embedded IPv6 Overlay & Mode 0 Proving Demo

Implement `overlay/` (`wireguard-go` + `gvisor/netstack` RFC 4193 IPv6 ULA, capability-gated peer admission, stateful default-deny L4 service policy, mandatory hybrid PQ TLS 1.3 `X25519MLKEM768` / `SecP384r1MLKEM1024`, local resolver) and qualify the Mode 0 proving demo.

- **Phases:** P03, P04
- **Depends on:** M1
- **Release criterion:** Two unprivileged static `CGO_ENABLED=0` Linux processes communicate over embedded IPv6 WireGuard + hybrid TLS in Mode 0 with zero public ports, unauthorized peers rejected, classical TLS fallback rejected, and revoked peers terminated.

### M3 — Encrypted WSS Relay & Mode 1/2 Directory (`ndx-relay`, `ndx-ipd`)

Implement `relay/` (`ndx-relay.v1` WSS + `HybridBind` distinct relay endpoints) and `directory/` (Mode 1 single-node `ndx-ipd` + Mode 2 `etcd/raft` HA + `bbolt` + `miekg/dns` `*.ndx.internal` + scoped `PeerView` + streaming `ZoneDelta`).

- **Phases:** P05, P06
- **Depends on:** M2
- **Release criterion:** Outbound-only peers communicate via `ndx-relay` without exposing listeners; Mode 1 and 3-node Mode 2 clusters enforce monotonic revocation, forward-only rollbacks, `serve-stale` DNS vs fail-closed auth, and warm/cold resolver parity.

### M4 — High-Assurance Broker (`ndx-netd`) & Strict PQ Transport Qualification

Implement the separate-UID out-of-process `ndx-netd` identity/transport broker (plus optional host TUN/split-DNS proxy) and qualify an established WireGuard PQ-PSK provider for `PQ_STRICT` mode.

- **Phases:** P07, P08
- **Depends on:** M3
- **Release criterion:** Broker-isolated client authenticates services without access to identity/WireGuard private keys or unrestricted signing/dialing; `PQ_STRICT` blocks application traffic until verified PQ-PSK session activation.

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

- **Milestone and entry conditions** — M4. P06 complete.
- **Outcome and scope** — Integrate an established WireGuard PQ-PSK provider behind the admission controller's `PQ_STRICT` state machine so zero application traffic flows until a fresh PQ-established PSK session is active.
- **Exit gates** — End-to-end `PQ_STRICT` integration test verifies PSK activation, rotation, and fail-closed blocking when the PQ-PSK provider is unavailable.
- **Known-bad control** — Disabling the PQ-PSK provider under `PQ_STRICT` must block all application traffic rather than silently falling back to classical WireGuard.
