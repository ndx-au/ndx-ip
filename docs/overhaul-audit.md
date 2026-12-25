# Project Overhaul Audit — ndx-ip

- **Audited UTC:** 2026-12-25T16:36:00Z · **Revision:** `c58f4fa0eac359f63f8d15b9b747bf6c42d4b767` (`main`, local checkout; remote `origin/main` is at `1b80e8376910d39b62ef91f479110b6411551f78` following Renovate PRs #3 and #4, with PR #6 open)
- **Viability verdict:** `Build & Invest`

## Normalization verification (`ndx-dev-normalize`)

- **Upstream template:** Verified `ndx-au/ndx-dev-template@main` HEAD is `27bb818fb465e1d2d8e8fd0b6b6c13b2944a6a2c` (bundling `dotProgress` `64c6d08`), matching [G000001.normalize-ndx-dev-workflow.md](../.progress/general/G000001.normalize-ndx-dev-workflow.md) with zero upstream drift.
- **Template assets:** `.progress/README.md`, `.progress/LICENSE`, `.claude/rules/dotprogress.md`, `.claude/skills/dotprogress/SKILL.md`, `.github/ISSUE_TEMPLATE/workslice.md`, and `.github/workflows/ci.yml` match upstream byte-for-byte. `.progress/` is not ignored by `.gitignore`, and all relative markdown links across `README.md`, `AGENTS.md`, `ROADMAP.md`, `.progress/README.md`, `AGENTS-IMPLEMENT.md`, and `docs/index.md` resolve cleanly.
- **Competing frameworks:** None present (`CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.bmad*`, `.specify/`, `openspec/`, etc. absent). `AGENTS-IMPLEMENT.md` is an external integrator SDK reference rather than a competing repo process. Three empty untracked directories (`.agents/`, `.aws/`, `.codex/`) exist in the working tree from harness tooling.
- **Skill coverage:** All 7 template workflow skills (`ndx-compose-workslices`, `ndx-dev-full-auto`, `ndx-dev-normalize`, `ndx-dev-overhaul`, `ndx-dev-qa`, `ndx-phase-exec`, `ndx-verify-phase`) plus `dotprogress` are installed globally across `~/.agents/skills`, `~/.codex/skills`, `~/.claude/skills`, `~/.cursor/skills`, and `~/.gemini/antigravity-cli/skills`.
- **Workflow hygiene notes:**
  - An existing uncommitted working-tree edit in `AGENTS.md:3-7` adds a host-specific section (`## Build concurrency on Bilbo`). It was preserved per policy, but **must never be committed** to this public Apache-2.0 repository.
  - `ROADMAP.md` defines Milestones M0–M4 and Phases P00–P08, but no GitHub workslice issues (`Pnn-Snn`) or tracked `ROADMAP.state.json` exist yet; milestones M0–M4 (P00–P07) were executed via direct commits and `.progress/` entries without issue mapping.

## Executive critique

`ndx-ip` is an unusually clean, disciplined ~16 KLOC pure-Go (`CGO_ENABLED=0`) codebase with a genuine, defensible niche — **do not abandon or replace it, but do not treat Mode 1/2 or `ndx-relay` as production-ready yet.**

The cryptographic core (`core/*`), canonical CBOR wire codec, conformance vector suite (54 vectors), enforced dependency boundaries (`boundary_test.go`), Mode 0 offline static bundles (`ndxctl`), and the capability-bounded C1/C2 IPC broker + `PNX1` ingress (`broker/`, `ingress/`, `cmd/ndx-netd`) are remarkably crisp. All 267 tests pass with 0 skips (including Linux UDP, TCP relay, and Unix `SO_PEERCRED` socket tests), `gofmt`/`go vet` are clean, and all 7 target platforms (`linux/{amd64,arm64}`, `openbsd/{amd64,arm64}`, `freebsd/{amd64,arm64}`, `darwin/arm64`) compile to static binaries with zero dynamic dependencies.

However, a deep read of the online runtime layers exposes **serious operational and security defects** that would bite the first real long-lived Mode 1/2 or relayed deployment:

1. **Online self-revocation & equivocation are not persisted or enforced inside `Engine.ApplyView`:** Mode 0 (`ApplyBundle`) tears down routes and persists quarantine pins on equivocation/revocation, but Mode 1/2 (`CompileView` + `ApplyView`) silently discards pin updates and leaves active sessions running when the local device is revoked or equivocation occurs.
2. **Mode 1/2 has a built-in expiration cliff (`< 4,096` generations):** Cold/reconnecting clients must replay every `AuthorityCheckpoint` from generation 1 (`~4.85 KiB` each due to ML-DSA-87), hard-capped at `4096` objects. After a few thousand directory mutations, new enrollments and reconnecting nodes permanently fail with `LIMIT: history`.
3. **Production daemons are still prototype-shaped for day-2 ops:** `ndx-relay` has a remote panic on malformed `DRAIN` frames, runs `O(operators + devices)` ML-DSA-87 verifications under a global forwarding mutex once per second per session, cannot reload TLS certs or `relay.Trust` without dropping all tunnels, and closes sockets before queued `DRAIN` frames are sent. `ndx-ipd` freezes `Viewers`, `Admins`, and relay `Mappings` at startup, skips `0600` permission checks on `--bootstrap` (which holds `DirectorySeed`), and can stall Raft `Barrier()` reads on followers. `ndx-netd` cannot learn endpoints for newly added peers without restart.
4. **P08 (`PQ_STRICT` WireGuard PSK) is completely unimplemented** while competitors (Tailscale v1.106, NetBird via `go-rosenpass`, Slack Nebula) already ship post-quantum WireGuard/overlay handshakes in production.

**Recommendation:** **Build & Invest**, focused squarely on hardening the online lifecycle, fixing the concrete bugs below, making daemons dynamically manageable without restarts, and adopting an existing pure-Go PQ-PSK provider (`go-rosenpass` or standardized hybrid ML-KEM PSK) for P08 rather than inventing custom crypto.

## Diagnostic & build verification summary

Executed in isolated `/mnt/build` scratch (`CGO_ENABLED=0`, `GOFLAGS=-p=1`, Go `1.27.5`, Linux `amd64`):

| Check | Result | Notes |
| --- | --- | --- |
| `gofmt -l .` & `go vet ./...` | **PASS** | Zero diagnostics |
| `go build ./...` (Linux `amd64`) | **PASS** | Static ELF verified via `readelf -d` (`ndxctl` 17.0 MB, `ndx-ipd` 19.3 MB, `ndx-netd` 24.2 MB, `ndx-relay` 12.1 MB) |
| Cross-build matrix (6 targets) | **PASS** | `openbsd/{amd64,arm64}`, `freebsd/{amd64,arm64}`, `darwin/arm64`, `linux/arm64` all exited 0 |
| `go test -json -count=1 -cover ./... \| python3 tools/check_go_test_events.py` | **PASS** | 267 test passes, 0 skips; all 3 required Linux socket tests passed (`TestStaticDemo/udp`, `TestSocket/peer-credentials`, `TestRelayOverlayEndToEnd/tcp`) |
| `python3 -m unittest discover -s tools` | **PASS** | 4/4 tests passed |
| `python3 tools/bundle_docs.py` | **PASS** | Bundled 10 concepts; matches committed `notebooklm/ndx-ip.md` aside from timestamp (note: `--output` outside repo writes relative `../../../...` source paths) |
| Public-hygiene grep | **WARN** | Committed tree clean; uncommitted local edit at `AGENTS.md:3` mentions host `Bilbo` |

Direct statement coverage highlights: `ingress/phc` 95.6%, `overlay/address` 87.5%, `core/crypto` 82.2%, `relay` 80.8%, `directory/snapshot` 80.2%, `overlay/transport` 80.1%, `cmd/ndx-netd` 79.7%, `broker` 79.0%, `core/revocation` 71.2%, `enrollment` 55.8%, `cmd/ndxctl` 31.0%, `cmd/ndx-ipd` 17.0%, **`cmd/ndx-relay` 0.0%** (no test file). (Packages `directory/{state,consensus,dns}`, `ingress`, `overlay/{admission,resolver,service}` are exercised indirectly by higher-level integration tests rather than direct package unit tests.)

## Required fixes (prioritized)

### Blocker

1. **Online equivocation & local-device revocation bypass `Engine.block()` and pin persistence**
   - **Location:** `enrollment/online.go:25,106-109`, `overlay/admission/table.go:59-70`, `overlay/transport/engine.go:68-73,422-433`
   - **Observed risk:** `online()` receives `Pin` by value and discards `p.Conflicts` when `e.continuity(&p, now)` detects equivocation. `admission.CompileView` copies `*pin` into `next` and discards `next` on any error — never setting `pin.Quarantined = true` on `EQUIVOCATION` and never advancing `pin` when `compile` returns `REVOKED` for the local device (unlike `admission.Compile` at `table.go:47-56`). `Engine.ApplyView` neither checks `e.pin.Quarantined` nor calls `e.block()` / `e.persist(pin)` on error. Embedded callers keep active WireGuard sessions and routes open until old view expiry, and restarting `ndx-netd` loads an un-quarantined `pin.json`.
   - **Fix:** Return mutated `Pin` (with `Quarantined: true` / `Conflicts` / revoking generation) on `EQUIVOCATION` and local `REVOKED` from `VerifyView`/`CompileView`; reject all `ApplyView` calls when `e.pin.Quarantined`; call `e.block()` and `e.persist(pin)` in both `OpenView` and `ApplyView` before returning those errors. Add regression tests for online equivocation persistence and online self-revocation immediate session teardown.

2. **Hard `< 4,096` generation ceiling permanently bricks Mode 1/2 cold sync and reconnecting nodes**
   - **Location:** `directory/state/store.go:425-449`, `enrollment/online.go:62-66`, `enrollment/bundle.go:37`, `directory/snapshot/api.go:37`
   - **Observed risk:** Cold viewers (`c.Generation == 0`) must receive every historical `AuthorityCheckpoint` from generation `1` to `gen` (`uint64(len(chain)) != gen` in `online.go:63`). `store.go:426` hard-fails with `LIMIT: history` once `z.Pin.Generation > 4096` (and earlier when `4096 - live_objects` is exceeded). Even at generation 1,000, every cold sync transfers ~4.85 MB of checkpoints and runs 1,000 ML-DSA-87 verifications.
   - **Fix:** Implement compacted authority checkpoints (checkpoint epoch/snapshot records signed by the root or attested genesis-to-epoch summary in the protocol) so cold sync is `O(1)` in history length while preserving cumulative `Denied`, `Floors`, and tombstone proofs.

3. **Remote panic (crash DoS) in `relay.Client.Receive` on malformed `DRAIN` frame**
   - **Location:** `relay/client.go:252-259`
   - **Observed risk:** `if w.Decode(f.Payload, &parts) != nil || w.Decode(parts[1], &delay) != nil` indexes `parts[1]` without checking `len(parts) != 2` (unlike `HELLO` at line 142 and `READY` at line 164). A 0- or 1-element CBOR array in a type-6 frame panics the client goroutine and terminates `ndx-netd` or the host Go process.
   - **Fix:** Require `len(parts) != 2` (and validate `parts[0]` reason code and bounded `delay`) before indexing `parts[1]`; add fuzz/unit tests for malformed frames of every control type `1..6`.

### Major

4. **Raft `ReadStates` dropped when `n.applied < r.Index`, stalling `Barrier()` and `/v3/stream`**
   - **Location:** `directory/consensus/node.go:303-307`, `directory/snapshot/api.go:167-172`
   - **Observed risk:** `ready()` only finishes `rd.ReadStates` if `n.applied >= r.Index` at that exact `Ready` batch; otherwise the `ReadState` is silently discarded. On followers or under write bursts, `Barrier(ctx)` blocks until its 5-second timeout and fails `/v3/stream` with HTTP 503.
   - **Fix:** Store pending `ReadStates` with `r.Index > n.applied` in a slice/min-heap on `Node` and resolve them as soon as `n.applied` advances past `r.Index` (and fail them cleanly on `Close`).

5. **`relay.Server` runs `O(operators + devices)` ML-DSA-87 verifications while holding global mutex `s.mu`**
   - **Location:** `relay/server.go:68-79,219-225,240-258`, `relay/trust.go:29-133`
   - **Observed risk:** Once per integer second per active session, `s.valid()` calls `s.cfg.Trust.Check()` **while holding `s.mu`**, re-parsing CBOR and verifying dual ML-DSA-87 + Ed25519 signatures across root, all operators, all devices, and all rotations. Under tens or hundreds of concurrent sessions, packet forwarding (`s.forward`) stalls globally behind cryptographic verification.
   - **Fix:** Compile and verify `Trust` into an immutable indexed snapshot inside `SetTrust` (outside the forwarding lock), caching verified operator paths and resolved device PoP keys keyed by `revision`, so per-second session checks only validate expiry, denial set, and cached grant validity in `O(1)`.

6. **`cmd/ndx-relay` lacks runtime TLS reload, trust reload (`SetTrust`), graceful drain delay, and tests**
   - **Location:** `cmd/ndx-relay/main.go:63-98` (0.0% test coverage)
   - **Observed risk:** Certs are loaded once (`tls.LoadX509KeyPair`); `--trust` is loaded once with no `SIGHUP`/watcher/control reload (making peer admission/revocation require a full relay restart); shutdown calls `server.Drain(1); server.Close(); l.Close()` with zero wait so queued `DRAIN` frames are never transmitted.
   - **Fix:** Use `consensus.ReloadingTLS` (or shared cert reloader), add atomic trust-file reload on `SIGHUP`/poll invoking `server.SetTrust`, wait briefly after `server.Drain(delay)` before `server.Close()`, and add `cmd/ndx-relay/main_test.go`.

7. **`cmd/ndx-ipd` lacks `--bootstrap` private-permission checks and cannot update `Viewers`, `Admins`, or relay `Mappings` at runtime**
   - **Location:** `cmd/ndx-ipd/main.go:88,138,258`, `directory/snapshot/api.go:78`
   - **Observed risk:** `--bootstrap` holds the plaintext `DirectorySeed` yet is loaded via `os.ReadFile` with no `0600`/UID check and no `DisallowUnknownFields`. Furthermore, `API.Viewers`, `API.Admins`, and `Store.mappings` (relay handle mappings with 60s expiry) are immutable after startup, forcing a directory restart whenever a device enrolls or a relay handle rotates.
   - **Fix:** Enforce `0600` + owner-UID checks on `--bootstrap` (matching `ndx-netd`); derive viewer SPKIs directly from the active verified `IPNodeRecord` set (instead of static bootstrap map) and add an authenticated runtime endpoint/mechanism for relay handle mappings and admin rotation.

8. **Head-of-line TLS handshake DoS in `Engine.AcceptVerified` and static-only peer endpoints**
   - **Location:** `overlay/transport/engine.go:96,143-152,371-388,422-463`, `cmd/ndx-netd/main.go:106-143,381-394`
   - **Observed risk:** `AcceptVerified` executes the 10-second `e.secure()` TLS handshake synchronously inside the `Accept` loop — one stalled TCP connection from an authorized peer blocks all other callers for up to 10s. Additionally, `Engine.endpoints` and `ndx-netd`'s `RelayPeers` cannot be updated after startup, preventing newly granted Mode 1/2 peers from connecting without daemon restart. Finally, every generation bump calls `e.dev.RemoveAllPeers()`, dropping unrelated healthy streams across the node.
   - **Fix:** Perform `secure()` handshakes asynchronously with bounded concurrency feeding an accept channel; add `Engine.SetEndpoints` / dynamic `HybridBind.UpsertPeer` driven by verified views; diff WireGuard peers on generation bump so only revoked/changed peers and flows are torn down.

### Minor

9. **Stale discovery grace mismatch (72h vs 300s spec cap)** — `overlay/resolver/resolver.go:35-37` defaults zero-value `DNSStaleGrace` to `72 * time.Hour` (inherited by `broker/broker.go:167`), contradicting `directory/dns/resolver.go:40` and `AGENTS-IMPLEMENT.md:124` (300s draft DNS cap). Align default to `300 * time.Second` and reject `> 300s`.
10. **Stale certificate expiry in diagnostics** — `directory/consensus/reload.go:39-43` (`NotAfterUnix`) reads `c.current.Leaf.NotAfter` without calling `c.get()`, so `/v3/diagnostics` and `/broker/v1/diagnostics` report outdated expiry after cert rotation until the next handshake. Refresh on read (or periodic check).
11. **Raft compaction proposal spam and per-message `http.Client` churn** — `directory/consensus/node.go:196-210,320` proposes duplicate `command{Floor}` entries every 35ms tick while compaction is in flight; `directory/consensus/link.go:70-82` clones `tls.Config` and allocates an `http.Client`+`http.Transport` on every Raft message before `LoadOrStore` and never closes idle connections on `Node.Close()`. Deduplicate in-flight floor proposals and check `h.clients.Load(to)` first.
12. **Unstampable `Version` constant & undifferentiated broker HTTP 403s** — `internal/version/doc.go:7` uses `const Version = "0.0.0-dev"` (cannot be set via `-ldflags -X`; change to `var`); `broker/broker.go:155-161` maps `UNAVAILABLE`, `STALE`, `LIMIT`, and upstream errors to HTTP `403` (map to `503`/`413`/`502` while preserving wire error code); `cmd/ndx-netd/main.go:154-174` rewrites private keys (`WG`, `TLS`, `RelaySeed`) to `state.json` on every ~30s view renewal (separate immutable key file from mutable `pin.json`).
13. **Public-repo hygiene & branch sync** — Never commit the local uncommitted `## Build concurrency on Bilbo` edit in `AGENTS.md:3-7` (move host rules to user-global config only); fast-forward local `main` with `origin/main` (`1b80e83`).

## Viability & external ecosystem research

### Functional domain

`ndx-ip` is an **Apache-2.0, pure-Go (`CGO_ENABLED=0`), customer-sovereign, post-quantum, capability-gated userspace IPv6 overlay SDK and control plane** — enabling Go apps, sidecars, and untrusted AI agents to communicate peer-to-peer or via zero-knowledge WSS relay without root privileges, kernel TUN devices, or third-party SaaS coordination.

### Build vs. adopt comparison

| Product | License | Embeddable Go (zero-TUN) | Self-hosted HA & Control Trust | Post-Quantum Status | Capability / Broker Model | Fit for NDX |
| --- | --- | --- | --- | --- | --- | --- |
| **`ndx-ip` (this repo)** | **Apache-2.0** | Yes (`wireguard-go` + `gvisor/netstack`, `CGO_ENABLED=0`) | Mode 0 air-gapped bundles, Mode 1, Mode 2 `etcd/raft` + customer dual-signed root (`Ed25519`+`ML-DSA-87`) | Hybrid ML-KEM TLS 1.3 + ML-DSA-87 control plane; WireGuard PQ-PSK (P08) **pending** | L4 default-deny + TLS-SNI capability binding + C1/C2 `ndx-netd` broker + `PNX1` ingress | **Exact fit** for NDX Protocol v3, Sentinel, and Hermes/agent isolation |
| **Tailscale (`tsnet`) + Headscale** | BSD-3 (client/Headscale); **Proprietary SaaS** (control plane) | Yes (`tsnet` — same `wireguard-go` + `netstack` stack) | Official SaaS has Tailnet Lock (classical sigs); **Headscale lacks Tailnet Lock and has no Raft HA** (single-node SQLite) | Native X25519+ML-KEM-768 WireGuard in Tailscale v1.106+; control TLS & Tailnet Lock still classical | Tailscale Grants (L3/L4 + app caps); no C1/C2 `OperationID` broker or Mode 0 offline bundles | **Reject as replacement** — Headscale fails zero-trust control plane & HA; SaaS violates sovereignty |
| **OpenZiti (`ziti-sdk-golang`)** | **Apache-2.0** | Yes (`net.Dialer`/`net.Listener`, zero-TUN, dark services) | Mature HashiCorp Raft HA controller + edge routers | ML-KEM TLS 1.3 via Go stdlib; X.509 PKI (no dual ML-DSA-87 root or Mode 0 static bundles) | Strong service/identity policies; tunneler is L3/L4, not C1/C2 HTTP broker | **Strongest peer** — heavy multi-component footprint; lacks Mode 0 offline bundles and NDX v3 wire conformance |
| **Slack Nebula** | MIT | Go binary (primarily TUN L3; embeddable with work) | Decentralized static PKI + lighthouses + relays; **no live Raft revocation streaming** | Hybrid & pure PQ (`X25519_MLKEM768_MLDSA65`, `MLKEM1024_MLDSA87`) | Group-based L3/L4 firewall; no capability attenuation or C1/C2 broker | **Reject as replacement** — lacks live revocation stream, capability chains, and zero-TUN SDK ergonomics |
| **NetBird** | BSD-3 (client) / **AGPLv3** (server) + Commercial HA | Go client (daemon-oriented) | Self-hosted management + signal + relay; **HA is commercial-gated** | Native X25519+ML-KEM-1024 WireGuard PSK (and `go-rosenpass`) + hybrid TLS | Network/peer ACLs; no Mode 0 or C1/C2 broker | **Reject as replacement** — AGPLv3 server & commercial HA conflict with Apache-2.0 sovereign stack |
| **`go-rosenpass`** (`cunicu.li/go-rosenpass`) | MIT / Apache-2.0 | Pure-Go embeddable library | N/A (PQ-PSK exchange layer for WireGuard) | Wire-compatible Rosenpass PQ-PSK (proven in NetBird) | N/A | **Strong adopt candidate for P08** (`PQ_STRICT` WireGuard PSK provider) |

**Honest build-vs-adopt verdict:** **Continue investing in `ndx-ip` (do not replace).** No single external tool combines Apache-2.0 licensing, air-gapped Mode 0 static bundles, FIPS 204 ML-DSA-87 customer-owned trust roots with 2-of-3 recovery, strict `CGO_ENABLED=0` embeddability, and the privilege-separated C1/C2 broker + `PNX1` ingress built for AI agents and NDX Sentinel. However, **adopt rather than reinvent** for P08: evaluate integrating `cunicu.li/go-rosenpass` (or an audited FIPS 203 ML-KEM WireGuard PSK module) behind an internal interface rather than designing a bespoke PQ-PSK protocol.

### Opportunities drawn from domain peers

- **From Tailscale `tsnet` / DERP (`tailscale.com`):** Automatic NAT endpoint discovery / UDP hole-punching (STUN/DISCO-style authenticated endpoint probes) so peers do not require manually provisioned static `Endpoints`/`RelayPeers` maps, plus native WireGuard X25519+ML-KEM-768 hybrid transport.
- **From OpenZiti (`openziti.io`, `github.com/openziti/sdk-golang`):** Dynamic runtime service/identity enrollment without controller or router restarts, multi-language thin broker clients (Python/TypeScript/Rust SDKs over the existing `/broker/v1/` spec and `broker/testdata/protocol.json` fixtures), and rich Prometheus/OpenTelemetry metrics.
- **From Slack Nebula (`github.com/slackhq/nebula`, `defined.net`):** Hot-reloadable daemon configuration (`SIGHUP`) for relays and directories without tearing down live WireGuard tunnels.
- **From NetBird & `go-rosenpass` (`netbird.io`, `pkg.go.dev/cunicu.li/go-rosenpass`):** Embedding pure-Go post-quantum PSK rotation directly into userspace `wireguard-go` (`IpcSet("preshared_key=...")`) to satisfy P08 `PQ_STRICT` with zero external Rust daemon dependencies.

## Capability & quality gaps

1. **Control-plane scalability & day-2 operations:** No compacted authority checkpoints (`< 4,096` gen ceiling); no dynamic Raft membership changes (`ConfChange`) for replacing failed Mode 2 voters; no dynamic viewer/mapping updates in `ndx-ipd`; no hot trust/cert reload in `ndx-relay`; no dynamic peer endpoint discovery or `Engine` peer diffing on generation bumps.
2. **Transport & P08 gap:** P08 (`PQ_STRICT` WireGuard PQ-PSK) is not started; overlay packet filter (`overlay/transport/filter.go:37`) is TCP-only (no UDP/QUIC); `broker.Server.call` opens a brand-new TCP + hybrid ML-KEM TLS handshake per RPC (no per-capability/generation HTTP/2 connection pooling).
3. **Observability & operability:** Zero structured logging (`log/slog`) or Prometheus metrics across `ndx-ipd`, `ndx-relay`, and `ndx-netd` (only minimal JSON `/diagnostics` on two of three daemons); no systemd/OpenBSD `rc.d`/FreeBSD `rc.d` service templates; no tagged releases or reproducible release artifacts (`goreleaser`/checksums).
4. **Testing & CI blind spots:**
   - CI (`.github/workflows/test.yml`) never runs `go test -race` (with `CGO_ENABLED=1` on Linux as an auxiliary job) — concurrency bugs in `overlay/transport`, `relay`, `directory/consensus`, and `broker` are only tested without the race detector.
   - Zero fuzzing in CI (even though `core/wire` and `relay` parse untrusted CBOR frames) and `cmd/ndx-relay` has 0% test coverage.
   - Multi-host NAT traversal, separate-UID `ndx-netd` with live Mode 2 Raft failover, and native BSD/macOS CI runners are not automated in GitHub Actions.
5. **Roadmap governance drift:** `ROADMAP.md` still reflects the original 2026-12-23 plan without reflecting Wave 1 (`G000008`/`G000009` `PNX1` ingress, `snapshot.Supervisor`, `ReloadingTLS`, relay renewal), and has no GitHub workslice issues or `ROADMAP.state.json`.

## Low-hanging fruit (highest ROI first)

1. **Fix the `relay/client.go:255` `DRAIN` slice-index panic + add control-frame fuzz test** — *Effort:* < 1 hour · *Impact:* Eliminates a remote crash vector in every relayed client · *Area:* `relay/`.
2. **Fix online `EQUIVOCATION` / local `REVOKED` handling in `CompileView` + `ApplyView` + `OpenView`** — *Effort:* 2–4 hours · *Impact:* Closes a major Mode 1/2 security parity gap with Mode 0 · *Area:* `enrollment/`, `overlay/admission/`, `overlay/transport/`.
3. **Fix `directory/consensus/node.go:303` dropped `ReadStates` + deduplicate `proposeFloor()` + fix `link.go` client allocation** — *Effort:* 2–4 hours · *Impact:* Eliminates spurious Mode 2 Raft `/v3/stream` 503 stalls and heartbeat allocation churn · *Area:* `directory/consensus/`.
4. **Pre-compile `relay.Trust` in `Server.SetTrust` & add `SIGHUP` trust/cert reload + graceful drain wait in `cmd/ndx-relay`** — *Effort:* 4–6 hours · *Impact:* Removes global forwarding lock contention under ML-DSA-87 and makes `ndx-relay` operable without dropping tunnels · *Area:* `relay/`, `cmd/ndx-relay/`.
5. **Enforce `0600`/UID check on `ndx-ipd --bootstrap`, fix `ReloadingTLS.NotAfterUnix()`, align `overlay/resolver` 300s cap, and make `version.Version` a `var`** — *Effort:* 2 hours · *Impact:* Tightens secret hygiene, fixes monitoring accuracy, aligns spec defaults, and unblocks tagged releases · *Area:* `cmd/ndx-ipd/`, `directory/consensus/`, `overlay/resolver/`, `internal/version/`.
6. **Add a `go test -race` job (Linux) and `cmd/ndx-relay` tests to `.github/workflows/test.yml`** — *Effort:* 1–2 hours · *Impact:* Immediately catches data races across WireGuard/Raft/relay/broker concurrency on every PR · *Area:* `.github/workflows/`, `cmd/ndx-relay/`.

## Proposed upgrade themes (for roadmap planning)

If investing further, group the work into four crisp milestones extending (or refreshing) `ROADMAP.md`:

- **Theme A — Online Security & Concurrency Hardening (Immediate / Pre-v0.1):** Fix Blocker #1 (online equivocation/revocation), Blocker #3 (`DRAIN` panic), Major #4 (Raft `ReadStates`), Major #5 (pre-compiled `relay.Trust`), Major #8 (async `AcceptVerified` handshakes), Minor #9–#12, plus Linux `-race` CI and `cmd/ndx-relay` tests.
- **Theme B — Day-2 Production Operability & Scale (v0.2):** Solve Blocker #2 (compacted `AuthorityCheckpoint` history in protocol + `directory/state`), dynamic `ndx-ipd` viewer derivation + runtime relay handle API, `ndx-relay` hot cert/trust reload + graceful drain, `Engine` dynamic endpoint updates + per-peer diffing (no full `RemoveAllPeers` on unrelated generation bumps), and key/pin file separation in `ndx-netd`.
- **Theme C — P08 `PQ_STRICT` WireGuard Transport & NAT Ergonomics (v0.3):** Integrate `cunicu.li/go-rosenpass` (or audited FIPS 203 ML-KEM WireGuard PSK provider) behind an internal boundary-checked interface with fail-closed `PQ_STRICT` admission; add authenticated peer endpoint discovery/refresh and optional per-capability HTTP/2 pooling in `broker`.
- **Theme D — Release Engineering, Observability & Multi-Language Broker SDKs (v1.0):** Structured `log/slog` + Prometheus metrics across all daemons, reproducible tagged static releases (`v0.1.0`+), systemd/OpenBSD/FreeBSD service units, and lightweight Python/TypeScript/Rust broker client libraries validated against `broker/testdata/protocol.json`.
