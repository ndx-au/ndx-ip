---
title: "QA Report — ndx-ip"
type: Report
description: "Independent delivery checks and Mode 0 publication recovery findings at c02fe35."
---

# QA Report — ndx-ip

- **Audited UTC** 2026-12-23 05:16–05:25 · **Revision** [c02fe35b087d7482d96323e3b3b94d5bbc35ebb3](https://github.com/ndx-au/ndx-ip/commit/c02fe35b087d7482d96323e3b3b94d5bbc35ebb3) on main
- **Scope** Whole repository at https://github.com/ndx-au/ndx-ip.git. Excluded the existing uncommitted AGENTS.md edit. No other baseline changes.
- **Audit coverage** Partial with listed gaps · **Prior involvement** Eligibility review only, no implementation work in this session.
- **QA verdict** `PASS_WITH_NOTES` (remediated after initial `NEEDS_REMEDIATION` at `c02fe35`; multi-host/separate-UID gaps remain documented)
- **Open findings** 0 Critical / 0 Major / 0 Minor / 0 Improvement (4 resolved)

## Executive summary

Fix publication recovery before relying on unattended Mode 0 exports. A failed build can leave a valid signed bundle under its final filename. A retry can replace it with conflicting content. Verifiers correctly reject the conflict. Exposure requires a consumer to use an artifact left by a failed command. No incorrect acceptance by a verifier was observed.

The first provisioning command in the stable tutorial also fails as written. Hosted CI and the local Linux suite passed. The suite starts from a different filesystem state than the tutorial. Local tests exercised CLI, embedded, broker, relay and directory paths. Native non-Linux behavior and production deployment remain unverified.

## Reconstructed mission and trajectory

- **Mission — Observed upstream.** README.md:5–26 and ROADMAP.md:5–8 describe an Apache-2.0 Go IPv6 overlay for customer-controlled networks. Applications can embed the SDK or delegate scoped calls to a local broker. Proprietary orchestration, DRM and radio protocols are excluded.
- **Supported contract — Observed upstream.** AGENTS-IMPLEMENT.md:9–20 and docs/index.md:21–38 specify pure Go on Linux, FreeBSD and OpenBSD amd64/arm64 and macOS arm64. Static bundles, single-writer directories and three- or five-voter Raft support capability-scoped access, monotonic pins, hybrid TLS, DNS and optional WSS forwarding. Broker Call is the transport API. Raw Dial and Listen deliberately deny access (broker/broker.go:73–76). Strict WireGuard PQ-PSK qualification is future P08 work (ROADMAP.md:109–114).
- **Trajectory — Observed upstream.** Progress covers bootstrap through enrollment (69d63cd, 4221586), embedded transport (b0f8104), relay and directory (1bbc6e3, ca17273), broker (de1c799), manual (2b874b7), operational hardening (6d2d7c0), BSD (86b0afd), streams (202f4fd) and daemon reconnect (c02fe35). **Inferred** priorities are reliable long-running services and reusable integration examples. Decisions 0001 and 0002 keep relay-specific dependencies out of the overlay and distinguish fast startup from a full archive audit. The import controls and archive restart tests support those choices. Neither test measures startup complexity.

## Verification and CI integrity

**Observed upstream.** Read-only GitHub collection on 2026-12-23 UTC matched the full audited SHA to [Go checks, attempt 1, job test](https://github.com/ndx-au/ndx-ip/actions/runs/51209601852/job/158172642456). Ubuntu, Go 1.27.1, CGO off. Logs show formatting, vet, build, 16 passing test packages and six cross-build iterations. All steps succeeded. The separate runner check is manual. Nonverbose package results leave individual skips unknown. Workflow permissions are read-only and checkout credentials are disabled. Actions use major tags. Go dependencies have versions and go.sum entries. The three JSON fixture blob IDs matched the pinned protocol repository at 3e30f3b8655bcb2434b78c3d9db348b4259e3b7f via the GitHub contents API (conformance/testdata/v3/PIN.txt).

**Reproduced locally.** Linux/amd64, Go 1.27.5, Python 3.13.5. Used git archive HEAD in private build scratch. Inspected subprocess, file, socket, skip and cleanup paths before discovery. No test IDs excluded. Bubblewrap isolated the network, with private loopback, read-only system tools and libraries, scratch-only writable working data, a clean environment, private HOME, temp and Go caches, local toolchain, CGO_ENABLED=0, GOMAXPROCS=2, GOFLAGS="-p=2 -mod=readonly", GOPROXY=off and GOSUMDB=off. Preloaded from a local file proxy. Broad `go mod download` exited 1 on an uncached Windows wintun archive. No tested platform required it. No dependency updates or external downloads.

| Check at audited revision | Observer and result |
| --- | --- |
| `gofmt -l .`, `go build -o ./bin/ ./cmd/...`, `go vet ./...`, `go build ./...` | Each exited 0, no format output or vet diagnostics |
| `go test -v -count=1 ./...` | Exit 0. 16 packages passed, 9 without tests, 53 top-level passes including fuzz seed runs, 54 TestVectors subcases, no skips or failures. Two expected Raft quorum-loss warnings during partition tests |
| `GOOS=<os> GOARCH=<arch> go build ./...` | All six exited 0. OpenBSD and FreeBSD amd64 and arm64, Darwin arm64, Linux arm64 |
| `readelf -d ./bin/ndxctl`, `./bin/ndxctl demo`, `./bin/ndxctl demo --pipes` | Exit 0. No dynamic section. Distinct processes reported hybrid HTTP/2 success, reverse denial, revocation closure, reconnect and rollback rejection |
| `python3 tools/bundle_docs.py --output qa-out/ndx-ip.md` | Exit 0. Ten concepts, identical index and only generation time changed in bundle |
| `go test <block.go>` for each complete package main block | All eight compiled individually, exit 0. Embedded tutorial lines 29, 75, 129, 183, directory 29 and 110, broker 94, NAT 67. Compilation alone runs no examples |

Existing tests exercised forbidden dependency graphs, classical-only TLS rejection, stream protocol separation, TCP relay failover, socket credentials, reconnect and rollback. TestStreamingRevocation and TestRaftHTTP2 timed one submission each through session closure at 41.46 ms and 70.25 ms respectively. These run HTTP/2 over pipes with one writer and three in-process voters respectively (directory/snapshot/stream_test.go:71–94,196–211,222–265). The clock starts after request encoding.

**New probes — Reproduced.** Scratch Go harnesses used `go test -p=1 -v` with explicit tutorial files and test files. All service scenarios exited 0.

- Combined the four embedded examples with controller and worker on 127.0.0.1 ports 31001/31002. Verified the returned health JSON over the overlay.
- Launched ndx-netd serve with a generated Mode 0 bundle and device state. Mode 0644 failed with a private-state diagnostic. Changing only permissions to 0600 allowed broker.Client.Summary over a Unix socket to return the expected identity and generation 1.
- Launched ndx-ipd serve with generated online records, ephemeral certificates and IPv6 loopback. A Mode 1 process answered AAAA and NXDOMAIN over UDP and TCP before and after a forced restart with its original database.
- Repeated those queries on each of three and five separate Mode 2 voter processes, then stopped follower 3 or followers 4 and 5 respectively. All survivors answered both queries after two seconds. This observes DNS continuity only.
- After correcting QA-02 in scratch, provisioned east/reader/sensor. A 12-byte truncated bundle failed with exit 1 and byte-identical verifier pin. Generation 2 succeeded, replay of 1 returned ROLLBACK and 2 still verified. Offline recovery with shares 1 and 3 in a separate directory produced restored.key mode 0600. See QA-01 for a failed-write experiment.

**Unverified.** Native BSD, macOS, Linux arm64 and Alpine runtime, separate-UID daemon with a live stream, multi-host NAT, post-loss production writes, regional latency, extended soak, race instrumentation and third-party product integrations. Run native socket suites, a two-account daemon exercise and a controlled multi-host quorum-loss publication and revocation drill before claiming those properties. No live systems, host settings or privileged installation steps were used. Source and public hygiene review was sampled. No tracked key or environment filenames surfaced in the extension check. This does not certify secret absence.

## Findings by severity

### Critical

None.

### Major

#### QA-01 — Failed exports leave a conflicting generation on retry

**Reproduced · Reliability · Mode 0 CLI.** cmd/ndxctl/main.go:61–95,270–285 saves the bundle under its final name before saving state. enrollment/bundle.go:408–438 derives the sequence from that state and uses the current time. Per-file sync and rename protect each file independently. The directory lock cannot repair the pair after a failure.

From the repository root on Linux with Go 1.27.5, use Bash with a private disposable TMPDIR on the build mount. All inputs below are synthetic. The size limit applies only to one subprocess. The directory contains test secrets and must stay private.

```bash
set -e
work=$(mktemp -d "$TMPDIR/ndx-retry.XXXXXXXX")
CGO_ENABLED=0 go build -o "$work/ndxctl" ./cmd/ndxctl
cd "$work"
provision() { ./ndxctl -dir ca "$@"; }
provision init --recovery
provision site create east 42
provision enroll east reader
provision enroll east sensor
provision grant reader sensor
mkdir -m 700 a b
cp ca/pin.json a/
cp ca/pin.json b/
cp ca/state.json prior
if (ulimit -f 59; provision bundle build); then exit 2; fi
cmp prior ca/state.json
wc -c ca/state.json ca/bundle-1.ndx
cp ca/bundle-1.ndx first
./ndxctl -dir a bundle verify first
sleep 2
provision bundle build
./ndxctl -dir b bundle verify ca/bundle-1.ndx
./ndxctl -dir a bundle verify ca/bundle-1.ndx
```

The 59 KiB ceiling admitted the 58,600-byte bundle but rejected the state write (prior state 62,464 bytes). The first build exited 1 with “file too large”. State remained unchanged. A verified generation 1. The ordinary retry succeeded and B verified its generation 1. A then rejected the new file with `EQUIVOCATION: bundle`, exit 1. The same effect occurred at generation 4. A completed export with a newly advanced state normally produces the next generation.

**Fix and check.** Persist the pending bundle and next state together in one durable transaction before exposing a final path. Resume interrupted publication using the exact stored bytes. Test failure before and after each rename, full storage, process restart and normal next-generation verification. Require either no visible export or identical bytes on retry. Until fixed, distribute only after successful exit and isolate any output from a failed run. Preserve verifier pins.

#### QA-02 — The first network setup fails in the stable guide

**Reproduced · Onboarding · CLI.** docs/getting-started.md:85–96 pre-creates the directory. cmd/ndxctl/main.go:122–129 requires a new path. TestCLI instead passes an absent child directory (cmd/ndxctl/main_test.go:16–35).

```bash
work=$(mktemp -d "$TMPDIR/ndx-guide.XXXXXXXX")
CGO_ENABLED=0 go build -o "$work/ndxctl" ./cmd/ndxctl
cd "$work"
mkdir -m 0700 ./lab-ca
./ndxctl -dir ./lab-ca init --recovery
```

Expected initialization. Observed exit 1, `mkdir ./lab-ca: file exists`. Removing only the empty test directory and rerunning succeeded through offline bundle verification. Keep the refusal to overwrite existing state. Have readers create a private parent and let init create lab-ca. Execute the exact guide blocks in CI, including a second init that must fail without changing state.

### Minor

**QA-03 — Fixture instructions assume the protocol repository · Reproduced · Documentation.** conformance/testdata/v3/README.md:3–10,20–25 references generator and checker files absent from this checkout. The README matches the pinned upstream blob. Keep it intact and add a local pointer in README.md to `go test -count=1 ./conformance` and the separate pinned generator checkout. Check all documented paths against their designated roots.

### Improvement

**QA-04 — Make socket test skips visible · Inferred · CI integrity.** .github/workflows/test.yml:35–36 emits package summaries. cmd/ndxctl/demo_test.go:45–47, broker/broker_test.go:422–424 and relay/relay_test.go:141–143 allow permission-based skips. The local UDP, Unix and TCP cases passed. Hosted execution of these individual cases is unknown. Capture Go JSON events and require explicit passes for TestStaticDemo/udp, TestSocket/peer-credentials and TestRelayOverlayEndToEnd/tcp on the designated Linux job. Feed a skipped event and an absent event to the same check and require both to fail.

## Trajectory follow-up audit (.progress and open issues)

| Source | Follow-up | Status at HEAD | Evidence or gap |
| --- | --- | --- | --- |
| G000001, M000.001, M001.001 | Boundaries, fixture pin, enrollment and recovery | Reproduced locally | Root tests, 54 vectors and recovery probe. Operational custody remains external |
| M002.001–002 | Static two-process proof | Linux reproduced | Both transports passed. Alpine unverified |
| M003.001–002 | Real TCP relay and failover | Reproduced locally | TestRelayOverlayEndToEnd. Public NAT unverified |
| M003.003–004 | Multi-process directory and five voters | Partially reproduced | Live loopback DNS probes. Regional revocation and writes after loss unverified |
| M004.001–002 | Broker isolation and socket handling | Partially reproduced | Same-UID daemon and socket suite passed. Separate UIDs with live directory outstanding |
| G000002, G000004 | Manual and portability | Mixed | QA-02, QA-03 and local matrix. Historical native OpenBSD run does not cover later changes |
| G000003 | Membership changes, compacted wire checkpoints and P08 | Unverified future work | Static voter configuration remains in cmd/ndx-ipd/main.go:142–175. No P08 qualification evidence |
| G000005–006 | TCP streams and resilient relay reconnect, documentation | Reproduced at test layer | TestStreamOverlay and TestFollowReconnectRelayAndRollback passed. docs/api-reference.md:114–115 and docs/broker-isolation-tutorial.md:85–88 cover the additions |
| GitHub and fixes | Known defects | Observed upstream | All-state issue listing contained only [Renovate PR 1](https://github.com/ndx-au/ndx-ip/pull/1). No issue closures to assess, release records, local tags or fix entries |

## Prioritized improvement themes

1. Address QA-01 first for release reliability. Moderate effort. Verify interruption and replay across restarts.
2. Fix QA-02 and clarify QA-03 together. Low effort. Run the documented steps in a clean directory.
3. Add QA-04 to preserve socket evidence on every revision. Low effort. Retain job-level evidence of executed test IDs.

## Finding history

- **2026-12-23 (initial audit at `c02fe35`):** Opened QA-01 (Major), QA-02 (Major), QA-03 (Minor), and QA-04 (Improvement). Verdict `NEEDS_REMEDIATION`.
- **2026-12-23 (remediation verified):**
  - **QA-01 — Resolved.** `cmd/ndxctl/main.go` now persists the pending generation and exact signed bundle bytes atomically inside `state.json` before publishing `bundle-<G>.ndx`, resumes interrupted exports byte-identically, and blocks state mutations while a pending export exists. Verified via `TestBundlePublication` across all three failure boundaries, the exact `ulimit -f 59` reproducer (zero leaked `bundle-1.ndx`, single generation-1 bundle on retry), and independent code audit.
  - **QA-02 — Resolved.** Updated `docs/getting-started.md` (and rebuilt `notebooklm/ndx-ip.md`, excluding `qa-report.md` from `tools/bundle_docs.py`) to create a private parent directory (`./ndx-lab`) and let `ndxctl init` create `./ndx-lab/lab-ca`. Verified via `TestGettingStartedWalkthrough` and exact shell walkthrough including second-init refusal without mutating `state.json` or `pin.json`.
  - **QA-03 — Resolved.** Kept upstream `conformance/testdata/v3/` intact and added a local pointer in `README.md` to `CGO_ENABLED=0 go test -count=1 ./conformance`, `conformance/testdata/v3/PIN.txt`, and the separate `NDX-Protocol-docs` generator repository.
  - **QA-04 — Resolved.** Added `tools/check_go_test_events.py` and `tools/test_check_go_test_events.py` (4/4 unit tests proving pass, skip, fail, and absent behavior) and updated `.github/workflows/test.yml` to run `set -o pipefail; go test -json -count=1 ./... | python3 tools/check_go_test_events.py`. Verified on Linux amd64 (16/16 test packages, explicit passes for `TestStaticDemo/udp`, `TestSocket/peer-credentials`, and `TestRelayOverlayEndToEnd/tcp`, all 7 platform cross-builds) and native OpenBSD 8.0 amd64 (`go1.27.1`, 0 test skips, all three socket tests passing).
  - Updated verdict to `PASS_WITH_NOTES` (documented multi-host, separate-UID, and future P08 qualification gaps remain unchanged).
