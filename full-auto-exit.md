# Full-Auto Exit Report

- **Repository:** `ndx-au/ndx-ip` (`overhaul/roadmap-m5-m7`, [PR #7](https://github.com/ndx-au/ndx-ip/pull/7))
- **Started UTC:** 2026-12-25T21:05:00Z · **Finished UTC:** 2026-12-26T07:35:00Z
- **Start revision:** `b0013f397da8284c67143c77aa0043b6e239cd80` · **End revision:** `75504e549da1ca839f525efe8b073ce99f158404` *(plus final exit-report commit on `overhaul/roadmap-m5-m7`)*
- **Overall outcome:** `PARTIAL_WITH_BLOCKERS`
- **Phases:** `5` clean in this run (`P08`–`P12`, plus `8` historically implemented `P00`–`P07`) · `1` partial (`P13`, `0` local code defects, operator-owned external qualification remaining) · `0` blocked · `0` unplanned

## Phase outcome matrix

| Phase | Milestone | Status | Fix passes used | Slices closed / total | Retained fix ledger | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| `P00`–`P07` | `M0`–`M4` | `HISTORICAL_COMPLETE` | 0 | — (pre-workslice) | *(none)* | Implemented & verified prior to this run (`.progress/milestone/M000`–`M004`, `F000001`, `G000008`–`G000009`). |
| `P08` | `M4` | `PHASE_CLEAN` | 0 | 5 / 5 (`#20`–`#24`) | *(none)* | `ProfilePQStrict`, fail-closed `PQ_STRICT` `Engine`/`filter` + live `wireguard-go` PSK rotation, pure-Go `RosenpassFileProvider`, ADR `0003`, zero `go.mod` changes (`5e3d284`). |
| `P09` | `M5` | `PHASE_CLEAN` | 0 | 6 / 6 (`#8`–`#13`) | *(none)* | Online `EQUIVOCATION`/local `REVOKED` pin persistence & `block()`, `relay.Client` `DRAIN` bounds + fuzzing, pre-compiled `relay.Trust` (`37.94 ns/op`, `0 allocs`), queued Raft `ReadStates` + link reuse, 300s resolver cap & `NotAfterUnix()` refresh (`46f5a0b`). |
| `P10` | `M5` | `PHASE_CLEAN` | 1 | 6 / 6 (`#14`–`#19`) | *(deleted)* | Async bounded `AcceptVerified`, `ndx-ipd` `0600`/UID/strict JSON `--bootstrap`, stampable `var Version`, differentiated broker HTTP error statuses, `ndx-netd` key/pin separation, `cmd/ndx-relay` test suite (`87.7%` cov), Linux `-race` + fuzz CI job, and `F01` relay direct-recovery probe fix (`6580104`). |
| `P11` | `M6` | `PHASE_CLEAN` | 1 | 6 / 6 (`#25`–`#30`) | *(deleted)* | ADR `0004`, `v3.0-draft`-compatible `O(1)` compacted `AuthorityCheckpoint` cold sync past 5,000+ generations (`23.99ms`, `44,023 B`, zero wire changes), dynamic `IPNodeRecord.TLS` viewer derivation + Raft-replicated `/v3/mappings` & `/v3/admins`, Mode 2 Raft `ConfChange` voter replacement + runbook, and `F01`/`F02` fixes (`395e9df`). |
| `P12` | `M6` | `PHASE_CLEAN` | 1 | 6 / 6 (`#31`–`#36`) | *(deleted)* | Pure-stdlib `internal/tlsreload`, hot-reloadable `ndx-relay` cert/`SIGHUP` trust/graceful `DrainAndWait`/`/diagnostics`, `HybridBind` dynamic peers & authenticated NAT rebind, `Engine` live per-peer/flow/session diffing + safe `Close`, dynamic `ndx-netd` relay wiring, bounded per-`(capability, generation)` `broker` HTTP/2 pool, and `F01` Rosenpass epoch continuity across `Watch` restarts (`67352a2`). |
| `P13` | `M7` | `PARTIAL` | 1 | 3 / 5 (`#37`–`#39` closed; `#40`–`#41` open) | `phase-fix-P13.md` | **0 local code/packaging/SDK defects** (Pass 2 verified `F01`, `F02`, `F03` fixed). Pure-stdlib `log/slog` + Prometheus 0.0.4 across all 3 daemons, byte-reproducible 7-target static `tools/release.sh` + `.github/workflows/release.yml` + systemd/OpenBSD/FreeBSD `rc.d` units, zero-dep Python & TypeScript `/broker/v1/` + `PNX1` SDKs, and runnable external qualification drill scripts/runbook (`docs/qualification-drills.md`). Held open strictly on external hardware blocker `F04`. |

**Totals (mapped workslices in this run):** `32 / 34` GitHub issues closed as `completed` (`#8`–`#39`), `2` open (`#40`, `#41`), `0` local defects open, GitHub Actions `Go checks` (`test` + `race-and-fuzz`) and `CodeQL` green on `overhaul/roadmap-m5-m7`, zero `go.mod`/`go.sum` dependency additions or `replace` directives, all commits SSH-signed `NDX Agent <agents@ndx.video>`.

## Unresolvable blockers & deferred items

- **B01** (`External qualification` / `Environment/Hardware`)
  - **Scope:** `P13` (`M7`) · Slices/Issues: `P13-S04` ([`#40`](https://github.com/ndx-au/ndx-ip/issues/40)), `P13-S05` ([`#41`](https://github.com/ndx-au/ndx-ip/issues/41))
  - **Details:** `phase-fix-P13.md` finding **`F04`** (`EXTERNAL_QUALIFICATION_REQUIRED`): Criteria 2–5 of `#40` require external infrastructure unavailable inside this single-account Linux workspace:
    1. Multi-account separate-UID Unix host (`UID A`, `UID B`, `UID C` with `CAP_CHOWN` / root) running `ndx-netd` against a live 3-node Mode 2 Raft cluster undergoing leader failover and 2-of-3 quorum-loss control.
    2. Distinct NATted hosts/networks with direct UDP blocked communicating through `ndx-relay`, verifying live `SIGHUP` trust reload revoking one peer without dropping unaffected tunnels and `SIGTERM` graceful `DRAIN` reconnect.
    3. Native OpenBSD, native FreeBSD, and native macOS (`darwin/arm64`) execution of `CGO_ENABLED=0 go test -v -count=1 -run TestSocket ./broker` and `CGO_ENABLED=0 go test -count=1 ./...`.
  - **Work completed around it (initiative):** Delivered and independently verified all locally testable `P13` slices (`P13-S01` `#37`, `P13-S02` `#38`, `P13-S03` `#39`), authored and unit/shellcheck-tested the runnable POSIX `/bin/sh` drill scripts (`tools/qualification/drill{1,2,3}_*.sh`) and operator runbook (`docs/qualification-drills.md`), and fixed all three Pass 1 local defects (`F01`, `F02`, `F03`) with Pass 2 independent confirmation (`local_code_defects: 0`).
  - **Action required to unblock:** Execute Drills 1–3 on real external infrastructure following [docs/qualification-drills.md](docs/qualification-drills.md), post sanitized verification logs on `#40`, append `.progress/milestone/M007.004.<descriptor>.md`, close `#40`, and run `$ndx-verify-phase P13` to verify `F04`, close `#41`, and delete `phase-fix-P13.md`.

- **B02** (`Permissions/Credentials` — Repository Governance)
  - **Scope:** Repository publication & release tagging · [PR #7](https://github.com/ndx-au/ndx-ip/pull/7)
  - **Details:** `main` is protected by organization ruleset `Agent public deny` (pull requests required), and cutting a public `v0.1.0` Git tag / GitHub Release requires human authorization.
  - **Work completed around it (initiative):** All commits were signed with NDX Agent SSH identity and pushed cleanly to `origin/overhaul/roadmap-m5-m7` updating [PR #7](https://github.com/ndx-au/ndx-ip/pull/7) with green CI (`Go checks` + `CodeQL`). `tools/release.sh` and `.github/workflows/release.yml` were verified end-to-end without pushing any Git tag.
  - **Action required to unblock:** Human review and merge of [PR #7](https://github.com/ndx-au/ndx-ip/pull/7) into `main`; once `B01` (`F04`) is closed and `P13` is `PHASE_CLEAN`, tag and publish `v0.1.0` via `.github/workflows/release.yml`.

## Retained `phase-fix-Pxx.md` files

- `phase-fix-P13.md` — Pass 2 (`local_code_defects: 0`, `external_blockers: 1`: open `[ ] F04` external qualification on `#40` & `#41`; `[x] F01`, `[x] F02`, `[x] F03` verified fixed).

## Recommended resume order

1. **Review & merge [PR #7](https://github.com/ndx-au/ndx-ip/pull/7)** into `main` (all local engineering across `P08`–`P13` is verified clean with green CI and zero local defects).
2. **Run external qualification Drills 1–3** (`B01` / `F04`) using `tools/qualification/drill{1,2,3}_*.sh` per [docs/qualification-drills.md](docs/qualification-drills.md) on separate-UID, multi-host NAT, and native OpenBSD/FreeBSD/macOS hosts, and post sanitized evidence on [`#40`](https://github.com/ndx-au/ndx-ip/issues/40).
3. **Run `$ndx-verify-phase P13`** with an independent reviewer to verify `F04`, close `#40` and `#41`, delete `phase-fix-P13.md`, and mark `P13` / Milestone `M7` complete in `ROADMAP.state.json`.
4. **Run `$ndx-dev-qa`** for whole-project post-run QA, then tag `v0.1.0` to trigger reproducible static release publication via `.github/workflows/release.yml`.
