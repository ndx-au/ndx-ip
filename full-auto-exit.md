# Full-Auto Exit Report

- **Repository:** `ndx-au/ndx-ip` (`overhaul/roadmap-m5-m7`, [PR #7](https://github.com/ndx-au/ndx-ip/pull/7))
- **Started UTC:** 2026-12-25T21:05:00Z · **Last Updated UTC:** 2026-12-26T09:32:00Z
- **Start revision:** `b0013f397da8284c67143c77aa0043b6e239cd80` · **Latest verified code revision:** `56fb72b977301a35be6431210dadccfc0c9bb674` *(identical Go source to `3683ab90a07860334f1073f31e7b0e51bae6d7be`; external qualification passed for Drills 1, 2, Drill 3 OpenBSD 8.0, and Drill 3 macOS `darwin/arm64`)*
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
  - **Details:** `phase-fix-P13.md` finding **`F04`** (`EXTERNAL_QUALIFICATION_REQUIRED`) — narrowed strictly to **native FreeBSD** after live external lab qualification ([`#40` Linux/OpenBSD](https://github.com/ndx-au/ndx-ip/issues/40#issuecomment-8089431073), [`#40` macOS](https://github.com/ndx-au/ndx-ip/issues/40#issuecomment-8089769470)):
    - **Completed & verified PASS:**
      1. **Drill 1 (`3683ab9`):** 5-host Linux `x86_64` lab with separate OS accounts (`UID A`, `UID B`, `UID C` rejected `EACCES`), live 3-node Mode 2 Raft leader failover (`voter 1` -> `voter 2`), and 2-of-3 quorum-loss control (`HTTP 409`).
      2. **Drill 2 (`3683ab9`):** 4-host Linux `x86_64` lab with direct UDP disabled through `ndx-relay`, Mode 2 `/v3/mappings` dynamic handles, live `SIGHUP` revocation (`active_sessions 3 -> 2`, `DENIED: relay` on reconnect, unaffected peer `HTTP 200`), and `SIGTERM` `DRAIN` + automatic reconnect (`HTTP 200`).
      3. **Drill 3 — OpenBSD 8.0 `amd64` (`go1.27.1`, `3683ab9`):** `TestSocket/peer-credentials` and all 23 test packages (`CGO_ENABLED=0 go test -count=1 ./...`) passed (`0` failures, `0` skips).
      4. **Drill 3 — macOS `darwin/arm64` (`Darwin 27.3.0`, `go1.27.5`, `56fb72b`):** `TestSocket/peer-credentials` (`0.543s`) and all 23 test packages (`CGO_ENABLED=0 go test -count=1 ./...`) passed (`0` failures, `0` skips).
    - **Remaining open:** Native **FreeBSD** execution of `sh tools/qualification/drill3_native_bsd_macos.sh`.
  - **Work completed around it (initiative):** Delivered and independently verified all locally testable `P13` slices (`P13-S01` `#37`, `P13-S02` `#38`, `P13-S03` `#39`), fixed all three Pass 1 local defects (`F01`, `F02`, `F03`), resolved the intermittent `bbolt` midpoint-XOR flake in `directory/snapshot/stream_test.go` (`3683ab9`), and completed external lab qualification for Drills 1, 2, Drill 3 OpenBSD 8.0, and Drill 3 macOS `darwin/arm64`.
  - **Action required to unblock:** Execute `sh tools/qualification/drill3_native_bsd_macos.sh` on a native FreeBSD host, post sanitized evidence on `#40`, append `.progress/milestone/M007.006.<descriptor>.md`, close `#40`, and run `$ndx-verify-phase P13` to verify `F04`, close `#41`, and delete `phase-fix-P13.md`.

- **B02** (`Permissions/Credentials` — Repository Governance)
  - **Scope:** Repository publication & release tagging · [PR #7](https://github.com/ndx-au/ndx-ip/pull/7)
  - **Details:** `main` is protected by organization ruleset `Agent public deny` (pull requests required), and cutting a public `v0.1.0` Git tag / GitHub Release requires human authorization.
  - **Work completed around it (initiative):** All commits were signed with NDX Agent SSH identity and pushed cleanly to `origin/overhaul/roadmap-m5-m7` updating [PR #7](https://github.com/ndx-au/ndx-ip/pull/7) with green CI (`Go checks` + `CodeQL`). `tools/release.sh` and `.github/workflows/release.yml` were verified end-to-end without pushing any Git tag.
  - **Action required to unblock:** Human review and merge of [PR #7](https://github.com/ndx-au/ndx-ip/pull/7) into `main`; once `B01` (`F04`) is closed and `P13` is `PHASE_CLEAN`, tag and publish `v0.1.0` via `.github/workflows/release.yml`.

## Retained `phase-fix-Pxx.md` files

- `phase-fix-P13.md` — Pass 2 (`local_code_defects: 0`, `external_blockers: 1`: open `[ ] F04` external qualification on `#40` & `#41`; `[x] F01`, `[x] F02`, `[x] F03` verified fixed).

## Recommended resume order

1. **Review & merge [PR #7](https://github.com/ndx-au/ndx-ip/pull/7)** into `main` (all local engineering across `P08`–`P13` is verified clean with green CI and zero local defects).
2. **Run remaining Drill 3 native FreeBSD qualification** (`B01` / `F04`) using `sh tools/qualification/drill3_native_bsd_macos.sh` per [docs/qualification-drills.md](docs/qualification-drills.md) and post sanitized evidence on [`#40`](https://github.com/ndx-au/ndx-ip/issues/40) (Drills 1, 2, Drill 3 OpenBSD 8.0, and Drill 3 macOS `darwin/arm64` are already verified PASS).
3. **Run `$ndx-verify-phase P13`** with an independent reviewer to verify `F04`, close `#40` and `#41`, delete `phase-fix-P13.md`, and mark `P13` / Milestone `M7` complete in `ROADMAP.state.json`.
4. **Run `$ndx-dev-qa`** for whole-project post-run QA, then tag `v0.1.0` to trigger reproducible static release publication via `.github/workflows/release.yml`.
