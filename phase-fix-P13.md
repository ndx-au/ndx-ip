# Phase Fix Ledger — P13

- **Phase:** `P13` — Structured observability, reproducible releases, and thin broker SDKs
- **Pass:** 2
- **Reviewed UTC:** 2026-12-26T07:31:00Z
- **Reviewed revision:** `75504e549da1ca839f525efe8b073ce99f158404` (`overhaul/roadmap-m5-m7`; Fix Pass 1 commit `c0e97ef0a6d2cf453cf8397fbfd4932e19ee9939`)
- **Verdict:** `NEEDS_FIXES` (`local_code_defects: 0`, `external_blockers: 1`)
- **Summary:** 1 open (0 local code/packaging/script defects + 1 external qualification blocker) · 3 verified fixed · 0 regressed

## Slice audit

| Slice | Issue | GitHub state | Tested rev | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| `P13-S01` | `#37` | CLOSED (`completed`) | `c0e97ef` / `75504e5` | PASS | `F01` verified fixed (`os.MkdirTemp("", "n")` + `0700` + `s.sock` in `metrics_test.go` and `sdk_integration_test.go`); `go test -count=5 ./cmd/ndx-netd` (`44.531s`), full `go test -json ./...`, and `-race` all pass under a 49-character `TMPDIR`. |
| `P13-S02` | `#38` | CLOSED (`completed`) | `c0e97ef` / `75504e5` | PASS | `F02` verified fixed (`CapabilityBoundingSet=CAP_CHOWN` + `AmbientCapabilities=CAP_CHOWN` on `ndx-netd.service` only, empty caps on `ndx-ipd.service`/`ndx-relay.service`, accurate `0600` / `os.Chown` / Linux+BSD docs in `deploy/README.md`, and isolated known-bad controls failing `tools/test_release.py`). |
| `P13-S03` | `#39` | CLOSED (`completed`) | `c0e97ef` / `75504e5` | PASS | Zero-dep Python (`4/4`) and TypeScript (`4/4`) SDKs pass all 28 `broker/testdata/protocol.json` and 34 `ingress/phc/testdata/frames.json` vectors, plus live `TestBrokerSDKIntegration` under 49-char `TMPDIR`. |
| `P13-S04` | `#40` | OPEN | `c0e97ef` / `75504e5` | BLOCKED (external) | `F03` verified fixed (Criterion 1 local scripts & runbook clean: POSIX `shell_quote_args` `su` fallback, `./broker -run TestSocket`, `CAP_CHOWN` docs, `shellcheck` 0 warnings). Criteria 2–5 remain honestly externally blocked (`F04`). |
| `P13-S05` | `#41` | OPEN | `75504e5` | BLOCKED (external) | All local code, packaging, SDK, telemetry, race, and CI gates pass (`local_code_defects: 0`); remains OPEN pending operator-owned external qualification (`F04`). |

## Open findings

### Local code, packaging, and script defects (`local_code_defects: 0`)

_(None — all Pass 1 local defects `F01`, `F02`, and `F03` verified fixed in Pass 2 with zero regressions and zero new defects.)_

### External-qualification blockers (`external_blockers: 1`, operator-owned)

- [ ] **F04** (`Blocker` — `EXTERNAL_QUALIFICATION_REQUIRED`) — **Slice:** `P13-S04` (`#40`) & `P13-S05` (`#41`) · **Ref:** `ROADMAP.md` P13 Exit Gates / `#40` Criteria 2–5
  - **First seen:** Pass 1 (`eec11b799bd3bac5b798aac5e9114470623ad172`) · **Last checked:** Pass 2 (`75504e549da1ca839f525efe8b073ce99f158404`)
  - **Defect:** Operator-owned external qualification execution has not yet been run for `#40` Criteria 2–5:
    - Drill 1: multi-account separate-UID Unix host (`UID A`, `UID B`, `UID C`) against a live 3-node Mode 2 Raft cluster undergoing leader failover + 2-of-3 quorum-loss control.
    - Drill 2: distinct NATted hosts/networks with direct UDP blocked via `ndx-relay`, live `SIGHUP` trust reload revoking one peer while keeping an unaffected peer up, and `SIGTERM` graceful `DRAIN` reconnect.
    - Drill 3: native OpenBSD, native FreeBSD, and native macOS (`darwin/arm64`) `CGO_ENABLED=0 go test -v -count=1 -run TestSocket ./broker` and `CGO_ENABLED=0 go test -count=1 ./...`.
  - **Reproduce:** Single-account Linux workspace lacks multi-account UID privileges, distinct NATted hosts, and native BSD/macOS hardware; `#40` and `#41` honestly remain OPEN with zero fabricated results.
  - **Expected vs observed:** Expected real sanitized external execution evidence on `#40` and in `.progress/` before closing `#40`, `#41`, and `P13`. Observed: honestly open pending operator execution.
  - **Required to close:** Operator executes Drills 1–3 per `docs/qualification-drills.md`, posts sanitized evidence on `#40`, appends a `.progress/milestone/M007.*.md` entry, and runs final `ndx-verify-phase P13`.

## Verified fixed (awaiting full phase clearance)

- [x] **F01** — Verified fixed in Pass 2 at `75504e549da1ca839f525efe8b073ce99f158404` (`c0e97ef0a6d2cf453cf8397fbfd4932e19ee9939`): `cmd/ndx-netd/metrics_test.go` and `cmd/ndx-netd/sdk_integration_test.go` allocate short `0700` socket parent dirs via `os.MkdirTemp("", "n")` + `s.sock` (cleaned via `t.Cleanup`). Independently passed `CGO_ENABLED=0 go test -count=5 ./cmd/ndx-netd` (`44.531s`), full `CGO_ENABLED=0 go test -json -count=1 ./... | python3 -B tools/check_go_test_events.py`, and `CGO_ENABLED=1 go test -race -count=1 ./internal/... ./broker/... ./cmd/...` under an explicit 49-character `TMPDIR` (verifying headroom below macOS's 103-byte `sun_path` limit).
- [x] **F02** — Verified fixed in Pass 2 at `75504e549da1ca839f525efe8b073ce99f158404` (`c0e97ef0a6d2cf453cf8397fbfd4932e19ee9939`): `deploy/systemd/ndx-netd.service` grants minimal `CapabilityBoundingSet=CAP_CHOWN` and `AmbientCapabilities=CAP_CHOWN` while `ndx-ipd.service` and `ndx-relay.service` retain strictly empty capability lines; `deploy/README.md` accurately documents `0600` `<client-uid>` (`--uid`) ownership via `broker.ListenUnix` `os.Chown`, Linux `CAP_CHOWN`, and BSD privilege notes (no `0666`); isolated `git archive` known-bad controls confirmed both empty capabilities on `ndx-netd.service` and non-empty capabilities on `ndx-ipd.service` fail `tools/test_release.py`.
- [x] **F03** — Verified fixed in Pass 2 at `75504e549da1ca839f525efe8b073ce99f158404` (`c0e97ef0a6d2cf453cf8397fbfd4932e19ee9939`): `tools/qualification/drill1_separate_uid_failover.sh` replaces broken `su -s ... -c "$*"` with `sudo -u` -> `doas -u` -> portable `su "$target_user" -c "exec $(shell_quote_args "$@")"` (verified in isolated POSIX `/bin/sh` control preserving multi-line single/double quotes, `$HOME`, backticks, backslashes, trailing `'`, empty args, and `-n`, plus missing-switcher fail-closed control); `tools/qualification/drill3_native_bsd_macos.sh` and `docs/qualification-drills.md` align Step 1 to `CGO_ENABLED=0 go test -v -count=1 -run TestSocket ./broker` (independently run: `TestSocket` + `TestSocket/peer-credentials` PASS in `0.019s`) and document `CAP_CHOWN` / `0600` `UID B` socket ownership; `sh -n` and `shellcheck -s sh` pass with 0 warnings.

## Exit gate & known-bad control log (Pass 2)

| Gate | Passing check | Known-bad control | Expected vs observed failure | Result |
| --- | --- | --- | --- | --- |
| Formatting, vet, static build & CI | `gofmt -l .` (clean), `CGO_ENABLED=0 go vet ./...`, `CGO_ENABLED=0 go build ./...`, `CGO_ENABLED=1 go test -race -count=1 ./internal/... ./broker/... ./cmd/...` (0 races), GitHub Actions `Go checks` `success` for `c0e97ef` (`#51913903783`, `#51913909444`) and `75504e5` (`#51914650314`, `#51914654613`), all commits signed `NDX Agent <agents@ndx.video> G`, 0 tags, 0 `__pycache__` | N/A | N/A | PASS |
| `P13-S01` (`F01`) Telemetry & 49-char `TMPDIR` `sun_path` safety | `TMPDIR` (49 chars): `CGO_ENABLED=0 go test -count=5 ./cmd/ndx-netd` (`44.531s`), full `CGO_ENABLED=0 go test -json -count=1 ./... \| python3 -B tools/check_go_test_events.py` (0 failures, 0 forbidden skips) | Pass 1 reproduced `bind: invalid argument` under 27+/49-char `TMPDIR`; Pass 2 verifies fix eliminates `sun_path` overflow across 5 repeated runs + full suite | Expected 5/5 PASS under 49-char `TMPDIR`; observed 5/5 PASS (`44.531s`) | PASS |
| `P13-S02` (`F02`) Reproducible release, systemd `CAP_CHOWN`, & docs | `python3 -B -m unittest discover -s tools -p 'test_*.py' -v` (`15/15` OK, including reproducible `tools/release.sh`, `SHA256SUMS`, `validate_systemd_unit`, and `test_systemd_capability_known_bad_controls`); `sh -n` & `shellcheck -s sh` clean | Isolated `git archive`: (a) clearing `CAP_CHOWN` on `ndx-netd.service` -> `tools/test_release.py` FAILED (`CTRL_F02A_EXPECTED_FAIL_OK`); (b) adding `CAP_CHOWN` to `ndx-ipd.service` -> `tools/test_release.py` FAILED (`CTRL_F02B_EXPECTED_FAIL_OK`) | Both mutated unit controls failed `tools/test_release.py` as expected | PASS |
| `P13-S03` Python & TypeScript `/broker/v1/` SDKs | `python3 -B -m unittest discover -s sdk/python -p 'test_*.py' -v` (`4/4` OK), `node --test sdk/typescript/test/*.test.ts` (`4/4` OK), live `TestBrokerSDKIntegration` PASS under 49-char `TMPDIR` | Covered by negative protocol vectors (28 broker + 34 PNX1), client-side C1/C2 checks, 2 MiB `413 LIMIT` cap, and live broker rejection tests | All positive and negative controls passed/rejected as expected | PASS |
| `P13-S04` (`F03` local / `F04` external) Qualification scripts & external execution | `tools/test_qualification.py` (`5/5` OK), `sh -n` & `shellcheck -s sh` clean (0 warnings), `CGO_ENABLED=0 go test -v -count=1 -run TestSocket ./broker` PASS (`0.019s`) | Isolated POSIX `/bin/sh` control for `shell_quote_args` preserved multi-line single/double quotes, `$HOME`, backticks, backslashes, trailing `'`, `""`, and `-n` (`CTRL_F03_SHELL_QUOTE_ARGS_POSIX_OK`); Linux anti-spoofing guard fails closed on Linux; `#40` & `#41` remain OPEN for unexecuted Criteria 2–5 | Local `F03` controls PASS; external `F04` remains honestly blocked pending operator hardware execution | PASS (local `F03`) / BLOCKED (external `F04`) |
