---
title: "External Qualification Drills"
description: "Operator runbook for executing separate-UID broker isolation, multi-host NAT relay traversal, and native OpenBSD/FreeBSD/macOS qualification drills."
type: Playbook
tags: [ndx-ip, qualification, security, operations, bsd, macos]
status: stable
---

<!-- ndx-ste-mode: procedure -->

# External Qualification Drills

This playbook defines the three external-environment qualification drills required to
validate `ndx-ip` beyond single-host Linux CI:

1. **Drill 1 — Separate-UID `ndx-netd` + live Mode 2 Raft failover** (`tools/qualification/drill1_separate_uid_failover.sh`)
2. **Drill 2 — Multi-host NAT traversal via `ndx-relay`** (`tools/qualification/drill2_multihost_nat_relay.sh`)
3. **Drill 3 — Native OpenBSD, FreeBSD, and macOS (`darwin/arm64`) test suites** (`tools/qualification/drill3_native_bsd_macos.sh`)

All commands below use placeholder hostnames and RFC 5737 documentation IP addresses.
Never commit private hostnames, internal IP addresses, or credentials into qualification reports.

## Prerequisites

- Verified reproducible release binaries built with `tools/release.sh` (see `deploy/README.md`).
- **Drill 1:** One multi-account Unix host with three distinct OS accounts (`UID A` for `ndx-netd`, `UID B` authorized via `--uid`, and `UID C` unauthorized) and a live 3-node Mode 2 `ndx-ipd` cluster.
- **Drill 2:** Two NATted hosts with direct UDP blocked between them plus a reachable `ndx-relay` host configured with `--diagnostics-spki` and `--log-format json`.
- **Drill 3:** Native OpenBSD, FreeBSD, and macOS (`darwin/arm64`) hosts with Go 1.27+ installed.

## Drill 1: Separate-UID `ndx-netd` + Mode 2 Raft Failover

1. Deploy a 3-node Mode 2 `ndx-ipd` cluster using `deploy/` templates (see [Directory HA and DNS tutorial](directory-ha-dns-tutorial.md)).
2. Start `ndx-netd` as `UID A` (`ndx-netd`) with `--uid <UID_B>`, `--socket /run/ndx-netd/broker.sock`, `--metrics-listen 127.0.0.1:9100`, and `--log-format json`.
   - `broker.ListenUnix` (`broker/socket.go`) sets `broker.sock` to mode `0600` and calls `os.Chown` to assign socket ownership to `--uid <UID_B>` whenever `UID B != UID A`.
   - On Linux (`systemd`), ensure `UID A` has `CAP_CHOWN` (`CapabilityBoundingSet=CAP_CHOWN` and `AmbientCapabilities=CAP_CHOWN`, as in `deploy/systemd/ndx-netd.service`). On BSD hosts, provision the privilege required for `os.Chown` when running separate-UID local sockets (see `deploy/README.md`).
3. Ensure `/var/lib/ndx-netd` (`0700`) and `state.json` (`0600`) are owned exclusively by `UID A`, and `/run/ndx-netd` (`0750`, owned by `UID A:<client-group>`, never group/world-writable) grants group traversal to `UID B` only. `UID C` is rejected by `0600` `UID B`-owned `broker.sock` and by kernel peer-credential verification (`SO_PEERCRED` / `LOCAL_PEERCRED` / `getpeereid`).
4. Execute Drill 1 (uses `sudo`, `doas`, or portable `su` to run probes as `UID B` and `UID C`):

```sh
NDX_BROKER_SOCKET=/run/ndx-netd/broker.sock \
NDX_CLIENT_USER=app-client \
NDX_UNAUTH_USER=unauth-user \
NDX_PROVIDER_NAME=provider.default.ndx.internal \
NDX_NETD_METRICS_URL=http://127.0.0.1:9100/metrics \
NDX_IPD_METRICS_URL=https://192.0.2.11:9443/v3/metrics \
NDX_IPD_CURL_ARGS="--tlsv1.3 --cacert /path/ca.pem --cert /path/admin.pem --key /path/admin.key" \
NDX_LEADER_STOP_CMD="systemctl stop ndx-ipd@leader" \
  tools/qualification/drill1_separate_uid_failover.sh
```

### Required Known-Bad Controls (Drill 1)

- **Separate-UID rejection:** `UID C` attempting `GET /broker/v1/identity` over `broker.sock` must fail closed via kernel peer-credential checks (`SO_PEERCRED` / `LOCAL_PEERCRED` / `getpeereid`).
- **Quorum loss:** Stopping 2 of 3 Mode 2 Raft voters must cause write mutations (`POST /v3/records`) to fail closed (`409` / timeout) until quorum is restored.

## Drill 2: Multi-Host NAT Traversal via `ndx-relay`

1. Place Host 1 (client `ndx-netd`) and Host 2 (provider overlay) behind distinct NAT firewalls with direct UDP blocked between them.
2. Start `ndx-relay` on Host 3 (`203.0.113.10:8443`) with `--diagnostics-spki <ADMIN_SPKI_HEX>` and `--log-format json`.
3. Verify direct UDP is blocked, then run Drill 2 from Host 1:

```sh
NDX_BROKER_SOCKET=/run/ndx-netd/broker.sock \
NDX_PROVIDER_NAME=provider.default.ndx.internal \
NDX_RELAY_METRICS_URL=https://203.0.113.10:8443/metrics \
NDX_RELAY_CERT=/etc/ndx-ops/diag.pem \
NDX_RELAY_KEY=/etc/ndx-ops/diag.key \
NDX_RELAY_CA=/etc/ndx-ops/relay-ca.pem \
NDX_RELAY_RELOAD_CMD="ssh ops@203.0.113.10 'sudo systemctl reload ndx-relay'" \
NDX_RELAY_DRAIN_CMD="ssh ops@203.0.113.10 'sudo systemctl restart ndx-relay'" \
  tools/qualification/drill2_multihost_nat_relay.sh
```

### Required Known-Bad Controls (Drill 2)

- **Targeted revocation on `SIGHUP`:** Replacing `trust.json` with a snapshot revoking one test peer and sending `SIGHUP` must advance `ndx_relay_trust_revision`, drop the revoked peer's tunnel, and keep unaffected relayed peers connected.
- **Graceful `SIGTERM` drain:** Stopping `ndx-relay` must emit `DRAIN` frames (`ndx_relay_draining 1` / JSON `relay draining` log) before closing sockets, allowing clients to reconnect cleanly after restart.

## Drill 3: Native OpenBSD, FreeBSD, and macOS Suites

Run the native qualification script on each target operating system:

```sh
tools/qualification/drill3_native_bsd_macos.sh
```

Confirm zero unexpected skips and record:

- Sanitized `uname -sr` and `uname -m`
- `go version` and tested commit SHA (`git rev-parse HEAD`)
- Full pass output of `CGO_ENABLED=0 go test -v -count=1 -run TestSocket ./broker` (which exercises `internal/peercred` platform peer-credential checks; `internal/peercred` has no standalone `*_test.go` files)
- Full pass output of `CGO_ENABLED=0 go test -count=1 ./...`

## Evidence Recording Template

Attach sanitized results to the tracking qualification issue and log a `.progress/` entry:

```markdown
### External Qualification Report — <YYYY-MM-DD>
- **Tested commit SHA:** `<40-char SHA>`
- **Drill 1 (Separate-UID + Mode 2 Failover):**
  - Host OS: `<uname -sr>`
  - Pre/post failover `ndx_ipd_raft_leader_id`, `ndx_ipd_raft_applied_index`, `ndx_netd_generation`
  - Known-bad control (UID C rejected): PASS (`<observed error>`)
  - Known-bad control (2-of-3 quorum loss blocks mutations): PASS
- **Drill 2 (Multi-Host NAT via `ndx-relay`):**
  - Relayed RPC with direct UDP blocked: PASS
  - `SIGHUP` trust reload (`ndx_relay_trust_revision` before -> after, revoked peer dropped, unaffected peer stayed up): PASS
  - `SIGTERM` `DRAIN` + reconnect: PASS
- **Drill 3 (Native OS Suites):**
  - OpenBSD (`<uname -sr>`, `<go version>`): PASS (0 unexpected skips)
  - FreeBSD (`<uname -sr>`, `<go version>`): PASS (0 unexpected skips)
  - macOS (`<uname -sr>`, `<go version>`): PASS (0 unexpected skips)
```
