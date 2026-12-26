---
title: "Directory HA and DNS tutorial"
description: "Deploy Mode 1 standalone and Mode 2 Raft ndx-ipd clusters with live ZoneDelta streams and *.ndx.internal DNS."
type: Guide
tags: [ndx-ip, ndx-ipd, raft, dns, directory, tutorial, mode-1, mode-2]
status: stable
---

<!-- ndx-ste-mode: description -->

# Directory HA and DNS tutorial

This tutorial covers Mode 1 (single-node `ndx-ipd`) and Mode 2 (three-node or five-node `etcd/raft` `ndx-ipd`) deployments with live revocation streaming and authoritative `*.ndx.internal` DNS.

## Use cases

Online directory modes solve three fleet-scale requirements:

- Sub-second revocation: compromised nodes lose active sessions within milliseconds across all peers via `GET /v3/stream`.
- Multi-region resilience: a three-node Mode 2 cluster tolerates one voter outage while preserving quorum reads and monotonic history.
- Split-horizon internal DNS: hosts query `worker.ops.ndx.internal` over local UDP or TCP DNS with exact `NXDOMAIN` and `NODATA` semantics.

## Step 1: Prepare online bootstrap records

Generate the initial Mode 1 or Mode 2 public records on the offline provisioning host using `Network.OnlineRecords`.
Keep all root, site, and device private seeds on the provisioning host.
The `ndx-ipd` daemon receives the directory signing seed, mutual TLS credentials, and public signed envelopes only.

```go
package main

import (
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
)

func buildInitialOnlineSet(netw *enrollment.Network, mode w.Mode) ([][]byte, error) {
	now := uint64(time.Now().Unix())
	var zeroPrev w.ID
	return netw.OnlineRecords(mode, 1, zeroPrev, nil, now)
}
```

Package the resulting records with the `enrollment.Pin` (`OnlineMode: 1` or `2`), `DirectorySeed`, PEM `CA`, `Admins` SPKI hex digests, optional `Viewers` map (`SPKI -> ndi:`), and optional `DNSViewer` into `bootstrap.json`.
Store `bootstrap.json` with mode `0600` owned by the `ndx-ipd` daemon UID; `ndx-ipd` enforces `0600` permissions, owner-UID checks, and strict JSON (`DisallowUnknownFields`) before opening durable storage.
See [`cmd/ndx-ipd/README.md`](../cmd/ndx-ipd/README.md) for the exact JSON field schema.

## Step 2: Run Mode 1 standalone ndx-ipd

<!-- ndx-ste-mode: procedure -->

1. Create a private data directory with mode `0700`:

```sh
mkdir -m 0700 /var/lib/ndx-ipd
```

2. Start `ndx-ipd` in Mode 1 with local IPv6 loopback DNS enabled:

```sh
./bin/ndx-ipd serve \
  --mode 1 \
  --data-dir /var/lib/ndx-ipd \
  --listen '[::1]:9443' \
  --dns-listen '[::1]:5353' \
  --tls-cert /etc/ndx-ipd/server.pem \
  --tls-key /etc/ndx-ipd/server.key \
  --bootstrap /etc/ndx-ipd/bootstrap.json
```

<!-- ndx-ste-mode: description -->

Omit `--dns-listen` when you do not need a local DNS listener.
Pass `--log-format <text|json>` and `--log-level <debug|info|warn|error>` to configure structured `log/slog` output.
Every HTTP/2 connection to `ndx-ipd` requires mutual TLS 1.3 with `X25519MLKEM768` or `SecP384r1MLKEM1024`.
`ndx-ipd` validates bootstrap permissions (`0600`, owner UID), strict JSON fields, roles, and signing identity before opening durable storage.
Server, client, and voter TLS certificates reload atomically on new handshakes via `internal/tlsreload` while preserving the provisioned SPKI.
Authorized callers query `GET /v3/diagnostics` for directory lifecycle metadata and `GET /v3/metrics` for Prometheus `0.0.4` metrics (`ndx_ipd_generation`, `ndx_ipd_raft_leader_id`, `ndx_ipd_raft_applied_index`, `ndx_ipd_active_streams`, and TLS expiry gauges).
For long-lived clusters past `5,000+` generations, compacted dual-root-signed `AuthorityCheckpoint` epochs keep cold sync `O(1)` in history length while preserving every cumulative `Denied` entry, `Floor`, and tombstone proof (see [ADR 0004](decisions/0004-compacted-checkpoints-and-dynamic-directory.md)).

## Step 3: Run a Mode 2 three-node Raft cluster

<!-- ndx-ste-mode: procedure -->

1. Provision identical `bootstrap.json` files (including the `Voters` map of Raft ID to distinct certificate SPKI digest) on all three voters.
2. Start voter 1, voter 2, and voter 3 with distinct `--raft-id`, `--data-dir`, and mutual TLS certificates:

```sh
./bin/ndx-ipd serve \
  --mode 2 \
  --raft-id 1 \
  --raft-peers '1=dir1.example:9443,2=dir2.example:9443,3=dir3.example:9443' \
  --data-dir /var/lib/ndx-ipd-1 \
  --listen ':9443' \
  --dns-listen '[::1]:5353' \
  --tls-cert /etc/ndx-ipd/dir1.pem \
  --tls-key /etc/ndx-ipd/dir1.key \
  --bootstrap /etc/ndx-ipd/bootstrap.json
```

<!-- ndx-ste-mode: description -->

Each Mode 2 voter runs a quorum read barrier before serving fresh views.
Keep the bbolt archive database and Raft log database together in the voter's data directory.
When all voters match an applied prefix, the leader coordinates safe Raft WAL compaction while retaining at least 16 entries for replication.
Offline voters still catch up from the retained log without unauthenticated remote snapshots.
Each commit updates an authenticated tip record so `Store.Open` verifies the last transition in constant time, and `Store.VerifyArchive` runs a full genesis-to-tip audit on demand.

## Step 4: Stream live ZoneDelta updates into an overlay

Clients connect to `GET /v3/stream?minimum_generation=N` over mutual hybrid TLS 1.3 and pass every complete framed update to `engine.ApplyView`.
`snapshot.Follow` frames each record with a four-byte big-endian length and invokes the callback whenever a signed `PeerView` completes an update.

```go
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"

	"github.com/ndx-au/ndx-ip/directory/consensus"
	"github.com/ndx-au/ndx-ip/directory/snapshot"
	"github.com/ndx-au/ndx-ip/overlay/transport"
)

func followDirectory(
	ctx context.Context,
	streamURL string,
	clientCert tls.Certificate,
	caPool *x509.CertPool,
	engine *transport.Engine,
) error {
	var p http.Protocols
	p.SetHTTP2(true)
	hc := &http.Client{
		Transport: &http.Transport{
			Protocols:       &p,
			TLSClientConfig: consensus.TLS(clientCert, caPool),
		},
	}
	return snapshot.Follow(ctx, hc, streamURL, func(raw [][]byte) error {
		return engine.ApplyView(raw)
	})
}
```

For renewals within the same generation (`PeerView` refresh without graph changes), `Engine.ApplyView` preserves existing connections.
When a generation advances (such as a peer revocation), `ApplyView` persists the new trust pin and diffs active peers, flows, and sessions so unaffected peers stay connected while revoked or modified peers terminate immediately.
If online equivocation (`EQUIVOCATION`) or local-device revocation (`REVOKED`) occurs, `ApplyView` persists the quarantined or revoked pin and blocks traffic fail-closed.
For multi-endpoint Mode 2 failover, wrap `snapshot.Follow` with `snapshot.Supervisor` using a fixed `Streams` list, a persisted `MinimumGeneration` floor, and 50-second stall detection.
Terminal trust, revocation, rollback, or quarantine errors stop the supervisor without retry.

## Step 5: Publish updates and forward-only rollbacks

Authorized admin certificates publish complete replacement graphs to `POST /v3/records?expected_generation=N`.
Every submission must include the next linked `AuthorityCheckpoint` (generation `N+1`) and all prior signed `RevocationTombstone` records.

To revert an operational configuration error safely without weakening revocation history, publish a newly signed generation `N+1` graph to `POST /v3/rollback?expected_generation=N&target=K`.
Forward-only rollback restores earlier names or services while preserving every tombstone, denial, and monotonic sequence floor.

## Step 6: Split DNS and serve-stale vs authorization

Configure your host resolver (such as `systemd-resolved` or `unbound`) to forward `ndx.internal.` queries to `[::1]:5353`.
`ndx-ipd` serves viewer-scoped `AAAA` and `SRV` records with exact `NXDOMAIN` (unknown owner) and `NODATA` (known owner, absent record type) responses.

If the directory stream disconnects and `DNSStaleGrace` (up to `300s`) is configured:

- Positive DNS answers remain available with `TTL 0` during the grace window for troubleshooting and discovery.
- Service admission (`Engine.Dial`, `Engine.Listen`, `resolver.Lookup`) fails closed immediately when the view expires.

Read [ADR 0002](decisions/0002-directory-publication.md) and [ADR 0004](decisions/0004-compacted-checkpoints-and-dynamic-directory.md) for consensus, compacted checkpoint, and archive guarantees.

## Step 7: Dynamic viewers, live relay mappings, and admin rotation

`ndx-ipd` derives active viewer TLS SPKIs directly from verified `IPNodeRecord.TLS` digests in `directory.db`.
`bootstrap.Viewers` is optional; enrolling a new device through `POST /v3/records` immediately authorizes its certificate SPKI without restarting `ndx-ipd`, and revoking a device immediately denies future `/v3/view`, `/v3/stream`, and `/v3/diagnostics` requests with HTTP `403`.

Authorized admins can also update short-lived relay handle mappings and rotate admin SPKIs live without restarting `ndx-ipd`:

- `POST /v3/mappings` (`{"mappings":[...]}`): replicates updated short-lived relay handle mappings across Mode 1 or Mode 2 without advancing signed directory `Generation`, immediately pushing refreshed `PeerView.Handles` to active `/v3/stream` subscribers.
- `POST /v3/admins` (`{"admins":["<64-hex-spki>",...]}`): replicates a non-empty list of distinct non-zero admin SHA-256 SPKI digests, immediately authorizing new admins and rejecting removed admins with HTTP `403`.

## Step 8: Mode 2 voter replacement and backup/restore runbook

Use single-step overlapping-majority replacement (`3 -> 4 -> 3` or `5 -> 6 -> 5`) to replace a failed or retiring Mode 2 Raft voter without downtime or unauthenticated snapshots.
Never reduce a live cluster below 3 voters, and never copy `raft.db` from one voter to another.

<!-- ndx-ste-mode: procedure -->

### Online backup and archive verification

1. Take a consistent read-only `bbolt` backup from a healthy voter using `Store.Backup(dstPath)` (writes a private `0600` temp file in the destination directory and renames atomically).
2. Verify the backup independently before moving or restoring it by opening it with `state.Open` and calling `Store.VerifyArchive()`.
3. Keep the backup restricted to mode `0600` on private storage. Never overwrite a live voter's `directory.db` with an older backup.

### Replace a failed Mode 2 voter (`{1,2,3} -> {1,2,3,4} -> {1,2,4}`)

1. Confirm that the remaining healthy voters (`1` and `2`) hold quorum (`GET /v3/diagnostics` reports an active `raft_leader` and consistent `generation`).
2. Permanently stop and fence the failed voter (`3`).
3. Prepare the replacement host (`4`) with a unique Raft ID (`4`), a distinct mutual TLS certificate (`dir4.pem` / `dir4.key`), and a `0700` data directory (`/var/lib/ndx-ipd-4`):
   - **If the cluster WAL has compacted past index 1:** seed `/var/lib/ndx-ipd-4/directory.db` with a fresh `Store.Backup` taken from the healthy leader and verified with `Store.VerifyArchive()`. Leave `raft.db` absent.
   - **If the cluster WAL still retains index 1:** leave both `directory.db` and `raft.db` absent so voter `4` catches up purely by log replay.
4. Start the replacement voter with `--raft-join` and `--raft-id 4` (listing existing voters and voter `4` in `--raft-peers` and `bootstrap.Voters`):

```sh
./bin/ndx-ipd serve \
  --mode 2 \
  --raft-id 4 \
  --raft-join \
  --raft-peers '1=dir1.example:9443,2=dir2.example:9443,3=dir3.example:9443,4=dir4.example:9443' \
  --data-dir /var/lib/ndx-ipd-4 \
  --listen ':9443' \
  --tls-cert /etc/ndx-ipd/dir4.pem \
  --tls-key /etc/ndx-ipd/dir4.key \
  --bootstrap /etc/ndx-ipd/bootstrap-join.json
```

5. As an authenticated admin, add voter `4` (`3 -> 4`) through `POST /v3/voters` on the healthy cluster:

```json
{"action":"add","id":4,"host":"dir4.example:9443","pin":"<voter-4-sha256-spki-hex>"}
```

6. Verify that voter `4` catches up and serves quorum-backed reads (`GET /v3/diagnostics` and `GET /v3/view` on voter `4` return HTTP `200` at the current `generation`).
   For post-compaction catch-up, voter `4` accepts an authenticated `MsgSnap` only from a pinned cluster voter and only when the snapshot generation matches its locally verified `directory.db` generation.
7. As an authenticated admin, remove failed voter `3` (`4 -> 3`) through `POST /v3/voters`:

```json
{"action":"remove","id":3}
```

8. Verify that voter `3` is immediately rejected on `/raft` with HTTP `403`, new commits replicate across `{1,2,4}`, and restarting any surviving voter restores the persisted `{1,2,4}` `ConfState` cleanly from `raft.db`.

### Failure handling

- **Archive generation mismatch:** If a write committed on the leader between `Store.Backup` and `POST /v3/voters` (`add`), voter `4` rejects the mismatched `MsgSnap` fail-closed. Stop voter `4`, delete its uninitialized `raft.db`, re-seed `directory.db` from a fresh verified `Store.Backup` during a quiet write window, and restart voter `4`.
- **Corrupted backup:** `Store.VerifyArchive()` or `state.Open` fails closed before joining; discard the backup and take a fresh `Store.Backup` from a verified healthy voter.
- **Invalid membership transition:** Attempting to remove a voter at size `3`, exceed `6` voters, or add a duplicate ID or SPKI returns HTTP `409` and leaves active membership unchanged.
