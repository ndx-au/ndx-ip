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

Package the resulting records with the `enrollment.Pin` (`OnlineMode: 1` or `2`), `DirectorySeed`, PEM `CA`, `Admins` SPKI hex digests, `Viewers` map (`SPKI -> ndi:`), and optional `DNSViewer` into `bootstrap.json`.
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
Every HTTP/2 connection to `ndx-ipd` requires mutual TLS 1.3 with `X25519MLKEM768` or `SecP384r1MLKEM1024`.
`ndx-ipd` validates bootstrap roles and signing identity before opening durable storage.
Server, client, and voter TLS certificates reload atomically on new handshakes via `ReloadingTLS` while preserving the provisioned SPKI.
Authorized callers query `GET /v3/diagnostics` for directory lifecycle metadata.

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
When a generation advances (such as a peer revocation), `ApplyView` persists the new trust pin, drops obsolete sessions, and activates the replacement peer table.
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

Read [ADR 0002](decisions/0002-directory-publication.md) for consensus and archive guarantees.
