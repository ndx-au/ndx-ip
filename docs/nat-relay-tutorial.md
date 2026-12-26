---
title: "NAT relay tutorial"
description: "Connect outbound-only peers behind firewalls using ndx-relay over hybrid TLS 1.3 WebSockets and HybridBind."
type: Guide
tags: [ndx-ip, relay, nat, hybrid-bind, tutorial, websocket]
status: stable
---

<!-- ndx-ste-mode: description -->

# NAT relay tutorial

This tutorial shows how to connect `ndx-ip` nodes that sit behind corporate NAT, carrier-grade NAT, or strict outbound-only firewalls.

## Use cases

`ndx-relay` and `HybridBind` solve three common connectivity problems:

- Outbound-only branch sites: edge **NDX Sentinel** hosts open outbound port `443` or `8443` only and accept zero inbound packets.
- Zero-trust relay hosting: an operator places `ndx-relay` on a public cloud VM without exposing customer encryption keys or plaintext payloads.
- Automatic direct-UDP failover: peers use direct UDP when available, fall back to the relay on packet loss, and probe direct recovery every 30 seconds.

## How ndx-relay protects customer data

`ndx-relay` forwards encrypted WireGuard datagrams inside TLS 1.3 WebSockets (`ndx-relay.v1`).
The relay provides two outer layers of defense:

- Outer transport: mandatory hybrid post-quantum TLS 1.3 (`X25519MLKEM768` or `SecP384r1MLKEM1024`) pinned to the relay SPKI digest.
- Inner transport: WireGuard encryption plus end-to-end hybrid post-quantum TLS 1.3 between the peers.

Each client authenticates with a short-lived signed `RelayGrant` (maximum lifetime 60 seconds) and a `RelayProof` bound to the TLS exporter (`EXPORTER-NDX-v3-RelayProof`) and server challenge.
`relay.Client` renews `RelayGrant` proactively before expiry while preserving the 60-second maximum lifetime and keeping the active session handle for the same device and proof key.
The relay stores routing handles in memory only and writes zero packets to disk.

## Step 1: Start ndx-relay

<!-- ndx-ste-mode: procedure -->

1. Compute the relay certificate SPKI SHA-256 hex digest and prepare `trust.json` from the control plane.
2. Start the `ndx-relay` server on a reachable host:

```sh
./bin/ndx-relay serve \
  --listen :8443 \
  --tls-cert /etc/ndx-relay/relay.pem \
  --tls-key /etc/ndx-relay/relay-key.pem \
  --pin <64-HEX-CHAR-SPKI-SHA256> \
  --network <64-HEX-CHAR-NETWORK-ID> \
  --trust /etc/ndx-relay/trust.json \
  --diagnostics-spki <64-HEX-CHAR-ADMIN-SPKI-SHA256> \
  --log-format json \
  --log-level info
```

<!-- ndx-ste-mode: description -->

`trust.json` holds public `relay.Trust` records only: the pinned authority root, operator keys, certificates, kind-39 leases, device genesis records, ordered key rotations, node records, and denied IDs.
Never place private device keys in `trust.json`.
`ndx-relay` compiles `trust.json` into an immutable verified snapshot outside the forwarding lock so per-session admission checks do not block packet forwarding.

Optional flags:

- `--max-connections N`: caps simultaneous WebSocket connections (default `1024`).
- `--diagnostics-spki HEX` (repeatable or comma-separated) and `--diagnostics-ca FILE`: enable mutual hybrid-TLS authenticated `GET /diagnostics` (JSON) and `GET /metrics` (Prometheus `0.0.4`). Both endpoints fail closed (`403`) when no allowlisted SPKI is configured.
- `--log-format <text|json>` and `--log-level <debug|info|warn|error>`: configure structured `log/slog` output.

When a device rotates its identity key, include the ordered `Rotations` slice (`Record`, `Incarnation`, and `Binding`) inside its `relay.Enrollment` entry.
`Trust.Check` verifies the full rotation chain, binds the `IPNodeRecord` incarnation to the latest rotation, and rejects superseded pre-rotation keys.

## Step 2: Connect a Go client and wrap with HybridBind

Each peer creates a `relay.Client`, connects to `wss://<host>/v1/relay`, and obtains an opaque 16-byte session handle.
The control plane distributes each peer's current handle to authorized peers in scoped `PeerView` updates.

Assign each remote peer a distinct synthetic IPv6 address and port in `relay.PeerPath`.
Pass that exact synthetic address in `transport.Config.Endpoints` so `wireguard-go` tracks each peer cleanly even when multiple peers share one relay server.

```go
package main

import (
	"context"
	"net/netip"

	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/overlay/transport"
	"github.com/ndx-au/ndx-ip/relay"
	"golang.zx2c4.com/wireguard/conn"
)

func openRelayedEngine(
	ctx context.Context,
	relayURL string,
	relayPin w.ID,
	deviceKey crypto.KeyPair,
	grantFn func(context.Context) (w.Record, error),
	remoteDevice w.ID,
	remoteHandle w.Nonce,
	directUDP string, // Leave empty for relay-only mode.
	cfg transport.Config,
	bundle []byte,
) (*transport.Engine, *relay.HybridBind, error) {
	rc, err := relay.NewClient(relay.ClientConfig{
		URL:   relayURL, // Must end in /v1/relay with wss:// scheme.
		Pin:   relayPin,
		Key:   deviceKey,
		Grant: grantFn,
	})
	if err != nil {
		return nil, nil, err
	}
	if err := rc.Connect(ctx); err != nil {
		return nil, nil, err
	}

	syntheticPeer := netip.MustParseAddrPort("[fd00::1001]:51820")
	var directBind conn.Bind
	if directUDP != "" {
		directBind = conn.NewDefaultBind()
	}
	hb, err := relay.NewHybridBind(rc, directBind, []relay.PeerPath{
		{
			Address: syntheticPeer,
			Handle:  remoteHandle,
			Direct:  directUDP,
		},
	})
	if err != nil {
		rc.Close()
		return nil, nil, err
	}

	cfg.Bind = hb
	cfg.Endpoints = map[w.ID]netip.AddrPort{
		remoteDevice: syntheticPeer,
	}
	engine, err := transport.Open(cfg, bundle)
	if err != nil {
		hb.Close()
		return nil, nil, err
	}
	return engine, hb, nil
}
```

## Step 3: Hot reload, dynamic peers, and graceful drain

When a peer reconnects to `ndx-relay`, the server assigns a fresh opaque session handle.
Call `hb.UpsertPeer(path)`, `hb.RemovePeer(addr)`, or `hb.UpdateHandle(syntheticPeer, newHandle)` only with endpoints and handles authenticated through your scoped directory view.
Never infer relay handles from unauthenticated packets.

`ndx-relay` supports zero-downtime day-2 operations without restarting the process:

- **TLS certificate hot reload:** `ndx-relay` watches `--tls-cert` and `--tls-key` via `internal/tlsreload` and reloads renewed certificates atomically on new handshakes while preserving the pinned `--pin` SPKI (mismatched SPKI or unreadable files fail closed and retain the previous valid certificate).
- **Live `SIGHUP` trust reload:** Atomically replace `--trust` (`mv trust.json.new trust.json`) and send `SIGHUP` to `ndx-relay`. `Server.SetTrust` compiles and swaps the new trust snapshot, immediately evicting newly revoked peers while keeping unaffected tunnels up. Invalid trust files fail closed, increment `ndx_relay_reload_errors_total`, and preserve the previous valid trust snapshot.
- **Graceful `SIGTERM` / `SIGINT` drain:** On shutdown signal, `ndx-relay` logs `"relay draining"`, sets `ndx_relay_draining 1`, sends bounded `DRAIN` frames to active sessions, and flushes via `DrainAndWait` before closing sockets so clients reconnect cleanly.
- **Authenticated observability:** Query `GET /diagnostics` or scrape `GET /metrics` over mutual hybrid TLS 1.3 using an allowlisted `--diagnostics-spki` client certificate to inspect `ndx_relay_active_sessions`, `ndx_relay_trust_revision`, `ndx_relay_draining`, `ndx_relay_forwarding_drops_total`, and `ndx_relay_reload_errors_total`.

## Failover behavior

`HybridBind` enforces authenticated direct path recovery:

- Direct UDP stays active while authenticated WireGuard handshake responses (type 2) or transport packets (type 4) progress within 5 seconds.
- Cookie replies (type 3) and unverified UDP datagrams never refresh the direct progress timer.
- On direct send failure or timeout, datagrams switch immediately to the encrypted WebSocket relay.
- While relayed, `HybridBind` sends one single direct UDP probe at most once every 30 seconds without duplicating that packet over the relay.

Read [ADR 0001](decisions/0001-relay-bind.md) for the replay-protection analysis behind single-packet probing.
