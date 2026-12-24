---
type: Documentation Bundle
title: ndx-ip Documentation
description: Hierarchical concatenation of the ndx-ip manual and ADRs for NotebookLM.
tags: [ndx-ip, documentation, notebooklm, post-quantum, wireguard]
status: stable
generated:
  by: "process:bundle_docs"
  at: "2026-12-24T04:57:12Z"
sources:
  - id: index
    resource: ../docs/index.md
    title: ndx-ip Manual
  - id: getting-started
    resource: ../docs/getting-started.md
    title: Getting started
  - id: embedded-overlay-tutorial
    resource: ../docs/embedded-overlay-tutorial.md
    title: Embedded overlay tutorial
  - id: nat-relay-tutorial
    resource: ../docs/nat-relay-tutorial.md
    title: NAT relay tutorial
  - id: directory-ha-dns-tutorial
    resource: ../docs/directory-ha-dns-tutorial.md
    title: Directory HA and DNS tutorial
  - id: broker-isolation-tutorial
    resource: ../docs/broker-isolation-tutorial.md
    title: Broker isolation tutorial
  - id: security-recovery-playbook
    resource: ../docs/security-recovery-playbook.md
    title: Security and recovery playbook
  - id: api-reference
    resource: ../docs/api-reference.md
    title: API and CLI reference
  - id: 0001-relay-bind
    resource: ../docs/decisions/0001-relay-bind.md
    title: Relay authentication and endpoint identity
  - id: 0002-directory-publication
    resource: ../docs/decisions/0002-directory-publication.md
    title: Directory publication and recovery
toc:
  - title: ndx-ip Manual
    path: ../docs/index.md
    type: Overview
  - title: Getting started
    path: ../docs/getting-started.md
    type: Guide
  - title: Embedded overlay tutorial
    path: ../docs/embedded-overlay-tutorial.md
    type: Guide
  - title: NAT relay tutorial
    path: ../docs/nat-relay-tutorial.md
    type: Guide
  - title: Directory HA and DNS tutorial
    path: ../docs/directory-ha-dns-tutorial.md
    type: Guide
  - title: Broker isolation tutorial
    path: ../docs/broker-isolation-tutorial.md
    type: Guide
  - title: Security and recovery playbook
    path: ../docs/security-recovery-playbook.md
    type: Playbook
  - title: API and CLI reference
    path: ../docs/api-reference.md
    type: Reference
  - title: Decisions
    children:
      - title: Relay authentication and endpoint identity
        path: ../docs/decisions/0001-relay-bind.md
        type: Decision
      - title: Directory publication and recovery
        path: ../docs/decisions/0002-directory-publication.md
        type: Decision
---

<!-- ndx-ste-mode: description -->

# ndx-ip Manual

`ndx-ip` is the Apache-2.0 Go reference implementation of the NDX Protocol (`v3.0-draft`) IP profile.
It builds a sovereign, capability-gated IPv6 overlay network in pure Go (`CGO_ENABLED=0`) with zero root privileges or kernel TUN drivers.

Every participating host receives a permanent 256-bit cryptographic identity (`ndi:`) and a deterministic RFC 4193 IPv6 ULA address.
All overlay traffic runs inside userspace WireGuard (`wireguard-go` and `gvisor/netstack`) with mandatory hybrid post-quantum TLS 1.3 (`X25519MLKEM768` or `SecP384r1MLKEM1024`).

## Core security properties

`ndx-ip` enforces six design invariants across every deployment mode:

- Customer-owned roots: each organization generates its own Ed25519 and FIPS 204 ML-DSA-87 dual root key and 2-of-3 encrypted recovery shares.
- Zero ambient trust: peers admit only authenticated WireGuard endpoints backed by signed `ServiceGrant` and `IPCapability` chains.
- Default-deny L4 filtering: the userspace packet gate drops unauthorized protocols, ports, and reverse initiations before packets reach application handlers.
- Mandatory hybrid post-quantum TLS 1.3: every service stream requires `X25519MLKEM768` or `SecP384r1MLKEM1024`, rejects classical fallback, and binds the capability ID to the TLS transcript.
- Monotonic history: clients persist trust pins before activation, reject lower generations (`ROLLBACK`), and quarantine equivocating device incarnations (`EQUIVOCATION`).
- Strict package isolation: `core/` and `overlay/` never import `directory/`, `relay/`, or CLI packages.

## Deployment modes

Select the deployment mode that matches your infrastructure footprint:

| Mode | Control plane | Typical use case | Live revocation |
|---|---|---|---|
| Mode 0 | Offline signed `StaticBundle` from `ndxctl` | Air-gapped sites, small fleets, embedded **NDX Sentinel** meshes | On next bundle apply |
| Mode 1 | Single `ndx-ipd` directory and DNS server | Single-region operations and lab clusters | Sub-second via `/v3/stream` |
| Mode 2 | Three-node or five-node `etcd/raft` `ndx-ipd` cluster | Multi-region high-availability production fleets | Sub-second with quorum reads |

## Manual roadmap

Read the chapters in order or jump directly to the tutorial for your use case:

| Chapter | Type | What you learn |
|---|---|---|
| [Getting started](getting-started.md) | Guide | Provision a network with `ndxctl`, back up recovery shares, and run the Mode 0 proving demo |
| [Embedded overlay tutorial](embedded-overlay-tutorial.md) | Guide | Embed `overlay/transport` in Go services and multi-instance **NDX Sentinel** operations planes |
| [NAT relay tutorial](nat-relay-tutorial.md) | Guide | Connect outbound-only sites behind strict firewalls with `ndx-relay` and `HybridBind` |
| [Directory HA and DNS tutorial](directory-ha-dns-tutorial.md) | Guide | Deploy Mode 1 and Mode 2 `ndx-ipd` Raft clusters, stream `ZoneDelta` updates, and serve `*.ndx.internal` DNS |
| [Broker isolation tutorial](broker-isolation-tutorial.md) | Guide | Isolate keys in `ndx-netd` for non-Go runtimes, containers, and AI agents |
| [Security and recovery playbook](security-recovery-playbook.md) | Playbook | Execute 2-of-3 root recovery, live revocation, quarantine response, and forward-only rollback |
| [API and CLI reference](api-reference.md) | Reference | Inspect all wire record kinds, error codes, Go interfaces, and CLI flags |

For AI coding agents integrating `ndx-ip` into external software, read [AGENTS-IMPLEMENT.md](../AGENTS-IMPLEMENT.md).

## Architecture decisions

Read these architectural decision records for low-level transport and consensus rationale:

- [ADR 0001: Relay authentication and endpoint identity](decisions/0001-relay-bind.md)
- [ADR 0002: Directory publication and recovery](decisions/0002-directory-publication.md)

# Getting started

<!-- ndx-ste-mode: description -->

## Getting started

This tutorial walks through your first sovereign `ndx-ip` network in Mode 0.
You build static pure-Go binaries, generate a dual-signed customer root with 2-of-3 recovery shares, enroll two nodes, issue a service grant, and test a live encrypted overlay.

### Prerequisites

Prepare your workstation before you run the commands:

- Go `1.27.1` or newer on Linux (`amd64` or `arm64`), OpenBSD (`amd64` or `arm64`), FreeBSD (`amd64` or `arm64`), or macOS (`arm64`).
- Accurate system clock synchronized via NTP.
- A private working directory outside any Git repository for provisioning keys.

### Build static binaries

<!-- ndx-ste-mode: procedure -->

1. Build all four `ndx-ip` binaries with CGO disabled:

```sh
CGO_ENABLED=0 go build -o ./bin/ndxctl ./cmd/ndxctl
CGO_ENABLED=0 go build -o ./bin/ndx-ipd ./cmd/ndx-ipd
CGO_ENABLED=0 go build -o ./bin/ndx-relay ./cmd/ndx-relay
CGO_ENABLED=0 go build -o ./bin/ndx-netd ./cmd/ndx-netd
```

2. Run the unit and conformance test suite:

```sh
CGO_ENABLED=0 go test -count=1 ./...
```

3. On Linux, inspect the binary to make sure it links zero shared libraries:

```sh
readelf -d ./bin/ndxctl
```

<!-- ndx-ste-mode: description -->

`readelf -d` prints `There is no dynamic section in this file.` for a static binary.
This binary runs as an unprivileged user on minimal Linux images such as Alpine.

### Run the Mode 0 proving demo

<!-- ndx-ste-mode: procedure -->

1. Run the built-in two-process loopback UDP demo:

```sh
./bin/ndxctl demo
```

2. If your container blocks UDP sockets, run the pipe transport variant:

```sh
./bin/ndxctl demo --pipes
```

<!-- ndx-ste-mode: description -->

The demo provisions an ephemeral network in memory and launches a second `ndxctl` process.
Both processes establish a userspace IPv6 WireGuard tunnel and complete an HTTP/2 request over `X25519MLKEM768` hybrid TLS 1.3.
The demo then tests five security controls:

- Unauthorized third peers fail admission.
- Reverse initiation from provider to client returns `DENIED`.
- A signed generation-2 revocation bundle drops the active HTTP/2 stream immediately.
- Reconnection after revocation fails closed.
- Replaying generation 1 returns `ROLLBACK`.

### Provision a Mode 0 network

<!-- ndx-ste-mode: procedure -->

1. Create a private parent directory with mode `0700`:

```sh
mkdir -m 0700 ./ndx-lab
```

2. Initialize the network root, offline directory key, and 2-of-3 recovery shares in a new child directory (`ndxctl init` creates `./ndx-lab/lab-ca` and refuses existing directories):

```sh
./bin/ndxctl -dir ./ndx-lab/lab-ca init --recovery
```

3. Create a site named `east` on subnet `42`:

```sh
./bin/ndxctl -dir ./ndx-lab/lab-ca site create east 42
```

4. Enroll two nodes named `reader` and `sensor`:

```sh
./bin/ndxctl -dir ./ndx-lab/lab-ca enroll east reader
./bin/ndxctl -dir ./ndx-lab/lab-ca enroll east sensor
```

5. Grant `reader` read access to the default `inventory` service on `sensor`:

```sh
./bin/ndxctl -dir ./ndx-lab/lab-ca grant reader sensor
```

6. Build the generation-1 signed static bundle:

```sh
./bin/ndxctl -dir ./ndx-lab/lab-ca bundle build
```

7. Copy `pin.json` and `bundle-1.ndx` to a separate verifier directory and test offline verification:

```sh
mkdir -m 0700 ./ndx-lab/verifier
cp ./ndx-lab/lab-ca/pin.json ./ndx-lab/verifier/pin.json
./bin/ndxctl -dir ./ndx-lab/verifier bundle verify ./ndx-lab/lab-ca/bundle-1.ndx
```

<!-- ndx-ste-mode: description -->

`ndxctl init --recovery` creates the target directory with mode `0700`, writes `state.json` (mode `0600`), `pin.json`, `root.ndx`, `recovery.json`, three `share-N.json` files, and three `share-N.json.key` files, and fails if the target directory already exists.
Never copy `state.json` to runtime hosts or version control.
Each verifier host requires only its initial `pin.json` (delivered over an authenticated channel) and successive `bundle-N.ndx` files.

### Next steps

Read [Embedded overlay tutorial](embedded-overlay-tutorial.md) to embed this Mode 0 bundle inside a Go service.

# Embedded overlay tutorial

<!-- ndx-ste-mode: description -->

## Embedded overlay tutorial

This tutorial shows how to embed `ndx-ip` directly inside Go binaries without opening public TCP ports or requiring root privileges.

### Use cases

Embedded mode fits three common architectures:

- Zero-port microservice mesh: two unprivileged services call each other over encrypted HTTP/2 inside userspace IPv6 stacks.
- Multi-instance **NDX Sentinel** operations plane: **NDX Sentinel** instances bind `/ops/v1/*` exclusively on the overlay while application ingress stays separate.
- Air-gapped appliance telemetry: edge collectors expose bounded read endpoints authenticated by signed static bundles.

### Step 1: Provision custom services and grants

The `enrollment` package builds signed records in memory or on an offline provisioning host.
Each node starts with a default `inventory` service on TCP port `443`.
Use `AddService` to register additional read services and `GrantService` to issue a scoped `ServiceGrant` and `IPCapability`.

```go
package main

import (
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
)

func provision() (*enrollment.Network, []byte, w.ID, w.ID, error) {
	now := uint64(time.Now().Unix())
	netw, err := enrollment.Init(now)
	if err != nil {
		return nil, nil, w.ID{}, w.ID{}, err
	}
	if err := netw.CreateSite("ops", 10, now); err != nil {
		return nil, nil, w.ID{}, w.ID{}, err
	}
	clientID, err := netw.Enroll("ops", "controller", now)
	if err != nil {
		return nil, nil, w.ID{}, w.ID{}, err
	}
	serverID, err := netw.Enroll("ops", "worker", now)
	if err != nil {
		return nil, nil, w.ID{}, w.ID{}, err
	}
	if err := netw.AddService("worker", "health", 8443, now); err != nil {
		return nil, nil, w.ID{}, w.ID{}, err
	}
	if err := netw.GrantService("controller", "worker", "health", now); err != nil {
		return nil, nil, w.ID{}, w.ID{}, err
	}
	bundle, err := netw.Build(now)
	return netw, bundle, w.ID(clientID), w.ID(serverID), err
}
```

Every `Network` struct contains private issuer seeds.
Keep `Network` on the provisioning host and distribute only per-node `WG` and `TLS` secrets, the public `Pin`, and the signed `bundle`.

### Step 2: Open an embedded engine with pin persistence

Each runtime opens its own `transport.Engine` with `transport.Open`.
Always supply a `Persist` callback in production so updated trust pins and quarantine flags save atomically to disk before route activation.

```go
package main

import (
	"encoding/json"
	"net/netip"
	"os"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/overlay/transport"
)

func savePin(path string) func(enrollment.Pin) error {
	return func(pin enrollment.Pin) error {
		raw, err := json.MarshalIndent(pin, "", "  ")
		if err != nil {
			return err
		}
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, raw, 0600); err != nil {
			return err
		}
		return os.Rename(tmp, path)
	}
}

func openNode(
	device w.ID,
	wgKey, tlsSeed []byte,
	pin enrollment.Pin,
	pinPath string,
	endpoints map[w.ID]netip.AddrPort,
	listenPort uint16,
	bundle []byte,
) (*transport.Engine, error) {
	return transport.Open(transport.Config{
		Device:    device,
		WG:        wgKey,
		TLS:       tlsSeed,
		Pin:       pin,
		Persist:   savePin(pinPath),
		Endpoints: endpoints,
		Port:      listenPort,
	}, bundle)
}
```

### Step 3: Serve HTTP/2 over verified overlay streams

`Engine.Listen` binds a TCP listener inside the userspace IPv6 stack for one signed `service.ServiceRef`.
Use `AcceptVerified` or `http2.Server` so every HTTP handler receives the verified `service.VerifiedService` metadata.
Application handlers must enforce the expected HTTP method, URL path, and hybrid post-quantum TLS curve.

```go
package main

import (
	"crypto/tls"
	"fmt"
	"net/http"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/overlay/service"
	"github.com/ndx-au/ndx-ip/overlay/transport"
)

func serveHealth(engine *transport.Engine, serverID w.ID) (*http.Server, error) {
	ref := service.ServiceRef{
		Provider: serverID,
		Name:     "health",
		Action:   "read",
		Protocol: 6,
		Port:     8443,
		Class:    1,
	}
	ln, err := engine.Listen(ref)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
			if r.ProtoMajor != 2 || r.TLS == nil {
				http.Error(out, "hybrid h2 required", http.StatusForbidden)
				return
			}
			if r.TLS.CurveID != tls.X25519MLKEM768 && r.TLS.CurveID != tls.SecP384r1MLKEM1024 {
				http.Error(out, "hybrid pq required", http.StatusForbidden)
				return
			}
			if r.Method != http.MethodGet || r.URL.Path != "/health" {
				http.Error(out, "scope denied", http.StatusForbidden)
				return
			}
			fmt.Fprintln(out, `{"status":"ok"}`)
		}),
	}
	go srv.Serve(ln)
	return srv, nil
}
```

### Step 4: Resolve by local name and dial over HTTP/2

Use `resolver.Resolver` to resolve `<node>.<site>.ndx.internal` from the engine's live admission snapshot.
Use `Lookup` for authorization paths because `Lookup` fails closed when a view expires.
Use `Discover` only for non-authoritative discovery where stale answers are acceptable.

```go
package main

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/overlay/resolver"
	"github.com/ndx-au/ndx-ip/overlay/service"
	"github.com/ndx-au/ndx-ip/overlay/transport"
)

func callHealth(ctx context.Context, engine *transport.Engine) (string, error) {
	res := resolver.Resolver{
		Snapshot:      engine.Snapshot,
		Suffix:        "ndx.internal",
		DNSStaleGrace: 5 * time.Minute,
	}
	ans, err := res.Lookup("worker.ops.ndx.internal", uint64(time.Now().Unix()))
	if err != nil {
		return "", err
	}
	ref := service.ServiceRef{
		Provider: ans.Device,
		Name:     "health",
		Action:   "read",
		Protocol: 6,
		Port:     8443,
		Class:    1,
	}
	var p http.Protocols
	p.SetHTTP2(true)
	client := &http.Client{
		Transport: &http.Transport{
			Protocols: &p,
			DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				conn, _, err := engine.Dial(ctx, ref)
				return conn, err
			},
		},
	}
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://worker.ops.ndx.internal/health", nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.TLS == nil || (resp.TLS.CurveID != tls.X25519MLKEM768 && resp.TLS.CurveID != tls.SecP384r1MLKEM1024) {
		return "", w.Fail(w.POLICY, "non-hybrid tls")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return string(body), err
}
```

### Step 5: Apply live revocation bundles

When an operator revokes a compromised peer and publishes generation `N+1`, call `engine.ApplyBundle(nextBundle)`.
`ApplyBundle` blocks traffic, closes every active session from the old generation, persists the updated trust pin, and activates only surviving peers.

```go
if err := serverEngine.ApplyBundle(nextBundle); err != nil {
	return err
}
```

If a peer replays an older bundle, `ApplyBundle` rejects it with `ROLLBACK`.
If a bundle contains conflicting device incarnations, `ApplyBundle` sets `Pin.Quarantined = true`, persists the evidence, and refuses future updates until operator recovery.

### NDX Sentinel pattern

**NDX Sentinel** embeds `ndx-ip` using this exact pattern for its `/ops/v1/*` operations plane:

- One separate signed service name per route (`health-read`, `inventory-read`, `flow-list`, `flow-invoke`, `execution-read`, `event-publish`).
- Separate sovereign `ndi:` keys that never share private key material with marketplace credentials.
- Explicit `exports.flows` allowlists in `sentinel.yaml` so remote peers invoke declared workflows only.

### Next steps

Read [NAT relay tutorial](nat-relay-tutorial.md) when peers sit behind strict NAT or outbound-only firewalls.

# NAT relay tutorial

<!-- ndx-ste-mode: description -->

## NAT relay tutorial

This tutorial shows how to connect `ndx-ip` nodes that sit behind corporate NAT, carrier-grade NAT, or strict outbound-only firewalls.

### Use cases

`ndx-relay` and `HybridBind` solve three common connectivity problems:

- Outbound-only branch sites: edge **NDX Sentinel** hosts open outbound port `443` or `8443` only and accept zero inbound packets.
- Zero-trust relay hosting: an operator places `ndx-relay` on a public cloud VM without exposing customer encryption keys or plaintext payloads.
- Automatic direct-UDP failover: peers use direct UDP when available, fall back to the relay on packet loss, and probe direct recovery every 30 seconds.

### How ndx-relay protects customer data

`ndx-relay` forwards encrypted WireGuard datagrams inside TLS 1.3 WebSockets (`ndx-relay.v1`).
The relay provides two outer layers of defense:

- Outer transport: mandatory hybrid post-quantum TLS 1.3 (`X25519MLKEM768` or `SecP384r1MLKEM1024`) pinned to the relay SPKI digest.
- Inner transport: WireGuard encryption plus end-to-end hybrid post-quantum TLS 1.3 between the peers.

Each client authenticates with a short-lived signed `RelayGrant` (maximum lifetime 60 seconds) and a `RelayProof` bound to the TLS exporter (`EXPORTER-NDX-v3-RelayProof`) and server challenge.
`relay.Client` renews `RelayGrant` proactively before expiry while preserving the 60-second maximum lifetime and keeping the active session handle for the same device and proof key.
The relay stores routing handles in memory only and writes zero packets to disk.

### Step 1: Start ndx-relay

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
  --trust /etc/ndx-relay/trust.json
```

<!-- ndx-ste-mode: description -->

`trust.json` holds public `relay.Trust` records only: the pinned authority root, operator keys, certificates, kind-39 leases, device genesis records, ordered key rotations, node records, and denied IDs.
Never place private device keys in `trust.json`.

When a device rotates its identity key, include the ordered `Rotations` slice (`Record`, `Incarnation`, and `Binding`) inside its `relay.Enrollment` entry.
`Trust.Check` verifies the full rotation chain, binds the `IPNodeRecord` incarnation to the latest rotation, and rejects superseded pre-rotation keys.

### Step 2: Connect a Go client and wrap with HybridBind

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

### Step 3: Refresh handles and drain relays safely

When a peer reconnects to `ndx-relay`, the server assigns a fresh opaque session handle.
Call `hb.UpdateHandle(syntheticPeer, newHandle)` only with handles authenticated through your scoped directory view.
Never infer relay handles from unauthenticated packets.

During planned maintenance on an embedded `relay.Server`, call `server.Drain(delaySeconds)` to send reconnect notices with a backoff interval.
Call `server.SetTrust(newTrust)` to push renewals or remove revoked devices without restarting the relay process.

### Failover behavior

`HybridBind` enforces authenticated direct path recovery:

- Direct UDP stays active while authenticated WireGuard handshake responses (type 2) or transport packets (type 4) progress within 5 seconds.
- Cookie replies (type 3) and unverified UDP datagrams never refresh the direct progress timer.
- On direct send failure or timeout, datagrams switch immediately to the encrypted WebSocket relay.
- While relayed, `HybridBind` sends one single direct UDP probe at most once every 30 seconds without duplicating that packet over the relay.

Read [ADR 0001](decisions/0001-relay-bind.md) for the replay-protection analysis behind single-packet probing.

# Directory HA and DNS tutorial

<!-- ndx-ste-mode: description -->

## Directory HA and DNS tutorial

This tutorial covers Mode 1 (single-node `ndx-ipd`) and Mode 2 (three-node or five-node `etcd/raft` `ndx-ipd`) deployments with live revocation streaming and authoritative `*.ndx.internal` DNS.

### Use cases

Online directory modes solve three fleet-scale requirements:

- Sub-second revocation: compromised nodes lose active sessions within milliseconds across all peers via `GET /v3/stream`.
- Multi-region resilience: a three-node Mode 2 cluster tolerates one voter outage while preserving quorum reads and monotonic history.
- Split-horizon internal DNS: hosts query `worker.ops.ndx.internal` over local UDP or TCP DNS with exact `NXDOMAIN` and `NODATA` semantics.

### Step 1: Prepare online bootstrap records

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

### Step 2: Run Mode 1 standalone ndx-ipd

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

### Step 3: Run a Mode 2 three-node Raft cluster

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

### Step 4: Stream live ZoneDelta updates into an overlay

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

### Step 5: Publish updates and forward-only rollbacks

Authorized admin certificates publish complete replacement graphs to `POST /v3/records?expected_generation=N`.
Every submission must include the next linked `AuthorityCheckpoint` (generation `N+1`) and all prior signed `RevocationTombstone` records.

To revert an operational configuration error safely without weakening revocation history, publish a newly signed generation `N+1` graph to `POST /v3/rollback?expected_generation=N&target=K`.
Forward-only rollback restores earlier names or services while preserving every tombstone, denial, and monotonic sequence floor.

### Step 6: Split DNS and serve-stale vs authorization

Configure your host resolver (such as `systemd-resolved` or `unbound`) to forward `ndx.internal.` queries to `[::1]:5353`.
`ndx-ipd` serves viewer-scoped `AAAA` and `SRV` records with exact `NXDOMAIN` (unknown owner) and `NODATA` (known owner, absent record type) responses.

If the directory stream disconnects and `DNSStaleGrace` (up to `300s`) is configured:

- Positive DNS answers remain available with `TTL 0` during the grace window for troubleshooting and discovery.
- Service admission (`Engine.Dial`, `Engine.Listen`, `resolver.Lookup`) fails closed immediately when the view expires.

Read [ADR 0002](decisions/0002-directory-publication.md) for consensus and archive guarantees.

# Broker isolation tutorial

<!-- ndx-ste-mode: description -->

## Broker isolation tutorial

This tutorial shows how to run `ndx-netd` as an out-of-process identity and transport broker so application processes never hold WireGuard or TLS private keys in memory.

### Use cases

Broker isolation fits three high-assurance scenarios:

- Privilege-separated containers or host users: the application runs as UID `1001` while `ndx-netd` runs under a separate daemon UID on Linux, OpenBSD, or FreeBSD.
- Non-Go runtimes (Python, Node.js, Rust, shell): applications make bounded service calls over HTTP on a local `AF_UNIX` socket without linking Go libraries.
- AI agent harnesses (such as Hermes Agent calling **NDX Sentinel**): the agent calls approved read or C2 write services without gaining a generic signing oracle or raw TCP dialer.

### Security boundary

`ndx-netd` enforces strict non-oracle guarantees:

- The broker keeps `WG` and `TLS` private keys in a `0600` state file inside a `0700` daemon-owned directory.
- The Unix domain socket uses mode `0600` owned by the client UID.
- On Linux and OpenBSD, every connection undergoes `SO_PEERCRED` verification against `--uid`; FreeBSD enforces `LOCAL_PEERCRED`.
- Every `POST` request requires a single-use `Ndx-Request-Id` nonce fetched from `GET /broker/v1/identity` within 30 seconds.
- `POST /broker/v1/call` refuses arbitrary URLs, blocks HTTP redirects, caps response bodies at 1 MiB, caps C2 JSON request bodies at 256 KiB, and caps call duration at 30 seconds.
- C1 reads allow `GET` with empty bodies only; C2 writes require `POST`, a non-read action token, a valid `OperationID` (`X-Ndx-Operation-Id`), and signed C2 capability and grant authorization.

### Step 1: Prepare directories and state file

<!-- ndx-ste-mode: procedure -->

1. Create separate daemon and socket directories with strict permissions:

```sh
sudo install -d -m 0700 -o ndx-netd -g ndx-netd /var/lib/ndx-netd
sudo install -d -m 0710 -o ndx-netd -g appuser /run/ndx-netd
```

2. Write the device state JSON to `/var/lib/ndx-netd/device.json` with mode `0600` owned by `ndx-netd`:

```json
{
  "DeviceID": "ndi:0123456789abcdef...",
  "WG": "<BASE64-32-BYTE-WG-PRIVATE-KEY>",
  "TLS": "<BASE64-32-BYTE-ED25519-TLS-SEED>",
  "Pin": {
    "OnlineMode": 0,
    "Generation": 1
  },
  "Endpoints": {
    "ndi:fedcba9876543210...": "198.51.100.20:51820"
  },
  "Port": 51820
}
```

3. Start `ndx-netd` for Mode 0 with a signed bundle:

```sh
./bin/ndx-netd serve \
  --socket /run/ndx-netd/ip.sock \
  --uid 1001 \
  --state /var/lib/ndx-netd/device.json \
  --bundle /var/lib/ndx-netd/bundle-1.ndx
```

4. For Mode 1 or Mode 2, add `Streams` (a nonempty array of HTTPS `/v3/stream` URLs), `CA`, `Cert`, and `Key` fields to `device.json` and omit `--bundle`:

```sh
./bin/ndx-netd serve \
  --socket /run/ndx-netd/ip.sock \
  --uid 1001 \
  --state /var/lib/ndx-netd/device.json
```

<!-- ndx-ste-mode: description -->

`ndx-netd` saves updated trust pins back into `device.json` atomically before activating a new view.
Online mode uses `snapshot.Supervisor` to rotate across `Streams` on disconnect or after 50 seconds without a complete update, enforcing the persisted `minimum_generation` floor while expired views fail closed.
Note: `Streams` replaces the removed singular `Stream` field.
On permanent trust, revocation, rollback, or quarantine failures, `ndx-netd` stops immediately.
Directory client TLS certificates reload atomically on new handshakes while preserving the provisioned SPKI.
Optional `RelayURL`, `RelayPin`, `RelaySeed`, `RelayGrantFile`, `RelayDirect`, and `RelayPeers` fields enable `ndx-relay` `HybridBind` traversal with proactive `RelayGrant` renewal (within the 60-second limit), session handle continuity, and automatic handle updates from authenticated `PeerView` streams.

### Step 2: Call services from Go with broker.Client

The client process imports `github.com/ndx-au/ndx-ip/broker` and needs only the socket path.
`broker.Client` handles `Ndx-Request-Id` nonce acquisition automatically.

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/ndx-au/ndx-ip/broker"
)

func main() {
	client := broker.NewClient("/run/ndx-netd/ip.sock")
	defer client.Close()

	ctx := context.Background()
	summary, err := client.Summary(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("identity=%s generation=%d peers=%d\n", summary.DeviceID, summary.Generation, summary.Peers)

	res, err := client.Call(ctx, broker.Call{
		Name:        "sensor.east.ndx.internal",
		ServiceName: "inventory",
		Action:      "read",
		Consequence: 1,
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("status=%d body=%s\n", res.Status, string(res.Body))
}
```

Use `TargetDeviceID` instead of `Name` when you want to dial by canonical `ndi:` ID without DNS lookup.

For an authorized C2 write service (such as invoking an exported **NDX Sentinel** flow), supply `Method: "POST"`, `Action`, `Consequence: 2`, `OperationID`, optional clean `Path` (1 to 8 safe segments, maximum 256 bytes), and a JSON `Body` up to 256 KiB:

```go
writeRes, err := client.Call(ctx, broker.Call{
	Name:        "worker.ops.ndx.internal",
	ServiceName: "flow-invoke",
	Action:      "invoke",
	Consequence: 2,
	Method:      "POST",
	Path:        "/ops/v1/invocations",
	OperationID: "op-20261223-001",
	ContentType: "application/json",
	Body:        []byte(`{"name":"quote_summary","operation_id":"op-20261223-001"}`),
})
```

A C1 read grant cannot authorize a C2 `POST` call and returns HTTP `403`.

### Step 3: Call services from Python or shell over HTTP-on-Unix

Non-Go runtimes talk directly to `/broker/v1/*` over the Unix socket.

<!-- ndx-ste-mode: procedure -->

1. Fetch the public identity summary and capture the `Ndx-Request-Id` header:

```sh
NONCE=$(curl -sS -D - --unix-socket /run/ndx-netd/ip.sock \
  http://broker/broker/v1/identity -o /dev/null | \
  awk -F': ' 'tolower($1)=="ndx-request-id"{gsub("\r",""); print $2}')
```

2. Send one bounded service read with that nonce within 30 seconds:

```sh
curl -sS --unix-socket /run/ndx-netd/ip.sock \
  -H "Content-Type: application/json" \
  -H "Ndx-Request-Id: $NONCE" \
  -d '{"name":"sensor.east.ndx.internal","service_name":"inventory","action":"read","consequence":1}' \
  http://broker/broker/v1/call
```

<!-- ndx-ste-mode: description -->

The JSON response contains `status`, `headers`, and base64-encoded `body`.
Any policy rejection, stale view, or replayed nonce returns HTTP `403` with the protocol error code in the response body.

### Broker endpoints summary

| Method and path | Purpose |
|---|---|
| `GET /broker/v1/identity` | Returns public `ndi:` ID, incarnation, generation, peer count, and a fresh `Ndx-Request-Id` header |
| `GET /broker/v1/diagnostics` | Returns local lifecycle metadata for directory stream failover, generation, and relay renewal |
| `GET /broker/v1/resolve?name=<fqdn>` | Resolves a viewer-scoped name and returns services and stale status |
| `POST /broker/v1/verify` | Tests a `service.ServiceRef` (and optional base64 signed evidence) against the live view |
| `POST /broker/v1/call` | Executes one authorized C1 read or C2 write over hybrid TLS 1.3 and WireGuard |

# Security and recovery playbook

<!-- ndx-ste-mode: description -->

## Security and recovery playbook

This playbook provides step-by-step procedures for high-consequence security events in `ndx-ip` networks.

### Procedure 1: Protect and recover the customer root key

`ndxctl init --recovery` encrypts the dual Ed25519 and ML-DSA-87 root seeds under a random AES-256-GCM key and splits that key into three Shamir shares.
Each share file (`share-N.json`) pairs with a separate custodian key file (`share-N.json.key`).

<!-- ndx-ste-mode: procedure -->

#### Custody checklist after initialization

1. Keep `state.json` on an offline provisioning host with full-disk encryption.
2. Deliver each `share-N.json.key` file to a different human custodian over separate channels.
3. Store each `share-N.json` file in a location separate from its matching key file.
4. Store `recovery.json`, `root.ndx`, and the latest `pin.json` on independent offline backup media.
5. Record the current generation number outside the provisioning host after every publication.

#### Reconstruct the root key from two shares

Before you recover the root key, prepare an isolated offline recovery host and gather `recovery.json`, `root.ndx`, `pin.json`, and any two matching `share-N.json` and `share-N.json.key` pairs.

1. Place each released `share-N.json.key` file beside its matching `share-N.json` file.
2. Run `ndxctl recover` with any two share files:

```sh
./bin/ndxctl -dir ./recovery-dir recover ./recovery-dir/share-1.json ./recovery-dir/share-3.json
```

3. Make sure the reconstructed key matches the pinned root ID before issuing any new generation.
4. Advance the authority generation strictly above the last published generation recorded in step 5 of the custody checklist.
5. Complete an independent peer review before you distribute new records to production hosts.

<!-- ndx-ste-mode: description -->

Recovery restores the root signing key only.
It does not restore lost generation floors, tombstones, or active enrollment state.

### Procedure 2: Revoke a compromised node immediately

<!-- ndx-ste-mode: procedure -->

#### Mode 0 revocation

1. On the offline provisioning host, revoke the compromised device ID in the network state (`Network.Revoke(deviceID)`).
2. Build the next generation bundle (`bundle-(N+1).ndx`).
3. Distribute the new bundle to all surviving nodes and invoke `engine.ApplyBundle(nextBundle)`.
4. Make sure every surviving node persists the updated `pin.json` with the new generation and denied ID list.

#### Mode 1 and Mode 2 revocation

1. On the provisioning host, remove the compromised device, append its signed `RevocationTombstone`, and advance the `AuthorityCheckpoint` to generation `N+1`.
2. Publish the complete replacement graph to `POST /v3/records?expected_generation=N` over mutual hybrid TLS 1.3.
3. Wait for HTTP `204` from `ndx-ipd`.
4. Make sure surviving nodes receive the `ZoneDelta` on `/v3/stream` and drop active sessions to the revoked peer.

<!-- ndx-ste-mode: description -->

Both `ApplyBundle` and `ApplyView` terminate active connections to the revoked peer before activating the replacement table.

### Procedure 3: Respond to device clone quarantine (`EQUIVOCATION`)

When two nodes present conflicting `DeviceIncarnation` records for the same `ndi:` identity at the same epoch, `ndx-ip` returns `EQUIVOCATION` and sets `Pin.Quarantined = true`.
`Engine.ApplyBundle` persists the quarantined pin with conflict evidence and refuses further activations.

<!-- ndx-ste-mode: procedure -->

1. Inspect the persisted `pin.json` `Conflicts` map to identify the colliding `ndi:` device ID and both conflicting incarnations.
2. Isolate both suspect hosts from external networks for forensic review.
3. Revoke the compromised `ndi:` identity permanently from the authority root.
4. Enroll a replacement device with fresh `WG`, `TLS`, and genesis keys.
5. Clear quarantine on verified clean hosts only after deploying the signed revocation generation from an authenticated channel.

### Procedure 4: Perform a forward-only rollback in Mode 1 or Mode 2

<!-- ndx-ste-mode: description -->

Never overwrite `ndx-ipd` bbolt files with older backups to undo a bad edit.
Clients persist monotonic generation floors and will reject older generations with `ROLLBACK`.

<!-- ndx-ste-mode: procedure -->

1. Construct a newly signed graph at generation `N+1` that restores the desired service or node entries from target generation `K`.
2. Advance the `Sequence` number on every modified `IPNodeRecord` or `ServiceRecord` above its highest prior value.
3. Retain every prior `RevocationTombstone` and `Denied` entry from generation `N`.
4. Submit the graph to `POST /v3/rollback?expected_generation=N&target=K`.
5. Make sure warm streaming clients and cold-booted clients converge on identical routes and DNS answers.

### Security verification checklist

<!-- ndx-ste-mode: description -->

Before you approve a production deployment, make sure automated tests cover these negative controls:

- Classical-only TLS 1.3 client handshake fails closed.
- Unauthorized third peer fails WireGuard and service admission.
- Provider attempting reverse initiation to a client fails with `DENIED`.
- Applying a lower bundle generation fails with `ROLLBACK`.
- Applying a conflicting incarnation sets `Quarantined = true` and fails with `EQUIVOCATION`.
- Calling an expired view fails `Lookup` and `Dial` with `STALE` even while positive DNS `Discover` stays within `DNSStaleGrace`.

# API and CLI reference

<!-- ndx-ste-mode: description -->

## API and CLI reference

This reference documents the public Go packages, CBOR wire record kinds, deterministic error codes, and CLI executables in `github.com/ndx-au/ndx-ip`.

### Package layout and boundaries

`boundary_test.go` enforces strict compile-time import rules across the repository:

| Package | Role | Approved external dependencies |
|---|---|---|
| `core/wire` | Canonical CBOR framing, types, and `Error` codes | `github.com/fxamacker/cbor/v2` |
| `core/crypto` | Ed25519, Go stdlib `crypto/mldsa`, dual policy, 2-of-3 Shamir recovery | Standard library only |
| `core/identity` | 256-bit `ndi:` genesis identity and key rotation chains | Standard library only |
| `core/authority` | Root zone keys, site certificates, and authority leases | Standard library only |
| `core/capability` | Capability attenuation and resource scope evaluation | Standard library only |
| `core/revocation` | Monotonic checkpoints, tombstones, and sequence floors | Standard library only |
| `enrollment` | Offline `Network` issuer, `Pin` state, Mode 0 bundles, Mode 1/2 zones | Standard library only |
| `overlay/address` | Deterministic RFC 4193 IPv6 ULA `/48` and `/128` allocation | Standard library only |
| `overlay/admission` | Immutable viewer-scoped peer and service admission tables | Standard library only |
| `overlay/resolver` | Local `<node>.<site>.ndx.internal` `Lookup` and `Discover` | Standard library only |
| `overlay/service` | `Overlay`, `Listener`, `ServiceRef`, `PeerIdentity`, `VerifiedService` | Standard library only |
| `overlay/transport` | Pure-Go `Engine`, packet filter, mandatory hybrid PQ TLS 1.3 | `golang.zx2c4.com/wireguard` (`gvisor/netstack`) |
| `relay` | Encrypted WSS `Server`, `Client` (proactive grant renewal), and `HybridBind` | `github.com/coder/websocket`, `wireguard/conn` |
| `directory/*` | `bbolt` archive, `etcd/raft` Mode 2, `ReloadingTLS`, `snapshot.Supervisor`, `/v3/*`, `miekg/dns` | `etcd/raft/v3`, `bbolt`, `miekg/dns`, `protobuf` |
| `broker` | `AF_UNIX` `0600` (`SO_PEERCRED` / `LOCAL_PEERCRED`), `/broker/v1/diagnostics` | Standard library only |

`core/*` packages never import `overlay/*`, `relay`, `directory/*`, `enrollment`, or `cmd/*`.
`overlay/*` packages never import `relay`, `directory/*`, or `cmd/*`.

### Wire record kinds

Core records use kinds `1` through `11`.
IP profile records use kinds `32` through `44`.

| Kind | Go struct | Purpose |
|---|---|---|
| `1` | `GenesisIdentityDoc` | Permanent 256-bit `ndi:` device identity genesis |
| `2` | `KeyRotation` | Epoch-based device key rotation |
| `3` | `DeviceIncarnation` | Binds one active instance nonce to a transport binding |
| `4` | `RootZoneKey` | Customer root Ed25519 + ML-DSA-87 trust anchor |
| `5` | `SiteOpKey` | Site operator signing key for one subnet |
| `6` | `AuthorityLease` | Time-bounded delegation of issuing rights |
| `7` | `SiteAuthorityCert` | Root-signed site certificate and scope ceiling |
| `8` | `RecoveryRecord` | Root recovery evidence record |
| `9` | `Capability` | Base capability delegation |
| `10` | `RevocationTombstone` | Permanent signed withdrawal of an object or device |
| `11` | `AuthorityCheckpoint` | Monotonic root-signed generation, floors, and denied IDs |
| `32` | `NetworkManifest` | Network ID, ULA prefix, sites, mode, directory keys, relays |
| `33` | `IPNodeRecord` | Binds device incarnation, label, IPv6 ULA, and TLS SPKI |
| `34` | `TransportKeyBinding` | Binds WireGuard X25519 public key and overlay IPv6 address |
| `35` | `ServiceRecord` | Declares a node's service name, protocol, port, verbs, and class |
| `36` | `ServiceGrant` | Site-signed authorization granting a client access to one service |
| `37` | `IPCapability` | Attenuated capability referencing a `ServiceGrant` and `ServiceRecord` |
| `38` | `EndpointHint` | Optional outer UDP IP and port hint |
| `39` | `RelayGrant` | Short-lived (<= 60s) authorization to connect to a pinned `ndx-relay` |
| `40` | `PeerView` | Viewer-scoped live object list, routes, and relay handles |
| `41` | `ZoneDelta` | Linked differential update between generations |
| `42` | `ZoneCheckpoint` | Signed directory snapshot anchor |
| `43` | `StaticBundle` | Root-signed Mode 0 offline bundle manifest |
| `44` | `RelayProof` | Device proof binding relay challenge, grant ID, and TLS exporter |

### Deterministic error codes (`core/wire.Code`)

Every protocol failure returns `*wire.Error` with one of 15 canonical codes:

| Code | Meaning | Required caller action |
|---|---|---|
| `LIMIT` | Wire size, record count, or depth limit exceeded | Reject input and log framing failure |
| `ENCODING` | Non-canonical CBOR or malformed binary structure | Reject input fail-closed |
| `UNSUPPORTED` | Unknown version, suite, or record kind | Reject input fail-closed |
| `POLICY` | Algorithm policy downgrade, classical TLS, or invalid endpoint | Drop connection immediately |
| `SIGNATURE` | Cryptographic signature mismatch or missing dual signature | Reject record fail-closed |
| `TRUST` | Unknown trust anchor, root mismatch, or key binding error | Reject and retain existing trust pin |
| `DENIED` | Missing grant, reverse initiation, or unauthorized peer/service | Refuse dial or close stream |
| `EQUIVOCATION` | Conflicting device incarnation detected | Persist `Pin.Quarantined = true` and alert operators |
| `ROLLBACK` | Lower generation, missing checkpoint link, or dropped tombstone | Reject update and retain current floor |
| `REVOKED` | Local device or target object appears in `Denied` or tombstones | Close active streams and halt access |
| `STALE` | Record or view outside validity window (`Start <= now < End`) | Refuse authorization; allow `Discover` only inside grace |
| `SCOPE` | Requested action, resource, consequence, or locality exceeds ceiling | Reject operation fail-closed |
| `REPLAY` | Reused nonce or conflicting duplicate operation | Reject request fail-closed |
| `COLLISION` | Duplicate site label, subnet, node label, service, port, or TLS pin | Reject provisioning change |
| `UNAVAILABLE` | Inactive overlay, missing snapshot, or closed engine | Retry after engine activation |

### Core Go interfaces (`overlay/service`)

```go
type ServiceRef struct {
	Provider     w.ID
	Name, Action w.Token
	Port         w.Port
	Protocol     w.Protocol
	Class        w.Class
}

type Overlay interface {
	Identity() (PeerIdentity, error)
	Verify(ServiceRef) (VerifiedService, error)
	Dial(context.Context, ServiceRef) (net.Conn, VerifiedService, error)
	Listen(ServiceRef) (Listener, error)
	Close() error
}
```

Both `*transport.Engine` (embedded mode) and `*broker.Client` (out-of-process broker mode) satisfy `service.Overlay`.
For raw byte-transparent TCP protocols (such as PostgreSQL via `ndx-pg`), `*transport.Engine` also exposes `DialStream` and `ListenStream` using ALPN `transport.StreamALPN` (`ndx-stream-v1`) with strict isolation from HTTP/2 (`h2`).

### CLI command summary

| Binary | Primary commands and flags |
|---|---|
| `ndxctl` | `[-dir PATH] init [--recovery]`, `site create <label> <subnet>`, `enroll <site> <node>`, `grant <client> <provider>`, `bundle build`, `bundle verify <file>`, `recover <share1> <share2>`, `demo [--pipes]` |
| `ndx-ipd` | `--version`, `serve --mode <1\|2> --data-dir PATH --listen ADDR [--dns-listen ADDR] --tls-cert FILE --tls-key FILE --bootstrap FILE [--raft-id N --raft-peers LIST]` |
| `ndx-relay` | `--version`, `serve --listen ADDR --tls-cert FILE --tls-key FILE --pin HEX --network HEX --trust FILE` |
| `ndx-netd` | `--version`, `serve --socket PATH --uid N --state FILE [--bundle FILE]` |

# Decisions

## Relay authentication and endpoint identity

### Relay authentication and endpoint identity

P05 places `HybridBind` in `relay`, using the existing injectable
`overlay/transport.Config.Bind`. The overlay never imports the relay package.
The relay accepts only encrypted WireGuard datagrams and public authorization
state. It has no device transport keys or durable payload store.

The control plane provisions `relay.Trust` with pinned root, operator key,
certificate, kind-39 lease and authenticated genesis/node enrollment records.
AUTH does not introduce trust anchors. Both live grants are checked when routing;
revocation replaces the trust snapshot and removes affected sessions. Validation
is cached only within the same integer second and trust revision, matching the
protocol's absolute-second validity fields. The HTTP handshake and authentication
are bounded; each ready connection has at most 64 queued datagrams.

Each peer has a distinct stable synthetic IPv6 address and port in `PeerPath`.
Configure this address in `transport.Config.Endpoints`; it is only a bind identity,
not a host route or the peer's overlay address. `DstIP` and cookie bytes therefore
remain distinct per peer even when all peers share one WSS server. Scoped control
plane updates replace opaque relay handles through `UpdateHandle` after reconnect.
Handles are never inferred from unauthenticated network input.

Direct receive endpoints retain their observation timestamp. The pinned
wireguard-go implementation adopts these endpoints after successful peer
verification. A subsequent handshake response (type 2) or encrypted transport
send (type 4) through that endpoint confirms authenticated progress. Cookie
responses (type 3) never confirm progress. A successful UDP write alone never
renews the five-second progress timer. After timeout or send failure, datagrams
use WSS; direct probes carry complete encrypted datagrams at most once per 30
seconds. Each probe uses a single datagram exclusively on direct; duplicating
the same ciphertext through relay would race WireGuard replay protection and
could prevent direct recovery. A lost probe is recovered by the upper transport
or WireGuard handshake retry, while subsequent datagrams continue through relay.
Direct transmission resumes after authenticated endpoint adoption.
`ConfirmDirect` is also available to integrations with an independent authenticated
progress signal; raw UDP receive events must never call it.

`Client.Receive` owns reading, including ping/pong handling and reconnect. A new
connection obtains a fresh grant, TLS exporter, HELLO challenge and session handle.
Callers must renew short-lived grants and scoped peer mappings using an
authenticated control channel. The CLI loads public trust JSON at startup;
long-running integrations can use `Server.SetTrust` for renewal and revocation.
The current enrollment adapter accepts genesis possession keys; rotated keys
require a separately validated device-chain adapter before they can be admitted.

The pipe listener test exercises real TLS, WebSocket framing, full WireGuard
engines and an HTTP/2 request over overlay TLS without host sockets. A separate
TCP loopback case runs where socket creation is allowed. The failover fixture
injects a direct datagram bind, drops it, restores it and advances only its probe
eligibility timestamp to avoid a 30-second test delay. No product timeouts are
shortened.

## Directory publication and recovery

### Directory publication and recovery

P06 uses one immutable, fully verified graph per network generation. A writer
submits the complete live set and a linked root checkpoint. The command carries
the prior generation and evaluation time. Each voter checks the same signatures,
authority paths, withdrawals and positions before accepting it. A rejected
command leaves the application generation unchanged. A storage error stops
the voter.

The directory stores the original envelopes and signed zone checkpoints in
bbolt. Each commit atomically updates an authenticated tip with the prior and
current pins and a hash linking the authority proofs. Startup verifies the last
transition and checks both archive tails. Cold views load the linked proofs on
demand. Legacy stores replay once to build the tip. Use Store.VerifyArchive
for a full audit. A rollback checks the archived target before using it.

The Raft database keeps hard state, an applied snapshot and a separate log
boundary with its term. The leader proposes a pruning point only when every
static voter has matched the prefix and the leader has applied it. All voters
retain at least 16 entries behind that point of agreement and compact in
batches of eight or more. Disk compaction and the boundary update share a
transaction. This allows catch-up by log replication without accepting remote
snapshots. Plan for log growth while any voter is offline.

A quorum read precedes each fresh Mode 2 publication. Each subscription gets a
scoped checkpoint and a chain of signed differences. A gap requires a fresh
checkpoint with authority history. Only scoped dependencies travel with a view.
Clients independently reconstruct the authorized routes and verify the signed
object set. The enrollment package owns the shared checks so that overlay
packages can verify online views without importing directory packages.

DNS uses a per-viewer immutable index. It serves positive records with TTL zero
during an explicit stale interval. The authorization table keeps the original
deadline. A known viewer withdrawal clears the daemon's DNS index.
