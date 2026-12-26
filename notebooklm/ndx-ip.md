---
type: Documentation Bundle
title: ndx-ip Documentation
description: Hierarchical concatenation of the ndx-ip manual and ADRs for NotebookLM.
tags: [ndx-ip, documentation, notebooklm, post-quantum, wireguard]
status: stable
generated:
  by: "process:bundle_docs"
  at: "2026-12-26T14:43:21Z"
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
  - id: qualification-drills
    resource: ../docs/qualification-drills.md
    title: External Qualification Drills
  - id: api-reference
    resource: ../docs/api-reference.md
    title: API and CLI reference
  - id: 0001-relay-bind
    resource: ../docs/decisions/0001-relay-bind.md
    title: Relay authentication and endpoint identity
  - id: 0002-directory-publication
    resource: ../docs/decisions/0002-directory-publication.md
    title: Directory publication and recovery
  - id: 0003-pq-strict-transport
    resource: ../docs/decisions/0003-pq-strict-transport.md
    title: Strict post-quantum WireGuard transport (PQ_STRICT)
  - id: 0004-compacted-checkpoints-and-dynamic-directory
    resource: ../docs/decisions/0004-compacted-checkpoints-and-dynamic-directory.md
    title: "Compacted authority checkpoints and dynamic `ndx-ipd` operations"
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
  - title: External Qualification Drills
    path: ../docs/qualification-drills.md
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
      - title: Strict post-quantum WireGuard transport (PQ_STRICT)
        path: ../docs/decisions/0003-pq-strict-transport.md
        type: Decision
      - title: "Compacted authority checkpoints and dynamic `ndx-ipd` operations"
        path: ../docs/decisions/0004-compacted-checkpoints-and-dynamic-directory.md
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
- Mandatory hybrid post-quantum TLS 1.3: every service stream requires `X25519MLKEM768` or `SecP384r1MLKEM1024`, rejects classical fallback, and binds the capability ID to the TLS transcript. High-assurance zones can additionally enforce `ProfilePQStrict` (`Profile 2`) for WireGuard post-quantum preshared keys (`PQPSKProvider` / `RosenpassFileProvider`).
- Monotonic history: clients persist trust pins before activation, reject lower generations (`ROLLBACK`), and quarantine equivocating device incarnations (`EQUIVOCATION`).
- Strict package isolation: `core/` and `overlay/` never import `directory/`, `relay/`, or CLI packages.
- Built-in observability and thin non-Go SDKs: all three daemons (`ndx-ipd`, `ndx-relay`, `ndx-netd`) emit pure-stdlib `log/slog` logs and Prometheus `0.0.4` metrics, and zero-dependency Python (`sdk/python`) and TypeScript (`sdk/typescript`) clients speak `/broker/v1/` and `PNX1`.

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
| [External qualification drills](qualification-drills.md) | Playbook | Run separate-UID `ndx-netd` + Mode 2 failover, multi-host NAT `ndx-relay`, and native OpenBSD/FreeBSD/macOS drills |
| [API and CLI reference](api-reference.md) | Reference | Inspect all wire record kinds, error codes, Go interfaces, and CLI flags |

For AI coding agents integrating `ndx-ip` into external software, read [AGENTS-IMPLEMENT.md](../AGENTS-IMPLEMENT.md).

## Architecture decisions

Read these architectural decision records for low-level transport and consensus rationale:

- [ADR 0001: Relay authentication and endpoint identity](decisions/0001-relay-bind.md)
- [ADR 0002: Directory publication and recovery](decisions/0002-directory-publication.md)
- [ADR 0003: Strict post-quantum WireGuard transport (`PQ_STRICT`)](decisions/0003-pq-strict-transport.md)
- [ADR 0004: Compacted authority checkpoints and dynamic `ndx-ipd` operations](decisions/0004-compacted-checkpoints-and-dynamic-directory.md)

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

To produce byte-reproducible archives and `SHA256SUMS` across all 7 release targets (`linux/{amd64,arm64}`, `openbsd/{amd64,arm64}`, `freebsd/{amd64,arm64}`, `darwin/arm64`) with `-ldflags -X` version stamping, run `tools/release.sh --version v0.1.0-alpha.1 --out-dir ./dist --verify`.
Hardened systemd, OpenBSD `rc.d`, and FreeBSD `rc.d` service templates live under [`deploy/`](../deploy/README.md).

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

### Step 5: Apply live revocation bundles and endpoint updates

When an operator revokes a compromised peer or rotates records and publishes generation `N+1`, call `engine.ApplyBundle(nextBundle)`.
`ApplyBundle` persists the updated trust pin before activation and diffs the active WireGuard peers, packet-filter flows, and TLS sessions:

- Unaffected peers and active HTTP/2 streams survive unrelated generation bumps without dropping.
- Revoked or modified peers and removed flows are terminated immediately before the replacement table takes effect.
- If the local device itself is revoked (`REVOKED`), `ApplyBundle` (and online `ApplyView`) tears down active sessions, persists the updated pin, and blocks traffic fail-closed.

To update remote WireGuard endpoints dynamically without restarting the engine (for example, when Mode 1/2 views publish new endpoints or relay handles), call `engine.SetEndpoints(endpoints)`.

```go
if err := serverEngine.ApplyBundle(nextBundle); err != nil {
	return err
}
```

If a peer replays an older bundle, `ApplyBundle` rejects it with `ROLLBACK`.
If a bundle contains conflicting device incarnations, `ApplyBundle` (and online `ApplyView`) sets `Pin.Quarantined = true`, persists the evidence, blocks active traffic, and refuses future updates until operator recovery.

### Strict post-quantum WireGuard (`PQ_STRICT`, Profile 2)

For high-assurance deployments that require post-quantum protection at the WireGuard handshake layer in addition to hybrid PQ TLS 1.3, enable `NetworkManifest.Profile == 2` (`wire.ProfilePQStrict`) and configure `transport.Config.PQPSK`:

- `transport.PQPSKProvider` supplies per-peer 32-byte post-quantum preshared keys with monotonic epochs (`PeerPQPSK`) and live rotation via `Watch`.
- `transport.RosenpassFileProvider` reads atomic Rosenpass-exchanged PSK files in pure Go (`CGO_ENABLED=0`) with zero external cryptographic dependencies.
- `Engine` enforces fail-closed behavior in `PQ_STRICT` mode: missing, zero, or stale PQ-PSKs block peer admission and drop packets until a fresh key arrives; downgrading a pinned `PQ_STRICT` network to Profile 1 fails closed with `POLICY`.

Read [ADR 0003](decisions/0003-pq-strict-transport.md) for the `PQ_STRICT` architecture and external provider qualification rationale.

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

### Step 3: Hot reload, dynamic peers, and graceful drain

When a peer reconnects to `ndx-relay`, the server assigns a fresh opaque session handle.
Call `hb.UpsertPeer(path)`, `hb.RemovePeer(addr)`, or `hb.UpdateHandle(syntheticPeer, newHandle)` only with endpoints and handles authenticated through your scoped directory view.
Never infer relay handles from unauthenticated packets.

`ndx-relay` supports zero-downtime day-2 operations without restarting the process:

- **TLS certificate hot reload:** `ndx-relay` watches `--tls-cert` and `--tls-key` via `internal/tlsreload` and reloads renewed certificates atomically on new handshakes while preserving the pinned `--pin` SPKI (mismatched SPKI or unreadable files fail closed and retain the previous valid certificate).
- **Live `SIGHUP` trust reload:** Atomically replace `--trust` (`mv trust.json.new trust.json`) and send `SIGHUP` to `ndx-relay`. `Server.SetTrust` compiles and swaps the new trust snapshot, immediately evicting newly revoked peers while keeping unaffected tunnels up. Invalid trust files fail closed, increment `ndx_relay_reload_errors_total`, and preserve the previous valid trust snapshot.
- **Graceful `SIGTERM` / `SIGINT` drain:** On shutdown signal, `ndx-relay` logs `"relay draining"`, sets `ndx_relay_draining 1`, sends bounded `DRAIN` frames to active sessions, and flushes via `DrainAndWait` before closing sockets so clients reconnect cleanly.
- **Authenticated observability:** Query `GET /diagnostics` or scrape `GET /metrics` over mutual hybrid TLS 1.3 using an allowlisted `--diagnostics-spki` client certificate to inspect `ndx_relay_active_sessions`, `ndx_relay_trust_revision`, `ndx_relay_draining`, `ndx_relay_forwarding_drops_total`, and `ndx_relay_reload_errors_total`.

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

Package the resulting records with the `enrollment.Pin` (`OnlineMode: 1` or `2`), `DirectorySeed`, PEM `CA`, `Admins` SPKI hex digests, optional `Viewers` map (`SPKI -> ndi:`), and optional `DNSViewer` into `bootstrap.json`.
Store `bootstrap.json` with mode `0600` owned by the `ndx-ipd` daemon UID; `ndx-ipd` enforces `0600` permissions, owner-UID checks, and strict JSON (`DisallowUnknownFields`) before opening durable storage.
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
Pass `--log-format <text|json>` and `--log-level <debug|info|warn|error>` to configure structured `log/slog` output.
Every HTTP/2 connection to `ndx-ipd` requires mutual TLS 1.3 with `X25519MLKEM768` or `SecP384r1MLKEM1024`.
`ndx-ipd` validates bootstrap permissions (`0600`, owner UID), strict JSON fields, roles, and signing identity before opening durable storage.
Server, client, and voter TLS certificates reload atomically on new handshakes via `internal/tlsreload` while preserving the provisioned SPKI.
Authorized callers query `GET /v3/diagnostics` for directory lifecycle metadata and `GET /v3/metrics` for Prometheus `0.0.4` metrics (`ndx_ipd_generation`, `ndx_ipd_raft_leader_id`, `ndx_ipd_raft_applied_index`, `ndx_ipd_active_streams`, and TLS expiry gauges).
For long-lived clusters past `5,000+` generations, compacted dual-root-signed `AuthorityCheckpoint` epochs keep cold sync `O(1)` in history length while preserving every cumulative `Denied` entry, `Floor`, and tombstone proof (see [ADR 0004](decisions/0004-compacted-checkpoints-and-dynamic-directory.md)).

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
When a generation advances (such as a peer revocation), `ApplyView` persists the new trust pin and diffs active peers, flows, and sessions so unaffected peers stay connected while revoked or modified peers terminate immediately.
If online equivocation (`EQUIVOCATION`) or local-device revocation (`REVOKED`) occurs, `ApplyView` persists the quarantined or revoked pin and blocks traffic fail-closed.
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

Read [ADR 0002](decisions/0002-directory-publication.md) and [ADR 0004](decisions/0004-compacted-checkpoints-and-dynamic-directory.md) for consensus, compacted checkpoint, and archive guarantees.

### Step 7: Dynamic viewers, live relay mappings, and admin rotation

`ndx-ipd` derives active viewer TLS SPKIs directly from verified `IPNodeRecord.TLS` digests in `directory.db`.
`bootstrap.Viewers` is optional; enrolling a new device through `POST /v3/records` immediately authorizes its certificate SPKI without restarting `ndx-ipd`, and revoking a device immediately denies future `/v3/view`, `/v3/stream`, and `/v3/diagnostics` requests with HTTP `403`.

Authorized admins can also update short-lived relay handle mappings and rotate admin SPKIs live without restarting `ndx-ipd`:

- `POST /v3/mappings` (`{"mappings":[...]}`): replicates updated short-lived relay handle mappings across Mode 1 or Mode 2 without advancing signed directory `Generation`, immediately pushing refreshed `PeerView.Handles` to active `/v3/stream` subscribers.
- `POST /v3/admins` (`{"admins":["<64-hex-spki>",...]}`): replicates a non-empty list of distinct non-zero admin SHA-256 SPKI digests, immediately authorizing new admins and rejecting removed admins with HTTP `403`.

### Step 8: Mode 2 voter replacement and backup/restore runbook

Use single-step overlapping-majority replacement (`3 -> 4 -> 3` or `5 -> 6 -> 5`) to replace a failed or retiring Mode 2 Raft voter without downtime or unauthenticated snapshots.
Never reduce a live cluster below 3 voters, and never copy `raft.db` from one voter to another.

<!-- ndx-ste-mode: procedure -->

#### Online backup and archive verification

1. Take a consistent read-only `bbolt` backup from a healthy voter using `Store.Backup(dstPath)` (writes a private `0600` temp file in the destination directory and renames atomically).
2. Verify the backup independently before moving or restoring it by opening it with `state.Open` and calling `Store.VerifyArchive()`.
3. Keep the backup restricted to mode `0600` on private storage. Never overwrite a live voter's `directory.db` with an older backup.

#### Replace a failed Mode 2 voter (`{1,2,3} -> {1,2,3,4} -> {1,2,4}`)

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

#### Failure handling

- **Archive generation mismatch:** If a write committed on the leader between `Store.Backup` and `POST /v3/voters` (`add`), voter `4` rejects the mismatched `MsgSnap` fail-closed. Stop voter `4`, delete its uninitialized `raft.db`, re-seed `directory.db` from a fresh verified `Store.Backup` during a quiet write window, and restart voter `4`.
- **Corrupted backup:** `Store.VerifyArchive()` or `state.Open` fails closed before joining; discard the backup and take a fresh `Store.Backup` from a verified healthy voter.
- **Invalid membership transition:** Attempting to remove a voter at size `3`, exceed `6` voters, or add a duplicate ID or SPKI returns HTTP `409` and leaves active membership unchanged.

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
- The Unix domain socket uses mode `0600` owned by the client UID (`--uid`). On Linux systemd deployments, `ndx-netd.service` uses minimal `CAP_CHOWN` to `chown` the socket to `--uid` while keeping `ndx-ipd` and `ndx-relay` with empty capability sets (see [`deploy/README.md`](../deploy/README.md)).
- On Linux and OpenBSD, every connection undergoes `SO_PEERCRED` verification against `--uid`; FreeBSD and macOS (`darwin/arm64`) enforce `LOCAL_PEERCRED`.
- `broker.Server` maintains a bounded per-`(capability, generation)` HTTP/2 connection pool so distinct capabilities never share streams and revoked or rotated generations are evicted immediately.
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

`ndx-netd` treats `device.json` as immutable after startup (never rewriting `WG`, `TLS`, or `RelaySeed` private keys) and atomically persists updated `enrollment.Pin` trust state to sibling `pin.json` (`0600`) in the same `0700` state directory before activating a new view. Legacy deployments without `pin.json` initialize from `Pin` in `device.json` and migrate automatically on first persist.
Online mode uses `snapshot.Supervisor` to rotate across `Streams` on disconnect or after 50 seconds without a complete update, enforcing the persisted `minimum_generation` floor while expired views fail closed.
Note: `Streams` replaces the removed singular `Stream` field.
On permanent trust, revocation, rollback, or quarantine failures, `ndx-netd` stops immediately.
Directory client TLS certificates reload atomically on new handshakes while preserving the provisioned SPKI.
Optional `RelayURL`, `RelayPin`, `RelaySeed`, `RelayGrantFile`, `RelayDirect`, and `RelayPeers` fields enable `ndx-relay` `HybridBind` traversal with proactive `RelayGrant` renewal (within the 60-second limit), session handle continuity, and automatic handle updates from authenticated `PeerView` streams.
Optional CLI flags on `ndx-netd serve`:

- `--ingress FILE`: enables optional `PNX1` authenticated HTTP ingress routing.
- `--metrics-listen ADDR`: exposes optional loopback-only Prometheus `0.0.4` `/metrics` (disabled by default; metrics are always available on the authenticated Unix socket at `GET /broker/v1/metrics`).
- `--log-format <text|json>` and `--log-level <debug|info|warn|error>`: configure structured `log/slog` output.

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

### Step 3: Call services from Python, TypeScript, or shell over HTTP-on-Unix

Zero-dependency thin client SDKs for Python (`sdk/python/ndx_broker`) and TypeScript (`sdk/typescript`) implement `/broker/v1/*` nonce acquisition, client-side C1/C2 request validation, 2 MiB framing caps, error mapping, and `PNX1` header verification against the pinned `broker/testdata/protocol.json` and `ingress/phc/testdata/frames.json` test vectors.

```python
from ndx_broker import BrokerClient, Call

client = BrokerClient("/run/ndx-netd/ip.sock")
me = client.identity()
resp = client.call(
    Call(
        name="sensor.east.ndx.internal",
        service_name="inventory",
        action="read",
        consequence=1,
        method="GET",
        path="/inventory",
    )
)
print(me.generation, resp.status, resp.body.decode())
```

See [`sdk/python/README.md`](../sdk/python/README.md) and [`sdk/typescript/README.md`](../sdk/typescript/README.md) for installation and full API usage.

Shell scripts and other runtimes can also talk directly to `/broker/v1/*` over the Unix socket:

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
Every error response carries the plain-text protocol error code in the response body with a differentiated HTTP status: `403` for policy, authorization, replay, or revocation rejections (`DENIED`, `POLICY`, `REPLAY`, `REVOKED`, `TRUST`, `EQUIVOCATION`, `SCOPE`), `413` for size or nonce-capacity limits (`LIMIT`), `429` for concurrency-slot saturation (`LIMIT`), `502` for upstream transport or timeout failures (`UNAVAILABLE`), and `503` for stale or unavailable overlay state (`STALE`, `UNAVAILABLE`).

### Broker endpoints summary

| Method and path | Purpose |
|---|---|
| `GET /broker/v1/identity` | Returns public `ndi:` ID, incarnation, generation, peer count, and a fresh `Ndx-Request-Id` header |
| `GET /broker/v1/diagnostics` | Returns local lifecycle metadata for directory stream failover, generation, and relay renewal |
| `GET /broker/v1/metrics` | Returns Prometheus `0.0.4` telemetry (`ndx_netd_generation`, `ndx_netd_stale`, `ndx_netd_peers`, `ndx_netd_broker_requests_total`) |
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
Both `Engine.ApplyBundle` (Mode 0) and `Engine.ApplyView` (Mode 1/2) persist the quarantined pin with conflict evidence, block active traffic, and refuse further activations until operator recovery.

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

### Procedure 5: Replace a Mode 2 Raft voter or restore from online backup

<!-- ndx-ste-mode: description -->

Use consistent `Store.Backup` snapshots verified with `Store.VerifyArchive()` and single-step overlapping-majority `POST /v3/voters` transitions (`3 -> 4 -> 3` or `5 -> 6 -> 5`).
Follow Step 8 of the [Directory HA and DNS tutorial](directory-ha-dns-tutorial.md#step-8-mode-2-voter-replacement-and-backuprestore-runbook) and [ADR 0004](decisions/0004-compacted-checkpoints-and-dynamic-directory.md) for exact archive-seeding and recovery steps.

### Security verification checklist

<!-- ndx-ste-mode: description -->

Before you approve a production deployment, make sure automated tests cover these negative controls:

- Classical-only TLS 1.3 client handshake fails closed.
- Unauthorized third peer fails WireGuard and service admission.
- Provider attempting reverse initiation to a client fails with `DENIED`.
- Applying a lower bundle generation fails with `ROLLBACK`.
- Applying a conflicting incarnation sets `Quarantined = true`, persists the pin, and fails closed with `EQUIVOCATION` in both Mode 0 (`ApplyBundle`) and Mode 1/2 (`ApplyView`).
- Calling an expired view fails `Lookup` and `Dial` with `STALE` even while positive DNS `Discover` stays within `DNSStaleGrace` (capped at `300s`).
- In `PQ_STRICT` (`Profile 2`) zones, missing, zero, or expired PQ-PSKs fail closed and downgrading to Profile 1 returns `POLICY`.
- Updating `ndx-relay` via `SIGHUP` with a revoked peer drops that peer immediately (`DENIED: relay` on reconnect) while unaffected tunnels continue serving traffic, and `SIGTERM` flushes `DRAIN` frames before closing sockets.

# External Qualification Drills

<!-- ndx-ste-mode: procedure -->

## External Qualification Drills

This playbook defines the three external-environment qualification drills required to
validate `ndx-ip` beyond single-host Linux CI:

1. **Drill 1 — Separate-UID `ndx-netd` + live Mode 2 Raft failover** (`tools/qualification/drill1_separate_uid_failover.sh`)
2. **Drill 2 — Multi-host NAT traversal via `ndx-relay`** (`tools/qualification/drill2_multihost_nat_relay.sh`)
3. **Drill 3 — Native OpenBSD, FreeBSD, and macOS (`darwin/arm64`) test suites** (`tools/qualification/drill3_native_bsd_macos.sh`)

All commands below use placeholder hostnames and RFC 5737 documentation IP addresses.
Never commit private hostnames, internal IP addresses, or credentials into qualification reports.

### Prerequisites

- Verified reproducible release binaries built with `tools/release.sh` (see `deploy/README.md`).
- **Drill 1:** One multi-account Unix host with three distinct OS accounts (`UID A` for `ndx-netd`, `UID B` authorized via `--uid`, and `UID C` unauthorized) and a live 3-node Mode 2 `ndx-ipd` cluster.
- **Drill 2:** Two NATted hosts with direct UDP blocked between them plus a reachable `ndx-relay` host configured with `--diagnostics-spki` and `--log-format json`.
- **Drill 3:** Native OpenBSD, FreeBSD, and macOS (`darwin/arm64`) hosts with Go 1.27+ installed.

### Drill 1: Separate-UID `ndx-netd` + Mode 2 Raft Failover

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

#### Required Known-Bad Controls (Drill 1)

- **Separate-UID rejection:** `UID C` attempting `GET /broker/v1/identity` over `broker.sock` must fail closed via kernel peer-credential checks (`SO_PEERCRED` / `LOCAL_PEERCRED` / `getpeereid`).
- **Quorum loss:** Stopping 2 of 3 Mode 2 Raft voters must cause write mutations (`POST /v3/records`) to fail closed (`409` / timeout) until quorum is restored.

### Drill 2: Multi-Host NAT Traversal via `ndx-relay`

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

#### Required Known-Bad Controls (Drill 2)

- **Targeted revocation on `SIGHUP`:** Replacing `trust.json` with a snapshot revoking one test peer and sending `SIGHUP` must advance `ndx_relay_trust_revision`, drop the revoked peer's tunnel, and keep unaffected relayed peers connected.
- **Graceful `SIGTERM` drain:** Stopping `ndx-relay` must emit `DRAIN` frames (`ndx_relay_draining 1` / JSON `relay draining` log) before closing sockets, allowing clients to reconnect cleanly after restart.

### Drill 3: Native OpenBSD, FreeBSD, and macOS Suites

Run the native qualification script on each target operating system:

```sh
tools/qualification/drill3_native_bsd_macos.sh
```

Confirm zero unexpected skips and record:

- Sanitized `uname -sr` and `uname -m`
- `go version` and tested commit SHA (`git rev-parse HEAD`)
- Full pass output of `CGO_ENABLED=0 go test -v -count=1 -run TestSocket ./broker` (which exercises `internal/peercred` platform peer-credential checks; `internal/peercred` has no standalone `*_test.go` files)
- Full pass output of `CGO_ENABLED=0 go test -count=1 ./...`

### Evidence Recording Template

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
| `overlay/transport` | Pure-Go `Engine`, packet filter, live peer/flow diffing, `PQ_STRICT` (`PQPSKProvider` / `RosenpassFileProvider`), mandatory hybrid PQ TLS 1.3 | `golang.zx2c4.com/wireguard` (`gvisor/netstack`) |
| `relay` | Encrypted WSS `Server` (pre-compiled `Trust`, `DrainAndWait`), `Client` (proactive grant renewal), and dynamic `HybridBind` | `github.com/coder/websocket`, `wireguard/conn` |
| `directory/*` | `bbolt` archive (`O(1)` compacted cold sync), `etcd/raft` Mode 2 (`ConfChange` voter replacement), `snapshot.Supervisor`, `/v3/*`, `miekg/dns` | `etcd/raft/v3`, `bbolt`, `miekg/dns`, `protobuf` |
| `broker` | `AF_UNIX` `0600` (`SO_PEERCRED` / `LOCAL_PEERCRED`), bounded per-`(capability, generation)` HTTP/2 pool, `/broker/v1/*` | Standard library only |
| `ingress/phc` | Authenticated `PNX1` binary-framed HTTP ingress codec and verification | Standard library only |
| `internal/telemetry` | Pure-stdlib `log/slog` configuration and Prometheus `0.0.4` metrics renderer | Standard library only |
| `internal/tlsreload` | Atomic SPKI-pinned PEM certificate hot reloader shared across daemons | Standard library only |
| `sdk/python`, `sdk/typescript` | Zero-dependency thin `/broker/v1/` and `PNX1` client SDKs verified against pinned protocol vectors | Zero third-party runtime deps |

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
`*transport.Engine` additionally exposes `SetEndpoints` for live endpoint updates and supports `wire.ProfilePQStrict` (`Profile == 2`) through `transport.PQPSKProvider` and the pure-Go `transport.RosenpassFileProvider`.

### CLI command summary

| Binary | Primary commands and flags |
|---|---|
| `ndxctl` | `--version`, `[-dir PATH] init [--recovery]`, `site create <label> <subnet>`, `enroll <site> <node>`, `grant <client> <provider>`, `bundle build`, `bundle verify <file>`, `recover <share1> <share2>`, `demo [--pipes]` |
| `ndx-ipd` | `--version`, `serve --mode <1\|2> --data-dir PATH --listen ADDR [--dns-listen ADDR] --tls-cert FILE --tls-key FILE --bootstrap FILE [--raft-id N --raft-peers LIST] [--raft-join] [--log-format text\|json] [--log-level LEVEL]` (`GET /v3/view`, `GET /v3/stream`, `GET /v3/diagnostics`, `GET /v3/metrics`, `POST /v3/records`, `POST /v3/rollback`, `POST /v3/mappings`, `POST /v3/admins`, `POST /v3/voters`) |
| `ndx-relay` | `--version`, `serve --listen ADDR --tls-cert FILE --tls-key FILE --pin HEX --network HEX --trust FILE [--max-connections N] [--diagnostics-spki HEX] [--diagnostics-ca FILE] [--log-format text\|json] [--log-level LEVEL]` (`WSS /v1/relay`, `GET /diagnostics`, `GET /metrics`, `SIGHUP` trust reload, `SIGTERM` graceful drain) |
| `ndx-netd` | `--version`, `serve --socket PATH --uid N --state FILE [--bundle FILE] [--ingress FILE] [--metrics-listen ADDR] [--log-format text\|json] [--log-level LEVEL]` (`/broker/v1/{identity,diagnostics,metrics,resolve,verify,call}`) |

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

Runtime peer mutations (`UpsertPeer`, `UpdateDirect`, `RemovePeer`) validate the
synthetic IPv6 address (non-zero port, empty zone, not IPv4-in-IPv6), non-zero
handle, and optional direct endpoint before mutating `HybridBind` state. Changing
a peer's direct endpoint advances a per-peer direct generation counter and resets
stale direct progress and probe backoff so authenticated probing begins promptly
while WSS carries traffic seamlessly; pre-update observed endpoints cannot
overwrite the updated direct endpoint. For NAT port-rebind discovery on a unique
direct-configured peer IP, `HybridBind` attaches the observed UDP source to the
received `endpoint` without mutating `p.direct` or `p.progress` on receive; the
observed source is adopted only after WireGuard cryptographically authenticates
the peer and sends a handshake response (type 2) or encrypted transport packet
(type 4) to that endpoint (never on cookie response type 3). Unknown or forged
UDP packets never promote direct progress or hijack direct endpoints.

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

> **P11 update:** See [ADR 0004](0004-compacted-checkpoints-and-dynamic-directory.md)
> for `v3.0-draft` compacted authority checkpoints (`O(1)` cold sync past
> 5,000+ generations), dynamic viewer/mapping/admin operations in `ndx-ipd`, and
> controlled Mode 2 `etcd/raft` voter replacement (`ConfChange` and
> archive-seeded catch-up).

## Strict post-quantum WireGuard transport (PQ_STRICT)

### Strict post-quantum WireGuard transport (PQ_STRICT)

`P08` activates `NetworkManifest.Profile == 2` (`ProfilePQStrict`) for high-assurance
overlays without introducing any custom post-quantum key-exchange protocol. In
`PQ_STRICT` mode, every WireGuard peer must hold a fresh, non-zero 32-byte
post-quantum preshared key (PQ-PSK) in addition to mandatory hybrid PQ TLS 1.3
(`X25519MLKEM768` / `SecP384r1MLKEM1024`) on the upper overlay transport.

#### External provider qualification (`cunicu.li/go-rosenpass@v0.5.42`)

Before implementation, `cunicu.li/go-rosenpass@v0.5.42` was qualified in an
isolated scratch module against `ndx-ip`'s Apache-2.0, `CGO_ENABLED=0`,
7-target static-build, and embeddable SDK constraints:

- **What passed:** The module is Apache-2.0 (`LICENSE`, `LICENSES/Apache-2.0.txt`),
  contains zero CGO files, and cross-compiles with `CGO_ENABLED=0` across all 7
  targets (`linux/{amd64,arm64}`, `openbsd/{amd64,arm64}`,
  `freebsd/{amd64,arm64}`, `darwin/arm64`) **only** when the root `go.mod` adds
  `replace github.com/cloudflare/circl => github.com/cunicu/circl v0.0.0-20230801113412-fec58fc7b5f6`.
- **Why direct import into `overlay/transport` is rejected at this revision:**
  1. **Non-transitive `replace` breaks embeddable SDK consumers:** Plain
     `go get cunicu.li/go-rosenpass@latest` fails with
     `cannot find module providing package github.com/cloudflare/circl/kem/mceliece/mceliece460896`.
     Go ignores `replace` directives in non-main dependency modules, so adding
     this `replace` to `github.com/ndx-au/ndx-ip/go.mod` would break every
     downstream Go application embedding `overlay/transport`.
  2. **Unaudited and pre-FIPS algorithms:** The `go-rosenpass` README explicitly
     warns that it has not received a third-party security audit, and it uses
     pre-standardization `kyber512` plus a 2023 unmerged `circl` Classic
     McEliece fork rather than audited FIPS 203 ML-KEM.
  3. **Linux-specific transitive coupling:** Importing root
     `cunicu.li/go-rosenpass` pulls `github.com/cilium/ebpf`,
     `github.com/gopacket/gopacket`, and `github.com/mdlayher/socket` into the
     embeddable client SDK (`SinglePortUDPConn` returns `errors.ErrUnsupported`
     on non-Linux targets).
  4. **Key-size protocol mismatch:** Classic McEliece 460896 static public keys
     (~524 KiB) do not fit `core/wire.TransportKeyBinding` (32-byte X25519
     `WG` public key) without a protocol extension or out-of-band provisioning.

#### Architecture and fail-closed invariants

Per `AGENTS.md`, `ndx-ip` never invents a custom PQ key-exchange protocol.
Instead, `P08` separates protocol-agnostic PQ-PSK enforcement from external PQ
key negotiation behind a pure-Go interface:

- **Profile and downgrade protection (`core/wire`, `enrollment`, `overlay/admission`):**
  `core/wire` exports `ProfileStandard` (`1`) and `ProfilePQStrict` (`2`) with
  zero wire-format changes. `enrollment` tracks `Pin.Profile` (backward-compatible
  `omitempty`) and enforces monotonic profile pinning: once a trust pin locks
  onto `ProfilePQStrict`, any subsequent manifest claiming `ProfileStandard`
  fails closed with `POLICY` rather than silently relaxing transport security.
  `overlay/admission.Table` exposes `Profile()` and `PQStrict()`.
- **Injectable provider (`overlay/transport/pqpsk.go`):**
  `PQPSKProvider` delivers validated per-peer `PQPSKUpdate` events (`Peer`,
  32-byte non-zero `Key`, future `ExpiresAt`, monotonic `Epoch`, or explicit
  invalidation/unavailability). `overlay/transport` remains pure-Go stdlib plus
  `wireguard-go` with zero external PQ-PSK dependencies.
- **Audited out-of-process Rosenpass integration (`overlay/transport/pqpsk_rosenpass.go`):**
  `RosenpassFileProvider` pairs `ndx-ip` with an audited external Rosenpass
  daemon (`rosenpass` Rust daemon or standalone `go-rosenpass` CLI) using the
  official atomic `key_out` file contract across all 7 targets. It opens peer
  PSK files with `O_NOFOLLOW`/`O_NONBLOCK`, enforces regular-file type,
  `0600` permissions, owner-UID match, 32-byte raw or standard base64 decoding,
  non-zero key validation, and bounded mtime freshness (`MaxAge`).
- **Defense-in-depth fail-closed `PQ_STRICT` state machine (`overlay/transport`):**
  1. Effective strict mode is `Config.PQStrict || table.PQStrict()`. Opening or
     applying a view under effective `PQ_STRICT` with `Config.PQPSK == nil`
     fails closed with `POLICY` and leaves zero WireGuard peers installed.
  2. Under `PQ_STRICT`, admitted WireGuard peers are **not** installed into
     `wireguard-go` with an all-zero classical PSK. Each peer is installed only
     after a valid, non-zero, unexpired PQ-PSK arrives.
  3. `filter` enforces per-peer unexpired PQ-PSK readiness on **every** packet
     (initial SYN, SYN-ACK, and established TCP packets) and purges active TCP
     flows immediately when a peer's PSK is cleared or expired. `Dial`,
     `DialStream`, and `listener` accept verification also check peer PSK
     readiness fail-closed.
  4. Periodic PSK rotation updates an already-installed peer live via
     `e.dev.IpcSet("public_key=<hex>\npreshared_key=<hex>\n")` without calling
     `block()` or `RemoveAllPeers()`, preserving healthy active TCP and HTTP/2
     streams across rotations.
  5. PSK TTL expiry, provider error/closure, or any invalid/all-zero/poisoned
     update immediately clears `filter` readiness, closes tracked sessions for
     that peer, and removes the peer from `wireguard-go`
     (`public_key=<hex>\nremove=true\n`) — never falling back to classical
     WireGuard.

#### Upstream qualification gate for future direct pure-Go adoption

Directly importing any future pure-Go PQ-PSK module (`cunicu.li/go-rosenpass` or
a standardized FIPS 203 ML-KEM WireGuard PSK module) into `overlay/transport`
requires satisfying all five gates first:

1. **Zero `go.mod` `replace` directives:** Clean transitive `go get` with no
   root module fork replacements.
2. **Independent cryptographic audit:** Published third-party security audit
   covering standardized FIPS 203 ML-KEM or an audited PQ-PSK protocol.
3. **Pure-Go 7-target portability:** `CGO_ENABLED=0` builds across
   `linux/{amd64,arm64}`, `openbsd/{amd64,arm64}`, `freebsd/{amd64,arm64}`, and
   `darwin/arm64` without pulling Linux-only eBPF or packet-capture packages
   into the embeddable client SDK.
4. **License compatibility:** Apache-2.0, MIT, or BSD license compatible with
   `ndx-ip`'s public Apache-2.0 distribution.
5. **Explicit boundary allowlist:** An explicit allowlist entry in
   `boundary_test.go` scoped solely to `overlay/transport`.

Until those criteria are met, `boundary_test.go` rejects all `go.mod` `replace`
directives (both filesystem and remote/versioned forks) and blocks unapproved
external PQ-PSK imports across every package in the repository.

## Compacted authority checkpoints and dynamic `ndx-ipd` operations

### Compacted authority checkpoints and dynamic `ndx-ipd` operations

`P11` eliminates the `< 4,096` generation cold-sync scaling cliff, removes
restart-only viewer/mapping/admin coupling in `ndx-ipd`, and adds controlled
single-voter replacement for Mode 2 `etcd/raft` clusters while keeping the
`NDX-Protocol` `v3.0-draft` wire format completely unchanged.

#### Upstream `NDX-Protocol-docs` (`v3.0-draft`) wire-compatibility record

Before implementation, `ndx-au/NDX-Protocol-docs@main`
(`49ad01999f7b193b18c76a53ef7d91ef01486913`) was checked against the schemas
pinned in `ndx-ip` (`3e30f3b8655bcb2434b78c3d9db348b4259e3b7f`). The CDDL
schemas (`schemas/core/core.cddl`, `schemas/ip/ip.cddl`) are byte-identical
across both revisions, and `v3.0-draft` already specifies compacted cold sync
with zero new wire record kinds:

- `KindAuthorityCheckpoint` (`11`) already carries the dual-root-signed,
  complete cumulative `Floors` and `Denied` restriction sets for the zone.
- `KindNetworkManifest` (`32`) already carries the dual-root-signed `Minimum`
  (`Positive`) directory generation floor.
- `core/revocation.md`, `profiles/ip/directory.md`, and
  `profiles/ip/enrollment.md` explicitly authorize cold sync via either a
  trusted checkpoint ID with sequence minimum or a dual-root-signed compacted
  checkpoint epoch at `sequence >= NetworkManifest.Minimum`.
- All 54 pinned vectors in `conformance/testdata/v3/` remain untouched and
  binding. Zero wire-format or CDDL deviations are introduced.

The `< 4,096` generation ceiling was strictly a local implementation limitation:
`directory/state/store.go` unconditionally prepended every historical
`AuthorityCheckpoint` from generation `1` on cold sync, and
`enrollment/online.go` unconditionally required `uint64(len(chain)) == gen`.

#### 1. Compacted authority checkpoints and `O(1)` cold sync (`P11-S02`, `P11-S03`)

##### Core and enrollment verification contract (`P11-S02`)

- **`core/revocation.State.ApplyCompacted(root, record, minimum, now)`:**
  Verifies a dual-root-signed `AuthorityCheckpoint` (`Kind 11`) at
  `Sequence >= minimum` (requiring non-zero `Previous` whenever `Sequence > 1`)
  without requiring contiguous step-by-step replay from sequence `1`.
  - Rejects with `ROLLBACK` if `Sequence < max(s.Checkpoint.Sequence, minimum)`,
    if `Zone != s.Zone`, if `Sequence > 1` with zero `Previous` (or `Sequence == 1`
    with non-zero `Previous`), if any previously recorded `Denied` ID is omitted,
    or if any previously recorded stream `Floor` is omitted or lowered.
  - Rejects with `EQUIVOCATION` if `Sequence == s.Checkpoint.Sequence` and
    `record.Body.ID() != s.Checkpoint.ID`.
  - Rejects with `SIGNATURE` / `TRUST` on invalid root signature or zone mismatch.
  - Existing `State.Apply` semantics remain 100% unchanged so all 54 conformance
    vectors stay strictly enforced.
- **`enrollment` (`online()` and `evidence.restrictions()`):**
  Let `epoch := uint64(e.manifest.Minimum)` (dual-root-signed, `manifest.Sequence >= pin.Manifest`, no downgrade) and `gen := cp.Body.Sequence`.
  1. **Compacted epoch (`epoch > 1`):** Accepts a contiguous dual-root-signed
     `AuthorityCheckpoint` tail covering `[epoch .. gen]` (`O(1)` single
     checkpoint when `epoch == gen`; `O(gen - epoch + 1)` otherwise). Every prior
     `Pin.Denied` and `Pin.Floors` restriction and every `RevocationTombstone`
     present in the view must be preserved and reflected in the active
     `AuthorityCheckpoint`; any omission or regression fails closed with
     `ROLLBACK`.
  2. **Warm/pinned anchor (`pin.Checkpoint != 0` and `gen > pin.Generation`):**
     When `epoch <= pin.Generation`, accepts a contiguous dual-root-signed tail
     `(pin.Generation .. gen]` linking directly from `pin.Checkpoint` without
     requiring checkpoints `1 .. pin.Generation`.
  3. **Uncompacted cold start (`epoch == 1` and `pin.Checkpoint == 0`):**
     Preserves full contiguous chain verification `[1 .. gen]`, keeping legacy
     uncompacted cold-sync behavior intact.
  - **Tombstone continuity and coverage:** Verifies every `RevocationTombstone`
    signature, enforces monotonic `Pin.Tombstones` prefix preservation, and
    requires every tombstone's denial or stream floor to be covered by the
    active `AuthorityCheckpoint` (`Denied` / `Floors`).
  - **Provisioning helper:** `enrollment.Network.AdvanceMinimum(minimum, now)`
    signs a higher-sequence `NetworkManifest` advancing `Minimum` monotonically
    for compacted epoch publication without modifying wire types.

##### Directory state and `O(1)` serving contract (`P11-S03`)

- **Archive retention and bounded suffix assembly (`directory/state/store.go`):**
  `Store` retains the full immutable `archive`, `checkpoints`, and `tip/history`
  buckets in `bbolt` so `Store.VerifyArchive()` and forward-only rollbacks remain
  completely auditable.
  - Each committed `Zone` exposes its committed manifest compaction floor
    (`epoch := max(1, z.ManifestMinimum())`).
  - On cold or reset views (`cursor.Generation == 0`), `Store.View` computes
    `start := max(1, epoch)` and loads only the bounded historical checkpoint
    suffix `[start .. gen-1]` by walking `tip/history` backward from `gen` down
    to `start`, verifying every entry's SHA-256 chain link against `head`. When
    `epoch == gen`, zero historical checkpoints are prepended (`O(1)` transfer).
  - The `4096` object / `enrollment.MaxBundle` (`64 MiB`) transfer limit applies
    strictly to the bounded served view (`gen - start + scoped objects`), not to
    cumulative `z.Pin.Generation`, allowing cold sync past `5,000+` generations.
- **Consistent online backup (`Store.Backup(dstPath)`):**
  Produces a consistent read-only `bbolt` snapshot via `tx.CopyFile` written to
  a private `0600` temporary file in the destination directory and atomically
  renamed into place. The resulting backup opens cleanly with `state.Open` and
  passes `Store.VerifyArchive()`.

##### Compacted checkpoint known-bad failure invariants

- Compacted checkpoint omitting any historical `Denied` ID -> `ROLLBACK`.
- Compacted checkpoint omitting or lowering any historical stream `Floor` -> `ROLLBACK`.
- Compacted view carrying an uncovered `RevocationTombstone` -> `ROLLBACK`.
- Uncompacted cold view (`Minimum == 1`, `Pin.Checkpoint == 0`) missing any
  intermediate checkpoint -> `ROLLBACK`.
- Tampered `NetworkManifest.Minimum` or `AuthorityCheckpoint` signature -> `SIGNATURE`.
- Same-sequence conflicting `AuthorityCheckpoint` ID -> `EQUIVOCATION`.
- Corrupted `tip/history` entry within the served suffix -> `Store.View` and
  `Store.VerifyArchive()` fail closed (`TRUST`).
- Requesting `minimum_generation > Store.Generation()` -> `ROLLBACK` / HTTP `503`.

#### 2. Dynamic `ndx-ipd` viewers, relay mappings, and admin rotation (`P11-S04`)

##### Dynamic viewer derivation

- `enrollment.Zone.Viewers()` derives the active `map[[32]byte]w.ID` from
  verified `IPNodeRecord.TLS -> Device` entries, excluding any device present in
  `Pin.Denied`.
- `state.Store` exposes concurrency-safe `Store.Viewer(spki [32]byte) (w.ID, bool)`
  and `Store.Viewers() map[[32]byte]w.ID`.
- `snapshot.API` resolves viewer authentication (`GET /v3/view`,
  `GET /v3/stream`, `GET /v3/diagnostics`) by checking `Store.Viewer(spki)`
  first and falling back to optional static `API.Viewers` entries **only** when
  the device is not denied in `Store`.
- Enrolling a new device via `POST /v3/records` immediately authorizes its TLS
  SPKI without restarting `ndx-ipd`; revoking a device immediately denies future
  view/stream/diagnostics requests with HTTP `403`.
- In `cmd/ndx-ipd`, `bootstrap.Viewers` becomes optional (still strictly
  validated when present for static overrides or pre-generation-1 bootstrap).

##### Runtime relay `Mappings` and admin SPKI rotation

- **Relay handle mappings (`POST /v3/mappings`):**
  Admin-authenticated over hybrid mTLS HTTP/2 with strict JSON
  (`DisallowUnknownFields`, single object, bounded body). Validates non-empty
  non-zero handle values, known relay/viewer fields, and expiry; prunes expired
  entries; replaces `Store` mappings atomically via `Store.SetMappings` and
  broadcasts on `s.changed` so live `/v3/stream` subscribers immediately receive
  refreshed `PeerView.Handles` **without** advancing signed directory
  `Generation`.
- **Admin SPKI rotation (`POST /v3/admins`):**
  Admin-authenticated over hybrid mTLS HTTP/2 with strict JSON
  (`DisallowUnknownFields`, single object, bounded body). Validates a non-empty
  list of distinct non-zero 32-byte hex SHA-256 SPKI digests; replaces the
  active admin set atomically (protected by `sync.RWMutex`), immediately
  authorizing new admins and revoking removed admins without restarting
  `ndx-ipd`.
- **Mode 1 and Mode 2 replication:**
  In Mode 1 (`consensus.Single`), mappings and admin updates apply locally. In
  Mode 2 (`consensus.Node`), mappings and admin updates replicate through Raft
  control commands (committed and persisted in Raft log/state without mutating
  signed `bbolt` directory generations) so leaders and followers converge
  consistently and survive restarts.
- **Diagnostics:** `GET /v3/diagnostics` reads dynamic viewer and admin counts
  under lock so live updates remain race-free and accurate.

##### Dynamic operations known-bad failure invariants

- Unauthenticated, non-viewer, or revoked SPKI calling `GET /v3/view`,
  `GET /v3/stream`, or `GET /v3/diagnostics` -> HTTP `403`.
- Enrolled non-admin viewer SPKI calling `POST /v3/records`, `POST /v3/rollback`,
  `POST /v3/mappings`, `POST /v3/admins`, or `POST /v3/voters` -> HTTP `403`.
- Removed admin SPKI calling `POST /v3/mappings` or `POST /v3/admins` after
  rotation -> HTTP `403`.
- Empty admin list, zero/malformed/duplicate SPKI hex, invalid mapping, or
  unknown JSON field on `POST /v3/admins` or `POST /v3/mappings` -> HTTP `400`
  with prior active admins and mappings untouched.

#### 3. Controlled Mode 2 `etcd/raft` voter replacement (`P11-S05`)

##### Overlapping-majority membership protocol

- Membership changes use single-step `etcd/raft` `ProposeConfChange`
  (`ConfChangeAddNode` then `ConfChangeRemoveNode`) to preserve overlapping
  quorums (`3 -> 4 -> 3` or `5 -> 6 -> 5`):
  - Allowed voter counts are `3..6` during transition, with target steady-state
    odd sizes `3` or `5`.
  - Removing a voter when `len(voters) <= 3` is rejected (cannot drop below
    minimum fault-tolerant quorum).
  - Adding a voter when `len(voters) >= 6`, with a zero/duplicate voter ID,
    invalid host:port, or zero/duplicate SPKI pin is rejected.
  - Removing an unknown voter ID is rejected.
- `ConfChange.Context` carries authenticated JSON peer metadata
  (`ID`, `Host`, `Pin`) so all voters apply identical `HTTPS` peer updates
  atomically when `pb.EntryConfChange` commits.

##### Dynamic SPKI-pinned `HTTPS` transport and Raft persistence

- `consensus.HTTPS` guards `Hosts` and `Pins` with a `sync.RWMutex` and exposes
  `UpsertPeer(id, host, pin)` and `RemovePeer(id)`. Removing or updating a peer
  evicts and closes its cached `*http.Client`, and `ServeHTTP` immediately
  rejects traffic from removed voters with HTTP `403`.
- `consensus.Node` guards `n.voters` with a mutex, exposes `Voters() []uint64`,
  computes `proposeFloor()` across the active `n.voters` set, persists
  `pb.EntryConfChange` in `raft.db` alongside updated `ConfState` in `snapshot`
  and peer metadata in `meta`, and replays `EntryConfChange` cleanly in
  `restore()` across restarts (even when persisted `ConfState` differs from the
  initial `bootstrap.Voters`).
- **Admin endpoint:** `POST /v3/voters` (Mode 2 only, admin-authenticated,
  strict JSON `DisallowUnknownFields`, `action: "add" | "remove"`) drives
  `AddVoter` / `RemoveVoter`. Non-admins receive HTTP `403`; Mode 1 or malformed
  requests receive HTTP `400`; invalid membership transitions receive HTTP `409`.

##### Archive-seeded post-compaction catch-up and fail-closed snapshot install

- When the Raft WAL still retains index `1` (uncompacted), a replacement voter
  can join from an empty `directory.db` and catch up purely via log replay.
- When the Raft WAL has compacted past index `1`, operators seed the replacement
  voter's `directory.db` from a consistent `Store.Backup` taken from a healthy
  voter and independently verified with `Store.VerifyArchive()`.
- `Node.Receive` and `Node.persist` accept `pb.MsgSnap` / `rd.Snapshot` **only**
  when:
  1. The sender is a currently pinned cluster voter authenticated over hybrid
     mTLS SPKI pinning (`HTTPS.ServeHTTP`), AND
  2. The snapshot metadata and payload carry a valid generation (`uint64`) that
     matches or is covered by the receiver's locally verified
     `state.Store.Generation()` (never installing unverified state from a
     remote Raft snapshot).
- Any unpinned sender, forged snapshot payload, corrupted `directory.db` backup,
  or generation-mismatched snapshot fails closed.

##### Voter replacement known-bad failure invariants

- Removed voter sending `/raft` messages after removal -> HTTP `403` / `broken`.
- Removing a voter at cluster size `3`, adding above `6`, or adding duplicate
  voter ID or SPKI -> fails closed (`400`/`409`) with membership unchanged.
- Non-admin / viewer SPKI calling `POST /v3/voters` -> HTTP `403`.
- Corrupted `directory.db` backup -> fails `Store.VerifyArchive()` / `state.Open`.
- Unpinned or generation-mismatched `MsgSnap` -> fails closed in `Receive()` /
  `persist()`.

#### Cross-references

- Historical Mode 1/2 `P06` design: [ADR 0002](0002-directory-publication.md)
- Operational runbook: [Directory HA and DNS tutorial](../directory-ha-dns-tutorial.md)
- Roadmap and audit traceability: [ROADMAP.md](../../ROADMAP.md) (`P11`),
  [Overhaul audit](../overhaul-audit.md) (Blocker #2, Major #7b, Gap #1)
