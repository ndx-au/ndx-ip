---
title: "Embedded overlay tutorial"
description: "Embed ndx-ip inside Go applications and multi-instance NDX Sentinel meshes using pure-Go WireGuard and hybrid TLS 1.3."
type: Guide
tags: [ndx-ip, embedded, sdk, tutorial, golang, ndx-sentinel]
status: stable
---

<!-- ndx-ste-mode: description -->

# Embedded overlay tutorial

This tutorial shows how to embed `ndx-ip` directly inside Go binaries without opening public TCP ports or requiring root privileges.

## Use cases

Embedded mode fits three common architectures:

- Zero-port microservice mesh: two unprivileged services call each other over encrypted HTTP/2 inside userspace IPv6 stacks.
- Multi-instance **NDX Sentinel** operations plane: **NDX Sentinel** instances bind `/ops/v1/*` exclusively on the overlay while application ingress stays separate.
- Air-gapped appliance telemetry: edge collectors expose bounded read endpoints authenticated by signed static bundles.

## Step 1: Provision custom services and grants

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

## Step 2: Open an embedded engine with pin persistence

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

## Step 3: Serve HTTP/2 over verified overlay streams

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

## Step 4: Resolve by local name and dial over HTTP/2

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

## Step 5: Apply live revocation bundles and endpoint updates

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

## Strict post-quantum WireGuard (`PQ_STRICT`, Profile 2)

For high-assurance deployments that require post-quantum protection at the WireGuard handshake layer in addition to hybrid PQ TLS 1.3, enable `NetworkManifest.Profile == 2` (`wire.ProfilePQStrict`) and configure `transport.Config.PQPSK`:

- `transport.PQPSKProvider` supplies per-peer 32-byte post-quantum preshared keys with monotonic epochs (`PeerPQPSK`) and live rotation via `Watch`.
- `transport.RosenpassFileProvider` reads atomic Rosenpass-exchanged PSK files in pure Go (`CGO_ENABLED=0`) with zero external cryptographic dependencies.
- `Engine` enforces fail-closed behavior in `PQ_STRICT` mode: missing, zero, or stale PQ-PSKs block peer admission and drop packets until a fresh key arrives; downgrading a pinned `PQ_STRICT` network to Profile 1 fails closed with `POLICY`.

Read [ADR 0003](decisions/0003-pq-strict-transport.md) for the `PQ_STRICT` architecture and external provider qualification rationale.

## NDX Sentinel pattern

**NDX Sentinel** embeds `ndx-ip` using this exact pattern for its `/ops/v1/*` operations plane:

- One separate signed service name per route (`health-read`, `inventory-read`, `flow-list`, `flow-invoke`, `execution-read`, `event-publish`).
- Separate sovereign `ndi:` keys that never share private key material with marketplace credentials.
- Explicit `exports.flows` allowlists in `sentinel.yaml` so remote peers invoke declared workflows only.

## Next steps

Read [NAT relay tutorial](nat-relay-tutorial.md) when peers sit behind strict NAT or outbound-only firewalls.
