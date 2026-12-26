---
title: "ndx-ip Manual"
description: "Architecture, deployment modes, tutorials, and reference guides for the ndx-ip sovereign IPv6 overlay."
type: Overview
tags: [ndx-ip, overview, overlay, post-quantum, wireguard]
status: stable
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
