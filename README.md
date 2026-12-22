# ndx-ip

**NDX-IP** is the open-source, Apache-2.0 Go reference implementation of the **NDX Protocol (`v3.0-draft`)** IP-native overlay network, capability-gated WireGuard transport, encrypted relay, and outage-proof local DNS directory (`*.ndx.internal`).

NDX-IP provides customer-owned cryptographic device identities (`ndi:`), deterministic RFC 4193 IPv6 ULA addressing, capability-based peer admission, monotonic revocation with forward-only rollbacks, and post-quantum-ready hybrid TLS 1.3 transport — deployable as a zero-server static bundle (Mode 0), a single directory node (Mode 1), or a high-availability Raft cluster (Mode 2), with zero vendor control plane dependency.

## Components

- `core/` — Canonical CBOR encoding, 256-bit genesis identity (`ndi:`), algorithm-agile Ed25519 + ML-DSA-87 dual-signature verification, capability attenuation, and revocation evaluation.
- `overlay/` — Embeddable pure-Go (`CGO_ENABLED=0`) userspace IPv6 overlay (`wireguard-go` + `gvisor/netstack`), capability-gated peer admission, mandatory hybrid PQ TLS 1.3, and local resolver.
- `relay/` — Encrypted WebSocket relay (`ndx-relay.v1`) and `HybridBind` direct-UDP + relay transport adapter.
- `directory/` — Replicated directory state (`etcd/raft` + `bbolt`), scoped `PeerView` publication, streaming `ZoneDelta`, and local `*.ndx.internal` DNS (`miekg/dns`).
- [`cmd/ndxctl`](cmd/ndxctl/README.md) — Network genesis, 2-of-3 encrypted root recovery, enrollment, and Mode 0 signed bundle tooling.
- `cmd/ndx-ipd` — Standalone and HA directory + authoritative DNS server.
- `cmd/ndx-relay` — Stateless-storage encrypted WireGuard datagram relay.
- `cmd/ndx-netd` — Optional out-of-process identity/transport broker and host networking agent.

## Project Workflow & Progress

- Delivery workflow: [AGENTS.md](AGENTS.md)
- Milestones and phases: [ROADMAP.md](ROADMAP.md)
- Session history: [.progress/README.md](.progress/README.md)

## Attribution

The bundled dotProgress specification and optional agent integration come from upstream revision `64c6d08`. Its MIT notice covers those materials. [Progress specification](.progress/README.md) · [Upstream](https://github.com/ndx-au/dotProgress) · [License](.progress/LICENSE)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
