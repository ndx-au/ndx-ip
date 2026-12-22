<!-- ndx-ste-mode: description -->

# ndx-ip

`ndx-ip` is the Apache-2.0 Go reference implementation of the NDX Protocol (`v3.0-draft`) IP profile. It builds a sovereign IPv6 overlay network with WireGuard transport, capability-based peer admission, encrypted relays, and local DNS (`*.ndx.internal`).

Each customer controls its own cryptographic trust root. Devices keep permanent 256-bit identities (`ndi:`), receive deterministic RFC 4193 IPv6 ULA addresses, and use mandatory hybrid post-quantum TLS 1.3 (`X25519MLKEM768` or `SecP384r1MLKEM1024`).

`ndx-ip` runs in three deployment modes:

- Mode 0: Signed static bundles with zero directory servers.
- Mode 1: One standalone `ndx-ipd` directory and DNS server.
- Mode 2: A three-node or five-node `etcd/raft` high-availability `ndx-ipd` cluster.

## Components

The Go module splits embeddable client packages from server and host binaries:

- `core/`: Canonical CBOR encoding, 256-bit genesis identity (`ndi:`), Ed25519 and ML-DSA-87 dual signatures, capability attenuation, and revocation state.
- `overlay/`: Pure-Go (`CGO_ENABLED=0`) userspace IPv6 overlay (`wireguard-go` and `gvisor/netstack`), capability-gated peer admission, mandatory hybrid TLS 1.3, and local DNS resolution.
- `relay/`: Encrypted WebSocket relay (`ndx-relay.v1`) and direct-UDP or relay transport binding (`HybridBind`).
- `directory/`: Replicated directory state (`etcd/raft` and `bbolt`), scoped `PeerView` generation, `ZoneDelta` streams, and `*.ndx.internal` DNS (`miekg/dns`).
- [`cmd/ndxctl`](cmd/ndxctl/README.md): CLI for network genesis, 2-of-3 encrypted root recovery, enrollment, Mode 0 signed bundles, and the static proving demo.
- [`cmd/ndx-ipd`](cmd/ndx-ipd/README.md): Standalone and high-availability directory and DNS server.
- [`cmd/ndx-relay`](cmd/ndx-relay/README.md): Encrypted WireGuard datagram relay with zero customer decryption keys.
- [`cmd/ndx-netd`](cmd/ndx-netd/README.md): Optional out-of-process identity broker and host networking agent.

<!-- ndx-ste-mode: procedure -->

## Build and test

Install Go 1.27.5 or newer before you build.

1. Run formatting, static analysis, builds, and tests with CGO disabled:

```sh
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go build ./...
CGO_ENABLED=0 go test -count=1 ./...
```

2. Run the two-process Mode 0 proving demo over loopback UDP:

```sh
CGO_ENABLED=0 go build -o ./ndxctl ./cmd/ndxctl
./ndxctl demo
```

<!-- ndx-ste-mode: description -->

## Project workflow and progress

Repository process documents:

- [Agent workflow](AGENTS.md): Delivery rules, dependency boundaries, and CI standards.
- [Roadmap](ROADMAP.md): Milestones, phases, and exit gates.
- [Progress log](.progress/README.md): Append-only session history.

## Attribution

The bundled `dotProgress` specification and agent files come from upstream revision `64c6d08` under the MIT License. See the [Progress specification](.progress/README.md), [Upstream repository](https://github.com/ndx-au/dotProgress), and [License](.progress/LICENSE).

## License

This repository uses the [Apache License, Version 2.0](LICENSE).
