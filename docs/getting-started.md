---
title: "Getting started"
description: "Install Go 1.27.5, provision your first sovereign network with ndxctl, and run the Mode 0 proving demo."
type: Guide
tags: [ndx-ip, getting-started, ndxctl, tutorial, mode-0]
status: stable
---

<!-- ndx-ste-mode: description -->

# Getting started

This tutorial walks through your first sovereign `ndx-ip` network in Mode 0.
You build static pure-Go binaries, generate a dual-signed customer root with 2-of-3 recovery shares, enroll two nodes, issue a service grant, and test a live encrypted overlay.

For a guided browser walkthrough, try [NDX-IP Setup](../setup/README.md). It saves its own private profile separately from the CLI provisioning files used here.

## Prerequisites

Prepare your workstation before you run the commands:

- Go `1.27.1` or newer on Linux (`amd64` or `arm64`), OpenBSD (`amd64` or `arm64`), FreeBSD (`amd64` or `arm64`), or macOS (`arm64`).
- Accurate system clock synchronized via NTP.
- A private working directory outside any Git repository for provisioning keys.

## Build static binaries

<!-- ndx-ste-mode: procedure -->

1. Build all five `ndx-ip` binaries with CGO disabled:

```sh
CGO_ENABLED=0 go build -o ./bin/ndx-setup ./cmd/ndx-setup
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

## Run the Mode 0 proving demo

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

## Provision a Mode 0 network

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

## Next steps

Read [Embedded overlay tutorial](embedded-overlay-tutorial.md) to embed this Mode 0 bundle inside a Go service.
