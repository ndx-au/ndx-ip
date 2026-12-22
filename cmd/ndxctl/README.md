<!-- ndx-ste-mode: procedure -->

# Offline provisioning with ndxctl

Before you run `ndxctl`, install Go 1.27.1 or newer and create a private working directory. Make sure the host system clock is accurate before you issue or import records.

Use `-dir PATH` before any subcommand to select a custom state directory. Without `-dir`, `ndxctl` uses `.ndx`.

1. Initialize the network, create a site, enroll two nodes, issue a grant, and build a Mode 0 bundle:

```sh
ndxctl init --recovery
ndxctl site create east 42
ndxctl enroll east reader
ndxctl enroll east sensor
ndxctl grant reader sensor
ndxctl bundle build
ndxctl bundle verify .ndx/bundle-1.ndx
```

<!-- ndx-ste-mode: description -->

## What initialization creates

`ndxctl init` creates a new state directory and refuses to overwrite an existing directory. It creates a random network ID, an RFC 4193 IPv6 prefix, a dual Ed25519 and ML-DSA-87 root key, an offline directory key, and site `default` on subnet `0`.

Site labels and node names use lowercase ASCII tokens. Each enrolled node registers an inventory service on TCP port 443. A grant permits the named client to read from the named provider.

The CLI uses a one-year authority window and a 24-hour maximum bundle lifetime.

## Issuer state and recovery files

The file `state.json` (mode `0600`) stores unencrypted private keys for the issuer, sites, and nodes. The CLI protects concurrent writers with an exclusive directory lock.

With `--recovery`, `ndxctl init` encrypts the dual root seeds under a random AES-256-GCM key. It splits that key into three Shamir shares and encrypts each share with a separate custodian key file (`share-N.json.key`).

<!-- ndx-ste-mode: procedure -->

### Protect private state and recovery shares

1. Run `ndxctl` on an isolated provisioning host with encrypted storage.
2. Keep `state.json` and all recovery files outside source control.
3. Never distribute `state.json`.
4. Immediately move each `share-N.json.key` file to a different custodian.
5. Store each `share-N.json` file separately from its matching key file.
6. Back up `recovery.json`, `root.ndx`, and `pin.json` on independent media.

### Recover the root key

Before you recover the root key, copy the backup files into an isolated recovery host and place two released `share-N.json.key` files beside their matching `share-N.json` files.

1. Reconstruct the root seeds from any two shares:

```sh
ndxctl recover .ndx/share-1.json .ndx/share-3.json
```

<!-- ndx-ste-mode: description -->

Recovery compares the reconstructed root against the pinned root. When the existing state directory is present, recovery restores the root seeds there. With only the backup files and two share pairs, recovery writes both seeds to `restored.key`.

Recovery restores the root key only. It does not restore lost operational state or freshness floors. Keep the latest generation floors separately and complete an independent review before you return a restored authority to service.

<!-- ndx-ste-mode: procedure -->

## Make sure a bundle is valid without private state

Before you import bundles on a verifier host, transfer the initial `pin.json` over an authenticated channel into a private directory.

1. Import bundle generations in order, starting at generation 1:

```sh
ndxctl -dir verifier bundle verify bundle-1.ndx
```

2. Keep the updated `pin.json` in rollback-resistant storage.
3. Never replace `pin.json` with a pin from the bundle sender after bootstrap.

<!-- ndx-ste-mode: description -->

A bundle stores public records framed with four-byte big-endian record lengths. The root signs `StaticBundle`, and the offline directory signs the snapshot and peer views.

Treat the full bundle as sensitive network metadata and deliver it only to authorized recipients. When a device conflict occurs, `ndxctl` saves quarantine evidence even if the import fails. Offline verification cannot detect withdrawals that did not reach the verifier. This command checks provisioning records only and opens no network sessions.

<!-- ndx-ste-mode: procedure -->

## Run the Mode 0 proving demo

Build a static executable and run it as an unprivileged Linux user, including on Alpine.

1. Build the static binary and inspect its ELF headers:

```sh
CGO_ENABLED=0 GOTOOLCHAIN=local go build -o "$TMPDIR/ndxctl" ./cmd/ndxctl
file "$TMPDIR/ndxctl"
readelf -d "$TMPDIR/ndxctl"
```

2. Run the two-process demo over loopback UDP:

```sh
"$TMPDIR/ndxctl" demo
```

3. If the host blocks UDP sockets, run the pipe transport variant:

```sh
"$TMPDIR/ndxctl" demo --pipes
```

<!-- ndx-ste-mode: description -->

The demo provisions an ephemeral network and spawns a second copy of `ndxctl`. The parent passes the child's transport seeds, trust pin, and public bundle through an inherited pipe. Both processes bind WireGuard UDP only on IPv4 loopback and run HTTP/2 inside embedded IPv6 stacks.

The demo tests `X25519MLKEM768` hybrid TLS, reverse-initiation denial, live stream cancellation during signed withdrawal, reconnect denial, and rollback rejection. It writes no provisioning files to disk. The `--pipes` option tests the encrypted overlay and HTTP/2 exchange over pipes only and does not qualify UDP connectivity.

## Embed the overlay SDK

Each principal uses its own `transport.Config`. The `Persist` callback saves the updated trust pin and any quarantine state in rollback-resistant storage.

`ApplyBundle` imports signed generations in order and closes active streams when a generation changes. Callers reopen the engine when local credentials change. Peer endpoints come from explicit `DeviceID` entries or from authenticated WireGuard traffic. A custom `Bind` replaces the datagram transport.

`service.Overlay` dials or listens for a signed TCP service, verb, and consequence class. Mode 0 supports C1 reads over HTTP/2. The transport binds the capability ID to the TLS transcript and checks both peer identities and SPKI pins. Application handlers must still enforce the approved HTTP method and path.

`resolver.Resolver{Snapshot: engine.Snapshot}` answers viewer-scoped local names. Configure `Suffix` and `DNSStaleGrace` locally for each network. The defaults are `ndx.internal` and 72 hours for discovery only. To match the draft DNS profile limit of 300 seconds, set `DNSStaleGrace` to at most five minutes, or set a negative duration to disable stale answers. Authorization lookups and admission always require a current view.
