# Offline provisioning with ndxctl

Build with Go 1.27.5 and run from a private working directory. The default state directory is `.ndx`. Supply `-dir PATH` before the command to select another one. Initialization creates a new directory and refuses to overwrite an existing one.

```sh
ndxctl init --recovery
ndxctl site create east 42
ndxctl enroll east reader
ndxctl enroll east sensor
ndxctl grant reader sensor
ndxctl bundle build
ndxctl bundle verify .ndx/bundle-1.ndx
```

Initialization creates a random network and prefix, a dual root, an offline directory key and site `default` on subnet 0. The manifest requires at least one site. Site labels and node names are lowercase tokens. Each node offers an inventory service on TCP 443. A grant permits the client to read from the named provider. The CLI uses a one-year authority interval, a 24-hour maximum bundle lifetime, and the local system clock. Ensure clock accuracy before issuing or importing records.

## Protect the issuer and recovery files

Use an isolated provisioning host and encrypted storage. The mode-0600 `state.json` holds **unencrypted private keys** for the issuer, sites and nodes. Never distribute this file. Keep private state and backup material outside source control. The CLI serializes writers with an exclusive directory lock.

With `--recovery`, initialization encrypts the dual root seeds with a random AES-256-GCM key. Three Shamir shares of that key are each encrypted with independent custodian material. Immediately move the three `share-N.json.key` files to separate custodians and store each encrypted `share-N.json` apart from its key. The initial directory contains everything needed for recovery until you separate these files.

Back up `recovery.json`, `root.ndx` and the authenticated `pin.json` independently. In an isolated recovery environment, temporarily place each released key alongside its corresponding share with the original suffix.

```sh
ndxctl recover .ndx/share-1.json .ndx/share-3.json
```

Recovery checks the pinned root and restores the root seeds in the existing state. With only the backup files and two share pairs, it writes a private `restored.key` containing both seeds. This recovers the root only. It cannot reconstruct lost operational state or establish freshness. Preserve the latest floors separately. Arrange independent review, successor authorization and replacement backups before returning a restored authority to service.

## Verify without private state

Provision the initial `pin.json` through an authenticated channel into a private directory on the verifier. Import generations in order, starting at one. Keep the updated pin in rollback-resistant storage. Never replace it with a pin from the bundle sender after bootstrap.

```sh
ndxctl -dir verifier bundle verify bundle-1.ndx
```

The file contains public evidence framed with four-byte big-endian record lengths. The root signs the StaticBundle and the offline directory signs the snapshot and views. Treat a whole bundle as sensitive network metadata and give it only to authorized recipients. A device conflict persists quarantine evidence even when import fails. Offline verification cannot discover withdrawals that have not been delivered. The command verifies provisioning evidence only and does not open network sessions.
