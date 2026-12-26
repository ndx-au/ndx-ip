---
title: "Security and recovery playbook"
description: "Operate 2-of-3 root recovery, live peer revocation, clone quarantine response, and forward-only rollback safely."
type: Playbook
tags: [ndx-ip, security, recovery, revocation, playbook, operations]
status: stable
---

<!-- ndx-ste-mode: description -->

# Security and recovery playbook

This playbook provides step-by-step procedures for high-consequence security events in `ndx-ip` networks.

## Procedure 1: Protect and recover the customer root key

`ndxctl init --recovery` encrypts the dual Ed25519 and ML-DSA-87 root seeds under a random AES-256-GCM key and splits that key into three Shamir shares.
Each share file (`share-N.json`) pairs with a separate custodian key file (`share-N.json.key`).

<!-- ndx-ste-mode: procedure -->

### Custody checklist after initialization

1. Keep `state.json` on an offline provisioning host with full-disk encryption.
2. Deliver each `share-N.json.key` file to a different human custodian over separate channels.
3. Store each `share-N.json` file in a location separate from its matching key file.
4. Store `recovery.json`, `root.ndx`, and the latest `pin.json` on independent offline backup media.
5. Record the current generation number outside the provisioning host after every publication.

### Reconstruct the root key from two shares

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

## Procedure 2: Revoke a compromised node immediately

<!-- ndx-ste-mode: procedure -->

### Mode 0 revocation

1. On the offline provisioning host, revoke the compromised device ID in the network state (`Network.Revoke(deviceID)`).
2. Build the next generation bundle (`bundle-(N+1).ndx`).
3. Distribute the new bundle to all surviving nodes and invoke `engine.ApplyBundle(nextBundle)`.
4. Make sure every surviving node persists the updated `pin.json` with the new generation and denied ID list.

### Mode 1 and Mode 2 revocation

1. On the provisioning host, remove the compromised device, append its signed `RevocationTombstone`, and advance the `AuthorityCheckpoint` to generation `N+1`.
2. Publish the complete replacement graph to `POST /v3/records?expected_generation=N` over mutual hybrid TLS 1.3.
3. Wait for HTTP `204` from `ndx-ipd`.
4. Make sure surviving nodes receive the `ZoneDelta` on `/v3/stream` and drop active sessions to the revoked peer.

<!-- ndx-ste-mode: description -->

Both `ApplyBundle` and `ApplyView` terminate active connections to the revoked peer before activating the replacement table.

## Procedure 3: Respond to device clone quarantine (`EQUIVOCATION`)

When two nodes present conflicting `DeviceIncarnation` records for the same `ndi:` identity at the same epoch, `ndx-ip` returns `EQUIVOCATION` and sets `Pin.Quarantined = true`.
Both `Engine.ApplyBundle` (Mode 0) and `Engine.ApplyView` (Mode 1/2) persist the quarantined pin with conflict evidence, block active traffic, and refuse further activations until operator recovery.

<!-- ndx-ste-mode: procedure -->

1. Inspect the persisted `pin.json` `Conflicts` map to identify the colliding `ndi:` device ID and both conflicting incarnations.
2. Isolate both suspect hosts from external networks for forensic review.
3. Revoke the compromised `ndi:` identity permanently from the authority root.
4. Enroll a replacement device with fresh `WG`, `TLS`, and genesis keys.
5. Clear quarantine on verified clean hosts only after deploying the signed revocation generation from an authenticated channel.

## Procedure 4: Perform a forward-only rollback in Mode 1 or Mode 2

<!-- ndx-ste-mode: description -->

Never overwrite `ndx-ipd` bbolt files with older backups to undo a bad edit.
Clients persist monotonic generation floors and will reject older generations with `ROLLBACK`.

<!-- ndx-ste-mode: procedure -->

1. Construct a newly signed graph at generation `N+1` that restores the desired service or node entries from target generation `K`.
2. Advance the `Sequence` number on every modified `IPNodeRecord` or `ServiceRecord` above its highest prior value.
3. Retain every prior `RevocationTombstone` and `Denied` entry from generation `N`.
4. Submit the graph to `POST /v3/rollback?expected_generation=N&target=K`.
5. Make sure warm streaming clients and cold-booted clients converge on identical routes and DNS answers.

## Procedure 5: Replace a Mode 2 Raft voter or restore from online backup

<!-- ndx-ste-mode: description -->

Use consistent `Store.Backup` snapshots verified with `Store.VerifyArchive()` and single-step overlapping-majority `POST /v3/voters` transitions (`3 -> 4 -> 3` or `5 -> 6 -> 5`).
Follow Step 8 of the [Directory HA and DNS tutorial](directory-ha-dns-tutorial.md#step-8-mode-2-voter-replacement-and-backuprestore-runbook) and [ADR 0004](decisions/0004-compacted-checkpoints-and-dynamic-directory.md) for exact archive-seeding and recovery steps.

## Security verification checklist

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
