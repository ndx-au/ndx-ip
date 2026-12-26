# Compacted authority checkpoints and dynamic `ndx-ipd` operations

`P11` eliminates the `< 4,096` generation cold-sync scaling cliff, removes
restart-only viewer/mapping/admin coupling in `ndx-ipd`, and adds controlled
single-voter replacement for Mode 2 `etcd/raft` clusters while keeping the
`NDX-Protocol` `v3.0-draft` wire format completely unchanged.

## Upstream `NDX-Protocol-docs` (`v3.0-draft`) wire-compatibility record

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

## 1. Compacted authority checkpoints and `O(1)` cold sync (`P11-S02`, `P11-S03`)

### Core and enrollment verification contract (`P11-S02`)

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

### Directory state and `O(1)` serving contract (`P11-S03`)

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

### Compacted checkpoint known-bad failure invariants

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

## 2. Dynamic `ndx-ipd` viewers, relay mappings, and admin rotation (`P11-S04`)

### Dynamic viewer derivation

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

### Runtime relay `Mappings` and admin SPKI rotation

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

### Dynamic operations known-bad failure invariants

- Unauthenticated, non-viewer, or revoked SPKI calling `GET /v3/view`,
  `GET /v3/stream`, or `GET /v3/diagnostics` -> HTTP `403`.
- Enrolled non-admin viewer SPKI calling `POST /v3/records`, `POST /v3/rollback`,
  `POST /v3/mappings`, `POST /v3/admins`, or `POST /v3/voters` -> HTTP `403`.
- Removed admin SPKI calling `POST /v3/mappings` or `POST /v3/admins` after
  rotation -> HTTP `403`.
- Empty admin list, zero/malformed/duplicate SPKI hex, invalid mapping, or
  unknown JSON field on `POST /v3/admins` or `POST /v3/mappings` -> HTTP `400`
  with prior active admins and mappings untouched.

## 3. Controlled Mode 2 `etcd/raft` voter replacement (`P11-S05`)

### Overlapping-majority membership protocol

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

### Dynamic SPKI-pinned `HTTPS` transport and Raft persistence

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

### Archive-seeded post-compaction catch-up and fail-closed snapshot install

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

### Voter replacement known-bad failure invariants

- Removed voter sending `/raft` messages after removal -> HTTP `403` / `broken`.
- Removing a voter at cluster size `3`, adding above `6`, or adding duplicate
  voter ID or SPKI -> fails closed (`400`/`409`) with membership unchanged.
- Non-admin / viewer SPKI calling `POST /v3/voters` -> HTTP `403`.
- Corrupted `directory.db` backup -> fails `Store.VerifyArchive()` / `state.Open`.
- Unpinned or generation-mismatched `MsgSnap` -> fails closed in `Receive()` /
  `persist()`.

## Cross-references

- Historical Mode 1/2 `P06` design: [ADR 0002](0002-directory-publication.md)
- Operational runbook: [Directory HA and DNS tutorial](../directory-ha-dns-tutorial.md)
- Roadmap and audit traceability: [ROADMAP.md](../../ROADMAP.md) (`P11`),
  [Overhaul audit](../overhaul-audit.md) (Blocker #2, Major #7b, Gap #1)
