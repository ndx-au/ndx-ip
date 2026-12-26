# Directory publication and recovery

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
