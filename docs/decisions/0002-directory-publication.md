# Directory publication and recovery

P06 uses one immutable, fully verified graph per network generation. A writer
submits the complete live set and a linked root checkpoint. The command carries
the prior generation and evaluation time. Each voter checks the same signatures,
authority paths, withdrawals and positions before accepting it. A rejected
command leaves the application generation unchanged. A storage error stops
the voter.

The directory stores the original envelopes and signed zone checkpoints in
bbolt. It rebuilds trust state from the archive at startup. The Raft database
stores hard state, the full log and a local snapshot that identifies an archived
generation and applied index. Replay after an interrupted write uses the expected
generation to prevent duplicate publication. A voter catches up from the log.
This design trades disk space and startup time for complete audit history.
Log compaction and live membership changes are outside this implementation.

A quorum read precedes each fresh Mode 2 publication. Each subscription gets a
scoped checkpoint and a chain of signed differences. A gap requires a fresh
checkpoint with authority history. Only scoped dependencies travel with a view.
Clients independently reconstruct the authorized routes and verify the signed
object set. The enrollment package owns the shared checks so that overlay
packages can verify online views without importing directory packages.

DNS uses a per-viewer immutable index. It serves positive records with TTL zero
during an explicit stale interval. The authorization table keeps the original
deadline. A known viewer withdrawal clears the daemon's DNS index.
