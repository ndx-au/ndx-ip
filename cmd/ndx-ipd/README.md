<!-- ndx-ste-mode: procedure -->

# Run ndx-ipd

Use one data directory for each voter and one network per process. Keep the
bootstrap file and TLS key outside the repository. Restrict access to the
daemon account.

```sh
CGO_ENABLED=0 go build -o ndx-ipd ./cmd/ndx-ipd
./ndx-ipd --version
./ndx-ipd serve --mode 1 --data-dir ./data --listen '[::1]:9443' \
  --dns-listen '[::1]:5353' --tls-cert server.pem --tls-key server.key \
  --bootstrap bootstrap.json
```

Omit `--dns-listen` to disable DNS. Use an IPv6 loopback address for the
local UDP and TCP listener. Configure split DNS for the selected suffix.

## Provision a network

Use `--bootstrap` or its alias `--bundle` for the same private JSON file.
Because `--bootstrap` contains `DirectorySeed`, `ndx-ipd` requires it to be a
regular non-symlink file owned by the daemon UID with no group or other
permission bits set (mode `0600`), and rejects unknown JSON fields or trailing
tokens before creating `directory.db` or `raft.db`.
The [bootstrap structure](main.go) uses Go JSON encoding. Byte slices use
base64. Fixed-size IDs use byte arrays.

| Field | Value |
| --- | --- |
| Pin | Independently provisioned `enrollment.Pin` with OnlineMode 1 or 2 and initial Generation 1 |
| DirectorySeed | Ed25519 directory signing seed matching the manifest |
| CA | PEM trust anchors for mutual TLS |
| Admins | List of hexadecimal SHA-256 digests of authorized writer certificate SPKIs |
| Viewers | Optional static map from certificate SPKI digest to a viewer's `ndi:` identity (active viewers are derived dynamically from verified `IPNodeRecord.TLS` digests) |
| Records | Optional initial set of signed public envelopes |
| DNSViewer | Local viewer's `ndi:` identity |
| Suffix, DNSStaleGrace | Default `ndx.internal.` and 0 seconds. Maximum grace is 300 seconds |
| Mappings | Optional short-lived `enrollment.Mapping` entries from authenticated relay sessions |
| Voters | Map from Raft ID to a distinct certificate SPKI digest for Mode 2 (3 to 5 steady-state; up to 6 during `--raft-join` replacement) |

On the provisioning system, use `Network.OnlineRecords(mode, 1, zeroID, nil, now)`
to prepare the first set. Keep the root, site and device seeds on that system.
The daemon accepts online records only. A Mode 0 static bundle requires a
signed mode transition.

## Run a Raft group

Use `--mode 2` and add the following flags to the command above. Set a unique
ID, certificate, listen address and data directory on each voter.

```sh
--raft-id 1 --raft-peers '1=a.example:9443,2=b.example:9443,3=c.example:9443'
```

Use the same three or five voters, network pins, initial records and directory
signer on every member. Each voter certificate must support both client and
server authentication and match its advertised host. Keep both database files
together. The voter set is fixed. The Raft log compacts once all voters match
an applied prefix, and each commit updates an authenticated tip for fast
restarts while keeping the immutable archive.

## Use the HTTP/2 API

Use mutual TLS 1.3 with X25519MLKEM768 or SecP384r1MLKEM1024. Frame each
Core envelope with a four-byte big-endian length. Limit a transfer to 4096
envelopes and 64 MiB.

- Fetch `GET /v3/view?minimum_generation=N` with an independently supplied floor.
- Subscribe to `GET /v3/stream`. Each update ends with a signed PeerView.
  Pass complete updates to `Engine.ApplyView`. Persist trust pins before activation.
- Send the complete replacement graph to `POST /v3/records?expected_generation=N`.
  Include the next linked root checkpoint and all prior signed tombstones.
- Use `POST /v3/rollback?expected_generation=N&target=K` with a newly authorized
  graph that restores earlier names or services. Advance changed record
  sequences and retain current restrictions.
- Use `POST /v3/mappings` (admin-authenticated JSON `{"mappings":[...]}`) to
  replace short-lived relay handle mappings live without advancing signed
  directory generation.
- Use `POST /v3/admins` (admin-authenticated JSON `{"admins":[...]}`) to rotate
  admin certificate SPKI digests live without restarting `ndx-ipd`.
- Use `POST /v3/voters` (Mode 2 admin-authenticated JSON
  `{"action":"add"|"remove",...}`) with `--raft-join` for controlled
  overlapping-majority voter replacement (`3 -> 4 -> 3` or `5 -> 6 -> 5`).

After a disconnect, fetch a fresh view and verify continuity before use.
Authorization expires with the view. Only positive DNS answers can use
the configured stale interval, with TTL zero.
