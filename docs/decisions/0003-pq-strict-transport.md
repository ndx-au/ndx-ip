# Strict post-quantum WireGuard transport (PQ_STRICT)

`P08` activates `NetworkManifest.Profile == 2` (`ProfilePQStrict`) for high-assurance
overlays without introducing any custom post-quantum key-exchange protocol. In
`PQ_STRICT` mode, every WireGuard peer must hold a fresh, non-zero 32-byte
post-quantum preshared key (PQ-PSK) in addition to mandatory hybrid PQ TLS 1.3
(`X25519MLKEM768` / `SecP384r1MLKEM1024`) on the upper overlay transport.

## External provider qualification (`cunicu.li/go-rosenpass@v0.5.42`)

Before implementation, `cunicu.li/go-rosenpass@v0.5.42` was qualified in an
isolated scratch module against `ndx-ip`'s Apache-2.0, `CGO_ENABLED=0`,
7-target static-build, and embeddable SDK constraints:

- **What passed:** The module is Apache-2.0 (`LICENSE`, `LICENSES/Apache-2.0.txt`),
  contains zero CGO files, and cross-compiles with `CGO_ENABLED=0` across all 7
  targets (`linux/{amd64,arm64}`, `openbsd/{amd64,arm64}`,
  `freebsd/{amd64,arm64}`, `darwin/arm64`) **only** when the root `go.mod` adds
  `replace github.com/cloudflare/circl => github.com/cunicu/circl v0.0.0-20230801113412-fec58fc7b5f6`.
- **Why direct import into `overlay/transport` is rejected at this revision:**
  1. **Non-transitive `replace` breaks embeddable SDK consumers:** Plain
     `go get cunicu.li/go-rosenpass@latest` fails with
     `cannot find module providing package github.com/cloudflare/circl/kem/mceliece/mceliece460896`.
     Go ignores `replace` directives in non-main dependency modules, so adding
     this `replace` to `github.com/ndx-au/ndx-ip/go.mod` would break every
     downstream Go application embedding `overlay/transport`.
  2. **Unaudited and pre-FIPS algorithms:** The `go-rosenpass` README explicitly
     warns that it has not received a third-party security audit, and it uses
     pre-standardization `kyber512` plus a 2023 unmerged `circl` Classic
     McEliece fork rather than audited FIPS 203 ML-KEM.
  3. **Linux-specific transitive coupling:** Importing root
     `cunicu.li/go-rosenpass` pulls `github.com/cilium/ebpf`,
     `github.com/gopacket/gopacket`, and `github.com/mdlayher/socket` into the
     embeddable client SDK (`SinglePortUDPConn` returns `errors.ErrUnsupported`
     on non-Linux targets).
  4. **Key-size protocol mismatch:** Classic McEliece 460896 static public keys
     (~524 KiB) do not fit `core/wire.TransportKeyBinding` (32-byte X25519
     `WG` public key) without a protocol extension or out-of-band provisioning.

## Architecture and fail-closed invariants

Per `AGENTS.md`, `ndx-ip` never invents a custom PQ key-exchange protocol.
Instead, `P08` separates protocol-agnostic PQ-PSK enforcement from external PQ
key negotiation behind a pure-Go interface:

- **Profile and downgrade protection (`core/wire`, `enrollment`, `overlay/admission`):**
  `core/wire` exports `ProfileStandard` (`1`) and `ProfilePQStrict` (`2`) with
  zero wire-format changes. `enrollment` tracks `Pin.Profile` (backward-compatible
  `omitempty`) and enforces monotonic profile pinning: once a trust pin locks
  onto `ProfilePQStrict`, any subsequent manifest claiming `ProfileStandard`
  fails closed with `POLICY` rather than silently relaxing transport security.
  `overlay/admission.Table` exposes `Profile()` and `PQStrict()`.
- **Injectable provider (`overlay/transport/pqpsk.go`):**
  `PQPSKProvider` delivers validated per-peer `PQPSKUpdate` events (`Peer`,
  32-byte non-zero `Key`, future `ExpiresAt`, monotonic `Epoch`, or explicit
  invalidation/unavailability). `overlay/transport` remains pure-Go stdlib plus
  `wireguard-go` with zero external PQ-PSK dependencies.
- **Audited out-of-process Rosenpass integration (`overlay/transport/pqpsk_rosenpass.go`):**
  `RosenpassFileProvider` pairs `ndx-ip` with an audited external Rosenpass
  daemon (`rosenpass` Rust daemon or standalone `go-rosenpass` CLI) using the
  official atomic `key_out` file contract across all 7 targets. It opens peer
  PSK files with `O_NOFOLLOW`/`O_NONBLOCK`, enforces regular-file type,
  `0600` permissions, owner-UID match, 32-byte raw or standard base64 decoding,
  non-zero key validation, and bounded mtime freshness (`MaxAge`).
- **Defense-in-depth fail-closed `PQ_STRICT` state machine (`overlay/transport`):**
  1. Effective strict mode is `Config.PQStrict || table.PQStrict()`. Opening or
     applying a view under effective `PQ_STRICT` with `Config.PQPSK == nil`
     fails closed with `POLICY` and leaves zero WireGuard peers installed.
  2. Under `PQ_STRICT`, admitted WireGuard peers are **not** installed into
     `wireguard-go` with an all-zero classical PSK. Each peer is installed only
     after a valid, non-zero, unexpired PQ-PSK arrives.
  3. `filter` enforces per-peer unexpired PQ-PSK readiness on **every** packet
     (initial SYN, SYN-ACK, and established TCP packets) and purges active TCP
     flows immediately when a peer's PSK is cleared or expired. `Dial`,
     `DialStream`, and `listener` accept verification also check peer PSK
     readiness fail-closed.
  4. Periodic PSK rotation updates an already-installed peer live via
     `e.dev.IpcSet("public_key=<hex>\npreshared_key=<hex>\n")` without calling
     `block()` or `RemoveAllPeers()`, preserving healthy active TCP and HTTP/2
     streams across rotations.
  5. PSK TTL expiry, provider error/closure, or any invalid/all-zero/poisoned
     update immediately clears `filter` readiness, closes tracked sessions for
     that peer, and removes the peer from `wireguard-go`
     (`public_key=<hex>\nremove=true\n`) — never falling back to classical
     WireGuard.

## Upstream qualification gate for future direct pure-Go adoption

Directly importing any future pure-Go PQ-PSK module (`cunicu.li/go-rosenpass` or
a standardized FIPS 203 ML-KEM WireGuard PSK module) into `overlay/transport`
requires satisfying all five gates first:

1. **Zero `go.mod` `replace` directives:** Clean transitive `go get` with no
   root module fork replacements.
2. **Independent cryptographic audit:** Published third-party security audit
   covering standardized FIPS 203 ML-KEM or an audited PQ-PSK protocol.
3. **Pure-Go 7-target portability:** `CGO_ENABLED=0` builds across
   `linux/{amd64,arm64}`, `openbsd/{amd64,arm64}`, `freebsd/{amd64,arm64}`, and
   `darwin/arm64` without pulling Linux-only eBPF or packet-capture packages
   into the embeddable client SDK.
4. **License compatibility:** Apache-2.0, MIT, or BSD license compatible with
   `ndx-ip`'s public Apache-2.0 distribution.
5. **Explicit boundary allowlist:** An explicit allowlist entry in
   `boundary_test.go` scoped solely to `overlay/transport`.

Until those criteria are met, `boundary_test.go` rejects all `go.mod` `replace`
directives (both filesystem and remote/versioned forks) and blocks unapproved
external PQ-PSK imports across every package in the repository.
