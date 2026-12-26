# Relay authentication and endpoint identity

P05 places `HybridBind` in `relay`, using the existing injectable
`overlay/transport.Config.Bind`. The overlay never imports the relay package.
The relay accepts only encrypted WireGuard datagrams and public authorization
state. It has no device transport keys or durable payload store.

The control plane provisions `relay.Trust` with pinned root, operator key,
certificate, kind-39 lease and authenticated genesis/node enrollment records.
AUTH does not introduce trust anchors. Both live grants are checked when routing;
revocation replaces the trust snapshot and removes affected sessions. Validation
is cached only within the same integer second and trust revision, matching the
protocol's absolute-second validity fields. The HTTP handshake and authentication
are bounded; each ready connection has at most 64 queued datagrams.

Each peer has a distinct stable synthetic IPv6 address and port in `PeerPath`.
Configure this address in `transport.Config.Endpoints`; it is only a bind identity,
not a host route or the peer's overlay address. `DstIP` and cookie bytes therefore
remain distinct per peer even when all peers share one WSS server. Scoped control
plane updates replace opaque relay handles through `UpdateHandle` after reconnect.
Handles are never inferred from unauthenticated network input.

Direct receive endpoints retain their observation timestamp. The pinned
wireguard-go implementation adopts these endpoints after successful peer
verification. A subsequent handshake response (type 2) or encrypted transport
send (type 4) through that endpoint confirms authenticated progress. Cookie
responses (type 3) never confirm progress. A successful UDP write alone never
renews the five-second progress timer. After timeout or send failure, datagrams
use WSS; direct probes carry complete encrypted datagrams at most once per 30
seconds. Each probe uses a single datagram exclusively on direct; duplicating
the same ciphertext through relay would race WireGuard replay protection and
could prevent direct recovery. A lost probe is recovered by the upper transport
or WireGuard handshake retry, while subsequent datagrams continue through relay.
Direct transmission resumes after authenticated endpoint adoption.
`ConfirmDirect` is also available to integrations with an independent authenticated
progress signal; raw UDP receive events must never call it.

Runtime peer mutations (`UpsertPeer`, `UpdateDirect`, `RemovePeer`) validate the
synthetic IPv6 address (non-zero port, empty zone, not IPv4-in-IPv6), non-zero
handle, and optional direct endpoint before mutating `HybridBind` state. Changing
a peer's direct endpoint advances a per-peer direct generation counter and resets
stale direct progress and probe backoff so authenticated probing begins promptly
while WSS carries traffic seamlessly; pre-update observed endpoints cannot
overwrite the updated direct endpoint. For NAT port-rebind discovery on a unique
direct-configured peer IP, `HybridBind` attaches the observed UDP source to the
received `endpoint` without mutating `p.direct` or `p.progress` on receive; the
observed source is adopted only after WireGuard cryptographically authenticates
the peer and sends a handshake response (type 2) or encrypted transport packet
(type 4) to that endpoint (never on cookie response type 3). Unknown or forged
UDP packets never promote direct progress or hijack direct endpoints.

`Client.Receive` owns reading, including ping/pong handling and reconnect. A new
connection obtains a fresh grant, TLS exporter, HELLO challenge and session handle.
Callers must renew short-lived grants and scoped peer mappings using an
authenticated control channel. The CLI loads public trust JSON at startup;
long-running integrations can use `Server.SetTrust` for renewal and revocation.
The current enrollment adapter accepts genesis possession keys; rotated keys
require a separately validated device-chain adapter before they can be admitted.

The pipe listener test exercises real TLS, WebSocket framing, full WireGuard
engines and an HTTP/2 request over overlay TLS without host sockets. A separate
TCP loopback case runs where socket creation is allowed. The failover fixture
injects a direct datagram bind, drops it, restores it and advances only its probe
eligibility timestamp to avoid a 30-second test delay. No product timeouts are
shortened.
