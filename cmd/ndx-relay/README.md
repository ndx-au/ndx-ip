<!-- ndx-ste-mode: description -->

# ndx-relay

`ndx-relay` forwards complete encrypted WireGuard datagrams over outbound TLS 1.3 WebSockets (`ndx-relay.v1`). The server requires hybrid post-quantum key exchange, pins the relay SPKI inside `RelayGrant`, and binds each device proof to a fresh TLS exporter and challenge.

The server keeps routing state in memory only. It holds no customer decryption keys and stores no forwarded packets on disk.

<!-- ndx-ste-mode: procedure -->

## Start the relay server

Before you start `ndx-relay`, provision `trust.json` through an authenticated control channel. Do not place private device keys in `trust.json`.

1. Print the binary version or start the TLS 1.3 relay listener:

```sh
ndx-relay --version
ndx-relay serve --listen :8443 --tls-cert relay.pem --tls-key relay-key.pem \
  --pin HEX_SHA256_SPKI --network HEX_NETWORK_ID --trust trust.json
```

<!-- ndx-ste-mode: description -->

`trust.json` stores `relay.Trust` in JSON format with base64 byte fields. It holds the pinned authority root, signed operator, certificate, lease, genesis, and node enrollment envelopes, plus denied object and device IDs.

Each relay client requires a kind-39 `AuthorityLease` and current enrollment. A signing key alone grants no relay access. The maximum `RelayGrant` lifetime is 60 seconds.

## Embed the relay and HybridBind

To embed a relay server, construct `relay.Server` and pass a `net.Listener` to `Serve`. Call `SetTrust` with a new immutable snapshot for renewal or revocation. Call `Drain` to send controlled reconnect notices.

`ClientConfig.DialContext` supports custom transports while it keeps mandatory hybrid TLS 1.3 active. The client pins the provisioned SPKI and certificate validity window instead of public certificate roots.

To combine direct UDP and relay fallback, call `NewHybridBind(client, direct, peers)` with a UDP `conn.Bind`, or `nil` for relay-only mode. Assign each peer a distinct synthetic IPv6 endpoint and its current opaque handle, then pass the bind and endpoints to `overlay/transport.Config`. The control plane must refresh handles on reconnect and supply fresh signed grants through `ClientConfig.Grant`.

See [ADR 0001](../../docs/decisions/0001-relay-bind.md) for endpoint design and authenticated path recovery.
