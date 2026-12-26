# Service Unit Templates and Host Hardening

This directory contains hardened service unit templates for running `ndx-ipd`,
`ndx-relay`, and `ndx-netd` under Linux `systemd`, OpenBSD `rc.d`, and FreeBSD `rc.d`.

## File Permissions and Ownership

All `ndx-ip` daemons enforce strict fail-closed permissions on private key and
bootstrap material before opening databases or sockets:

| Path | Owner | Mode | Notes |
| --- | --- | --- | --- |
| `/etc/ndx-ipd`, `/var/lib/ndx-ipd` (or `/var/db/ndx-ipd`) | `ndx-ipd` (`_ndx_ipd`) | `0700` | Private directory required |
| `bootstrap.json`, `server.key`, `directory.db`, `raft.db` | `ndx-ipd` (`_ndx_ipd`) | `0600` | Symlinks and group/world bits fail closed |
| `/etc/ndx-relay` | `ndx-relay` (`_ndx_relay`) | `0700` | Holds `relay.pem`, `relay.key`, `trust.json`, `relay.env` |
| `relay.key` | `ndx-relay` (`_ndx_relay`) | `0600` | Private TLS key |
| `/var/lib/ndx-netd` (or `/var/db/ndx-netd`) | `ndx-netd` (`_ndx_netd`) | `0700` | Private state directory; `pin.json` is written beside `state.json` at `0600` |
| `state.json`, `pin.json` | `ndx-netd` (`_ndx_netd`) | `0600` | Keep immutable `state.json` (`WG`, `TLS`, `RelaySeed`) private |
| `/run/ndx-netd` (or `/var/run/ndx-netd`) | `ndx-netd:<client-group>` | `0750` | Traversable by the authorized client account only |
| `broker.sock` | `ndx-netd` | `0666` inside `0750` dir | `ndx-netd` authenticates every connecting peer via kernel peer credentials against `--uid` |

## Separate-UID Broker Isolation (`ndx-netd`)

Run `ndx-netd` under a dedicated service account (for example `ndx-netd` or `_ndx_netd`)
and pass the workload account's numeric UID via `--uid`:

1. Keep `/var/lib/ndx-netd` (`0700`) and `state.json` (`0600`) owned exclusively by `ndx-netd`.
2. Grant the client workload account traverse access only to the socket parent directory (`/run/ndx-netd`, mode `0750`, group matching the client workload).
3. Set `NDX_NETD_CLIENT_UID` (or `ndx_netd_uid` / `daemon_flags`) to the client account's numeric UID.
4. Any other local UID connecting to `broker.sock` is rejected by kernel peer-credential verification (`SO_PEERCRED` / `LOCAL_PEERCRED` / `getpeereid`).

## Linux (`systemd`)

```sh
sudo useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin ndx-ipd
sudo useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin ndx-relay
sudo useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin ndx-netd

sudo install -m 0644 deploy/systemd/ndx-ipd.service /etc/systemd/system/
sudo install -m 0644 deploy/systemd/ndx-relay.service /etc/systemd/system/
sudo install -m 0644 deploy/systemd/ndx-netd.service /etc/systemd/system/
sudo systemctl daemon-reload
```

Reload `ndx-relay` trust snapshots without dropping unaffected tunnels:

```sh
sudo systemctl reload ndx-relay
```

For Mode 2 HA `ndx-ipd` clusters, add `--mode 2 --raft-id <ID> --raft-peers <1=host:port,...>`
(and `--raft-join` when joining a replacement voter) via a `systemd` drop-in override.

## OpenBSD (`rc.d`)

```sh
doas install -m 0755 deploy/openbsd/rc.d/ndx_ipd /etc/rc.d/
doas install -m 0755 deploy/openbsd/rc.d/ndx_relay /etc/rc.d/
doas install -m 0755 deploy/openbsd/rc.d/ndx_netd /etc/rc.d/
doas rcctl enable ndx_ipd ndx_relay ndx_netd
```

Replace placeholder `--pin`, `--network`, and `--uid` values via `rcctl set <service> flags ...`.

## FreeBSD (`rc.d`)

```sh
sudo install -m 0755 deploy/freebsd/rc.d/ndx_ipd /usr/local/etc/rc.d/
sudo install -m 0755 deploy/freebsd/rc.d/ndx_relay /usr/local/etc/rc.d/
sudo install -m 0755 deploy/freebsd/rc.d/ndx_netd /usr/local/etc/rc.d/
sudo sysrc ndx_relay_enable=YES ndx_relay_pin="<HEX>" ndx_relay_network="<HEX>"
```

Reload `ndx-relay` trust on FreeBSD with `sudo service ndx_relay reload`.

## Observability

- All three units default to `--log-format json --log-level info` on stderr.
- `ndx-ipd` exposes authenticated Prometheus metrics at `GET /v3/metrics` on the hybrid mTLS HTTP/2 API.
- `ndx-relay` exposes authenticated Prometheus metrics at `GET /metrics` when `--diagnostics-spki` is configured.
- `ndx-netd` exposes `GET /broker/v1/metrics` on the Unix broker socket and optionally supports loopback-only `--metrics-listen 127.0.0.1:9100`.
