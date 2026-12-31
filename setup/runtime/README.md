# Keep your example network running

This optional handoff uses the Linux systemd **user** manager. It starts
the `ndx-netd` broker on each machine and a small example inventory service on
the owner's machine. The example returns an empty list over an authorised
read. It never scans your computer or lists real equipment.

## Prepare both machines

1. Use a non-root account with a working systemd user session. Run
   `systemctl --user status` to check. The owner needs support for filesystem
   isolation in user services, including unprivileged user namespaces.
2. Keep trusted builds of `ndx-setup` and `ndx-netd` from the same release
   side by side in a stable directory. Both binaries must be executable and
   owned by you or root. Remove group and public write permission. Only use a
   directory whose contents and parent directories you trust.
3. Choose a short, private profile directory on local storage. Allow up to
   72 bytes for its absolute path to leave room for Unix socket names. Keep
   its path free of symbolic links, quotation marks and backslashes.
4. Complete pairing. Allow UDP between the two machines on the selected LAN.
   The owner listens on port 51820 and the reader on 51821. No public web
   listener is required.
5. For service at boot and after logout, ask the local administrator to enable
   lingering for your user. Check with `loginctl show-user "$USER" -p Linger`.
   With lingering disabled the user manager can stop after logout and wait
   until the next login to start.

## Install and test

Read the installation preview and confirm on each machine, starting with
the owner. Setup writes profile-specific units under the user's
`systemd/user` configuration directory and enables the broker and renewal
watcher. A profile-specific prefix such as `ndx-setup-0123456789abcdef`
appears in the preview. Every unit for that profile shares the prefix.

The broker reads its own private `runtime/device.json`, `view.cbor` and
`pin.json`. The initial pin comes from the wizard's verified update history.
Later only the broker updates its pin. The broker and example inventory
process run separately from the wizard. The owner units mask the issuer
directory. The example process also masks device credentials, listens on
a private Unix socket and accepts only read-only inventory requests from
the broker's user ID. These user services share your Linux account.
For isolation from other programs running as you, follow the
[separate-UID broker guide](../../cmd/ndx-netd/README.md) instead.

Check local service health on each device. This checks the units, the
broker's device identity and its loaded signed generation. Then run the
connection test from the reader. It requests the example inventory through
the broker. From the owner the test checks that policy denies the reverse
request. A denial alone gives no evidence of a working network connection.

You can close the wizard once the read succeeds. The units continue until
stopped or the user manager exits. **Signed authorisation lasts at most
24 hours** even when the processes remain up.

## Renew and diagnose

Open both wizards and renew before expiry. A systemd path unit watches the
signed bundle. A replacement triggers a broker restart, interrupting active
connections. Wait for both sides to acknowledge the new bundle, check the
loaded generation on both machines, then repeat the reader test. If a device
misses an update, retry the pending generation. If a missed intermediate
expires, re-enrol through a trusted operator. Never remove the broker pin
or lower its generation to work around verification failures.

An installed broker must save the current generation before the wizard
can acknowledge it and proceed to another renewal. If the watcher stalls,
restart that broker through setup, then check its generation.

Removing the reader revokes its device and all its grants. Each wizard
disables its local services when it receives the removal and checks that
they stopped. An offline reader cannot acknowledge until it reconnects.
If shutdown fails, use the commands shown in the warning and retry.
A signed removal alone does not prove an old broker stopped.

To inspect a failure, substitute the exact prefix shown in the preview.

```sh
prefix=ndx-setup-0123456789abcdef
systemctl --user status "$prefix.service" "$prefix-renew.path"
journalctl --user -u "$prefix.service" -u "$prefix-renew.service" --since today
```

On the owner, also check `systemctl --user status "$prefix-inventory.service"`.
Review permission errors, user namespace availability, clock synchronisation,
UDP port conflicts and the generation loaded by the broker. Keep logs private.
If setup cannot enable the units, correct the user session and retry the
installation. Setup accepts identical files left by an interrupted install
and refuses to overwrite conflicting files.

To stop a deployment and disable autostart, use the same prefix on each
machine. The inventory service stops with the broker.

```sh
systemctl --user disable --now "$prefix-renew.path" "$prefix.service"
```

This preserves unit files, authority material, device state and trust history.

## Local verification for contributors

In an isolated build environment with a private temporary directory, run:

```sh
CGO_ENABLED=0 go build -o "$TMPDIR/ndx-netd" ./cmd/ndx-netd
NDX_VERIFY_UNITS=1 NDX_SETUP_TEST_NETD="$TMPDIR/ndx-netd" \
  CGO_ENABLED=0 go test -count=1 -v ./setup/runtime
```

The opt-in Linux test runs two temporary brokers communicating over loopback
and exercises an encrypted inventory read, reverse denial, stale generation,
renewal, restart and a stopped broker. The unit check runs
`systemd-analyze verify` on isolated files. Neither test installs services or
changes the user manager. Physical LAN, login, logout and reboot qualification
remain separate release checks.
