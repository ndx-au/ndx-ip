# Keep your example network running

This optional handoff uses [OpenBSD rc.d](#openbsd-rcd) or the [Linux systemd user manager](#linux-systemd). It starts
the `ndx-netd` broker on each machine and a small example inventory service on
the owner's machine. The example returns an empty list over an authorised
read. It never scans your computer or lists real equipment.

## OpenBSD rc.d

Use these steps on each OpenBSD computer. A Linux peer can use the Linux
steps below. The web wizard never runs as root or invokes a privilege tool.

1. Use a non-root account and a private profile on local storage available at
   boot. Keep trusted, stable copies of `ndx-setup` and `ndx-netd` together.
   Keep the absolute profile path under 73 bytes. Use only ASCII letters,
   digits, underscores, dots, hyphens and slashes in both paths.
2. Complete pairing. Permit LAN traffic between the devices on UDP 51820
   (owner) and 51821 (reader). Prepare services in the wizard on both hosts.
   This creates a private script inside the profile's `runtime` directory.
   Preparation creates the broker's initial trust pin, so finish setup before
   renewing. Keep the private profile separate from the system script.
3. Follow the generated instructions **on that OpenBSD host**. The name
   starts with `ndx_setup_` and is specific to the absolute profile path.
   Review the script, especially the executable, runtime path, role and
   unprivileged `daemon_user`. Do not run it from the writable staging area.
   Have the local administrator copy it into `/etc/rc.d` using the shown
   `doas install` command. Never overwrite an unrelated script. Confirm
   root ownership, mode 0555 and the displayed SHA-256 fingerprint of the
   installed copy **before** invoking rcctl. Stop on any mismatch.
4. Execute the displayed `doas rcctl enable` and `doas rcctl start`
   commands. Verify with `doas rcctl check SERVICE`, substituting the
   generated name. A copied script alone cannot confirm readiness.
5. Select **Check services**. Setup verifies the supervisor, broker identity,
   signed generation and, on the owner, the inventory socket. Test the
   inventory read from the reader. The owner should deny reverse access.
   Repeat after closing the wizards and again after reboot.

OpenBSD runs a supervisor under the profile user's account, without a
browser listener. Its child broker uses the device's runtime files.
The owner's separate inventory process uses OpenBSD unveil to limit file
access to its dedicated socket directory. This arrangement trusts other
programs run under the same account. The supervisor watches for signed
bundle replacement and restarts the children. Renew with both wizards open
before expiry (at most 24 hours). If one broker restarts independently,
restart the other peer too before testing the connection. If the supervisor
exits, resolve the error and run `doas rcctl start SERVICE` locally. Preserve
the broker pin and deliver signed generations in order.

Removal records a persistent stop request, prevents supervisor startup
and checks that the supervisor and its sockets have gone away. An offline
device needs to receive the withdrawal first. Use `doas rcctl stop SERVICE`
if still running, then `doas rcctl disable SERVICE` on each OpenBSD host.
If shutdown cannot be verified, inspect the supervisor and child processes
before retrying. Never reset the pin or delete the stop marker to reactivate
a revoked profile.

See the OpenBSD [rc.subr](https://man.openbsd.org/rc.subr.8) and
[rcctl](https://man.openbsd.org/rcctl.8) manuals.

## Linux systemd

### Prepare Linux machines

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

### Install and test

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

### Renew and diagnose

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
CGO_ENABLED=0 go build -o "$TMPDIR/ndx-setup" ./cmd/ndx-setup
NDX_SETUP_TEST_BINARY="$TMPDIR/ndx-setup" \
NDX_VERIFY_UNITS=1 NDX_SETUP_TEST_NETD="$TMPDIR/ndx-netd" \
  CGO_ENABLED=0 go test -count=1 -v ./setup/runtime
```

The supervisor fixture starts the actual binaries over loopback and checks
coordinated restarts, renewal, shutdown and refusal to restart a revoked
profile. It bypasses root installation and does not exercise native rc.d.
The opt-in Linux unit fixture runs two temporary brokers communicating over loopback
and exercises an encrypted inventory read, reverse denial, stale generation,
renewal, restart and a stopped broker. The unit check runs
`systemd-analyze verify` on isolated files. Neither test installs services or
changes the user manager. Physical LAN, login, logout and reboot qualification
remain separate release checks.
