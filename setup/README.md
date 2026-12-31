# Set up your first private network

Run `ndx-setup` to try an encrypted connection on one computer or pair two
devices on the same LAN. The guided example gives a reader access to one
sample inventory service. It uses signed Mode 0 updates and needs attention
at least every 24 hours. This is a preview pending [release qualification](ROADMAP.md).

![NDX-IP Setup welcome page with the guided demo and network choices](docs/home.png)

## Start locally

From a release archive, keep `ndx-setup` and `ndx-netd` together, then run
`./ndx-setup` as your ordinary user. To build from the repository root instead,
use Go 1.27.1 or later.

```sh
CGO_ENABLED=0 go build -o ./bin/ndx-setup ./cmd/ndx-setup
CGO_ENABLED=0 go build -o ./bin/ndx-netd ./cmd/ndx-netd
./bin/ndx-setup
```

Your default browser opens the local page when a desktop is available.
The terminal prints the same private link. The link works once within ten
minutes. The browser session lasts an hour. Press Ctrl+C and run the command
again to get a new link. Keep the link private.

Choose **Explore NDX-IP** to run a two-process practice network. Follow the
inventory request, test the reverse direction and remove a device. The demo
uses temporary identities in memory. Learn about each step through the
learning centre and glossary, even offline.

### Headless hosts

On your workstation, replace `host` with the remote computer and forward the
same loopback port on both sides. For example, with both binaries in the
remote working directory, run

```sh
ssh -L 127.0.0.1:8484:127.0.0.1:8484 host './ndx-setup -no-browser -port 8484'
```

Open the printed address exactly as shown. Use another free port in all three
places if necessary. The administration page only accepts its own loopback
address. Pairing and updates use a separate authenticated LAN connection.

## Connect two devices

1. Start setup on two trusted computers with stable private IPv4 addresses,
   synchronised clocks and encrypted local storage. For persistent operation
   use Linux with a systemd user session on each machine.
2. On the owner, choose **Create a network**. Review who will hold the keys.
   The owner generates and retains credentials for both devices. Pick a site
   and a device name, then prepare the recovery files as shown.
3. Keep the three custodian keys separate from their encrypted shares.
   Recovery of the authority requires two matching pairs. Keep an independent
   encrypted backup of the current operational profile and trust history.
   Root recovery alone cannot restore those records.
4. Choose the owner's LAN address. Transfer the five-minute invitation
   privately to the intended reader. On that computer choose **Join a network**
   and supply a distinct device name. The invitation includes the owner's TCP
   port, which the reader will need for future signed updates.
5. Obtain the reader's code directly or through a separate trusted channel.
   On the owner, check the device name, enter the code and approve the
   one-way inventory read. Cancel on a mismatch and investigate before retrying.
6. Follow the [Linux service guide](runtime/README.md) to install and test.
   The broker listens on UDP 51820 on the owner and UDP 51821 on the reader.
   Pairing records permission. A successful **Test inventory read** from the
   reader verifies connectivity. Also test the reverse denial on the owner.

## Return and maintain

Launch setup again and select **Open my network**. By default the profile
lives in `ndx-setup` under your user configuration directory. To select
another profile, pass `-dir` with a dedicated owner-only directory outside
any source tree. Keep the same path when resuming. Never send the profile,
authority files or launch link to another user.

Before expiry, open setup on **both** computers and renew from the owner.
Keep both wizards open until the new generation is acknowledged. Check
service health and repeat the inventory test. Applying a new bundle restarts
the broker and interrupts active calls. If an update is interrupted, reopen
both profiles to retry it. If a missed intermediate update has expired,
preserve the trust pins and seek operator-assisted recovery. Automated
re-enrolment is outside this preview.

Removing the reader permanently withdraws its grants. Leave both wizards
open for delivery, confirm the acknowledgement and verify services have
stopped on both machines. An offline machine can keep stale state until it
receives the withdrawal or its current bundle expires.

The setup interface embeds [JetBrains Mono](web/assets/fonts/JetBrainsMono-OFL.txt)
and [Plus Jakarta Sans](web/assets/fonts/PlusJakartaSans-OFL.txt) under the SIL
Open Font License. The [design handoff](docs/design/DESIGN.md) describes the
visual language.
