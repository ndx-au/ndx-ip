# ndx-setup · Guided network induction

**Product requirements · map:setup** · [Roadmap](ROADMAP.md) · [Interface contract](docs/ui-contract.md)

A first-time operator should be able to explain who controls a network,
connect two Linux devices and show what one device can read from the other.
The wizard teaches the model as users make decisions. Experienced operators
retain the CLI and can use ndx-dash for advanced administration.

## First release

1. **Explore.** Run a local binary. Open the authenticated URL locally or
   through SSH forwarding. Explain how to get the complete one-time link
   on the host running the wizard when opening a bare address. Learn offline using an isolated encrypted
   demonstration, a searchable glossary and an interactive diagram. Show
   steps for a successful read, a denied reverse request and removal of a
   device. Successful tests must reflect actual outcomes. Offer equivalent
   safe CLI examples and optional user-initiated video resources.
2. **Create.** Ask the user's goal and name the network. Explain static and
   managed deployments, with Mode 0 available in v1. Before creating keys,
   explain issuer custody, the 24-hour maximum signed bundle lifetime and
   the need to bring both wizards online to renew. Review the site, first
   device and recovery plan. Identify the host storing the encrypted
   shares and provide a copyable directory path. Guide independent storage of recovery material
   and operational backups. Resume after interruption without regenerating
   existing identities or overwriting an unrelated network.
3. **Join.** From another machine on the LAN, use a short-lived invitation.
   Show the selected interface and editable TCP port (default 51822).
   Keep existing paired endpoints. Explain firewall access and distinguish
   a listening socket from a successful peer connection.
   Compare identities, explain key custody to the joining user and require
   owner approval of the exact reader-to-provider inventory grant. Provision
   the reader, test the encrypted read and demonstrate reverse denial.
4. **Keep running.** Preview the Linux systemd or OpenBSD rc.d handoff. Require local
   authorisation, then verify the broker and inventory service survive exit
   and reboot. Show what requires attention before expiry. Keep advanced
   policy management and historical analytics outside this tool.
5. **Maintain.** Show observed health, trust generation, expiry and
   recovery preparation. Guide signed renewal and retry, service checks
   and device removal. Explain the consequences of missed updates, stale
   observations and removal of all grants for a revoked device.

The wizard and demo must build as static pure Go on all seven targets in
the repository. Persistent installation targets Linux with systemd and
OpenBSD with rc.d. Native OpenBSD qualification belongs to P04. Managed directories, unattended renewal, relay provisioning, high
availability and more service managers are later work. See the
[architecture decision](docs/decisions/0001-local-induction.md).

## Release qualification

Observe five first-time users working independently with two Linux devices
on a LAN. Prepare the binaries and local installation privileges in advance.
Start timing at first launch. Stop after both background services take over,
the wizard closes and a fresh authorised inventory read succeeds. At least
four of five must finish within 15 minutes using the built-in instructions.
Record elapsed time, abandoned steps, assistance, and each participant's
explanation of access direction, issuer custody, recovery and renewal.
Keep results anonymous. Record reboot and security checks separately.
Simulation and automated browser runs cannot establish this usability result.
