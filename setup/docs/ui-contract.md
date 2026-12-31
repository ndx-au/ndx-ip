# Functional UI contract · map:setup

New operators use a local browser on each machine, including through an
SSH tunnel. The web shell, core explanations and diagrams work offline.

| Screen | User action and visible outcome | Unavailable or invalid state |
| --- | --- | --- |
| Welcome | Explore, create, join or open an existing network. Resume a saved step. | Explain when there is no local profile. Explain missing links, failed authentication and expired sessions. Show remote forwarding guidance without displaying credentials. |
| Learning centre | Search definitions and inspect examples, safe CLI equivalents and optional videos. Return to the originating step. | Clear a no-match query. Keep text available without media access. |
| Sandbox | Advance a labelled temporary scenario. Inspect peers and a directed inventory grant, then observe read, reverse denial and revocation. | Display actual failure and retry. Reset only the practice session. |
| Creation | Review purpose, network name, deployment choice, site and provider. Explain Mode 0 expiry. Show review and save boundaries. | Show supported name formats inline. Explain unavailable modes. Refuse overwrites. |
| Recovery | Explain two-of-three custody and separate operational backups. Name the setup host and offer a copyable directory path with manual selection if clipboard access fails. Confirm user preparations. | Distinguish a declaration from verified recovery. Never display key contents. |
| Pairing | Choose LAN interface and TCP port (default 51822), inspect listener and firewall guidance, issue or enter invitation, compare identities and review direction of access. Owner approves or cancels. | Expiry, cancellation, mismatch or failed verification prevent completion. Report bind conflicts and distinguish listener status from peer reachability. |
| Installation | Show planned Linux systemd or OpenBSD rc.d changes and service roles. Require local approval. Run checks and show observed results. | Give recovery steps for unavailable service managers, permission denial or inactive service. |
| Network overview | Inspect device enrolment, observed connection and time, generation, expiry, recovery and pending updates. Test, renew or review removal. | Label unknown or stale data. Confirm irreversible removal and all affected grants. Show corrective steps for an expired update. |

Use backend state for identity, topology, generation, timestamps and test
results. Distinguish an authorised edge from a verified connection. Provide
a text equivalent of the diagram. Use readable dates with time zone and
time remaining. Never substitute synthetic results for missing data.

Keep back navigation and contextual explanations available. Identify
unsaved changes, distinguish pending work from completion, block duplicate
submissions and require a refresh on conflicting edits. Keep keyboard focus
predictable, label fields, announce errors and progress, support narrow
screens and reduced motion, and convey status without relying on colour.

Acceptance follows the [PRD journeys](../PRD.md), including interrupted
creation, rejected pairing and a stopped service. Stitch owns the design
language and supplies DESIGN.md. Implement all functional states locally.
