# Guided network induction · map:setup

Product intent lives in [the PRD](PRD.md). This map belongs to ndx-au/ndx-ip.
Use the full selector `map:setup` in every operation. Each phase requires the
previous phase to pass, except P00, which starts with the existing Mode 0 CLI,
demo and broker. See [issue state](ROADMAP.state.json) for reconciliation.

## M0 · P00 · Independently testable foundations

The first three foundations can proceed independently. Integration and
independent verification of all three on one revision gate phase exit.

- [P00-S01](https://github.com/ndx-au/ndx-ip/issues/47) Run a guided demo in a local wizard. Depends on no prior slice.
- [P00-S02](https://github.com/ndx-au/ndx-ip/issues/48) Create an authority and pair a second device. Depends on no prior slice.
- [P00-S03](https://github.com/ndx-au/ndx-ip/issues/49) Prepare the Linux background service handoff. Depends on no prior slice.
- [P00-S04](https://github.com/ndx-au/ndx-ip/issues/50) Integrate the guided induction workflow. Depends on [P00-S01](https://github.com/ndx-au/ndx-ip/issues/47), [P00-S02](https://github.com/ndx-au/ndx-ip/issues/48), [P00-S03](https://github.com/ndx-au/ndx-ip/issues/49).

P00-S04 owns the integrated gate. Run the wizard from the binary, demonstrate
allowed and denied access, reject unauthorised requests, exercise pairing,
inspect staged service files and challenge false success with a stopped service.
Require the UI contract, Stitch design handoff and independent evidence at the
combined revision. Later milestones qualify these foundations in actual use.

### Preview feedback · P00 reopened

A remote preview surfaced four onboarding problems. Keep the original gate
as historical evidence and address these before novice qualification.
OpenBSD handoff moves forward from M9 at the operator's request.

- [P00-S05](https://github.com/ndx-au/ndx-ip/issues/52) Keep pairing reachable through a predictable port. Depends on [P00-S04](https://github.com/ndx-au/ndx-ip/issues/50).
- [P00-S06](https://github.com/ndx-au/ndx-ip/issues/53) Identify the recovery host and copy its directory. Depends on [P00-S04](https://github.com/ndx-au/ndx-ip/issues/50).
- [P00-S07](https://github.com/ndx-au/ndx-ip/issues/54) Explain remote sign-in and missing one-time links. Depends on [P00-S04](https://github.com/ndx-au/ndx-ip/issues/50).
- [P00-S08](https://github.com/ndx-au/ndx-ip/issues/55) Prepare a persistent OpenBSD service handoff. Depends on [P00-S04](https://github.com/ndx-au/ndx-ip/issues/50).

P00-S08 also owns the combined rerun after P00-S05 through P00-S07.
Independently repeat the original gate, verify port and login failure
guidance and confirm the OpenBSD handoff cannot claim an unstarted service.

## Milestone gates

| Milestone | Phase | Outcome and exit gate |
| --- | --- | --- |
| M1 | P01 | Complete the offline sandbox, explain allow and deny outcomes, verify real profiles remain unchanged. |
| M2 | P02 | Provision a recoverable authority in the wizard, resume after interruption with identical identity and verify backup recovery in isolation. |
| M3 | P03 | Pair two physical Linux devices over a LAN, demonstrate scoped read and reverse denial, reject mismatched, replayed and expired invitations. |
| M4 | P04 | Verify authorised systemd installation on both Linux hosts and separately verify the native OpenBSD rc.d handoff. Repeat a read after the wizard exits and again after reboot. |
| M5 | P05 | Renew, interrupt and resume an update, demonstrate fail-closed expiry, reject rollback and remove a device. Show corrective guidance for missed generations. |
| M6 | P06 | Release after all seven static targets build, security, accessibility and documentation checks pass and four of five novice users complete the timed PRD exercise. |
| M7 | P07 | Provision a standalone Mode 1 directory, then enrol a device and verify managed access. |
| M8 | P08 | Connect through a relay with the direct path blocked and demonstrate troubleshooting and recovery. |
| M9 | P09 | Qualify Mode 2 failover, additional service managers and a verified handover to advanced administration. |

M0–M6 form v1. Compose later slices at phase entry. For every gate, record a
passing case and a known-bad control that fails the same check. Independent
review must cover the final combined revision before phase closure.
