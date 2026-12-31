# Guided setup browser check

Run the check on a development machine with Node.js 22 or later, the
`playwright` package available to Node and Playwright's Chromium installed.
Use Node 22.23.1 and Playwright 1.61.1 to reproduce the original run. Set
`NODE_PATH` to the directory containing the Playwright package if Node cannot
resolve it automatically. The wizard itself has no Node.js dependency.
Use a private temporary directory
and start from the repository root.

```sh
CGO_ENABLED=0 go build -o "$TMPDIR/ndx-setup" ./cmd/ndx-setup
node setup/qa/browser.cjs "$TMPDIR/ndx-setup"
```

The test starts two independent wizards with temporary profiles and opens
desktop and narrow browser windows. It checks missing and invalid link
guidance, rejected and ended sessions, hostname and recovery path copying,
clipboard fallback, the pairing port and local listener readiness, glossary
search, demo results, private recovery files, restart, pairing, renewal,
removal and the stop action without installed services. A third wizard
tries to reuse a consumed invitation. The script selects loopback for
pairing and flags browser requests outside the wizard. It simulates a
fresh session rejection with HTTP 401 and checks rendering of a synthetic
OpenBSD service plan without installing a service.

A pass ends with `done` and exit status 0. It leaves host services alone.
Use [the broker fixture](../runtime/README.md#local-verification-for-contributors)
for the actual inventory request. Physical LAN, service installation,
reboot and usability qualification have [separate gates](../ROADMAP.md).
