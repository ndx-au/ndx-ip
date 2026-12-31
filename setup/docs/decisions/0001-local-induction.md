# 0001 · Local administration and scoped device induction

Accepted for map:setup v1.

The wizard can create an authority and prepare privileged installation.
Exposing that administrative interface on the LAN would also expose
operations unrelated to joining a device.

## Decision

- Serve embedded assets and the internal `/api/setup/v1/` interface on
  loopback. Use one-time browser authentication, session protections,
  origin and request forgery checks and restrictive content policies.
  Stream sanitised progress. Keep secrets out of URLs logged by the app,
  browser responses, events and exported diagnostics. Never return issuer,
  device or recovery private material through the administrative API.
- Separate non-secret workflow progress from restricted provisioning
  files. Reuse enrolment, trust verification and demonstration code.
  The issuer keeps device credentials under the existing enrolment
  model. Inform both parties before enrolment.
- Limit LAN exposure to an explicit pairing or update session. Use
  authenticated TLS, single-use invitations, a user comparison of
  identities and owner approval. Transfer only reader-specific state,
  the trusted pin and signed configuration. Never copy issuer state.
- Preserve generation floors across restarts. Coordinate updates when
  both endpoints are ready. Retry the same pending generation until
  acknowledged. An expired, missed intermediate requires guided
  re-enrolment. Never silently replace a pin.
- Run the broker and example inventory service separately from web
  administration. Privileged actions need explicit local approval.
  Keep service accounts isolated from authority and recovery files.

## Consequences

The wizard can close while valid services continue. Mode 0 requires
operator attention before expiry. A verifier cannot learn about a
withdrawal until it receives an updated bundle. Display the latest
verified observation and identify missing acknowledgements.
