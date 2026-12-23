# Device recognition and step-up (#124, #125, #126)

This single-writer rehearsal combines `Devices` with `StepUp`. Keep one
authoritative record per realm, user and client. Resolve the client and a
live primary session on the server, check permissions, and serialize every
operation with changes to that session. Never deserialize session evidence
from browser input. Missing verification evidence denies the operation.

## Enrollment and privacy

1. Ask for explicit consent to remember this browser. Call `request` only
   after consent. It starts a single-use operation tied to the client,
   session, revision and enrollment action. A newer request supersedes it.
2. Obtain fresh multifactor evidence from the trusted verifier and pass its
   challenge and session to `enroll` within five minutes. A challenge ID
   alone grants nothing.
3. Return the new, random 32-byte value privately. Retain only its SHA-256
   verifier, an opaque revocation handle and an absolute 30-day deadline.
   No browser fingerprint, IP address, platform or location is recorded.
   Each record holds at most eight devices.
4. Use `list` and `revoke` to remove individual registrations. On withdrawal,
   call `forget_all`, clear the browser cookie and stop requesting recognition.
   This invalidates pending enrollment as well. Expired entries are removed
   on access. A durable implementation also needs scheduled erasure.

## Using the signal

Call `observe` after primary identity verification and before completing
authentication. A match replaces the cookie without extending expiry.
Publish the replacement only after committing the change. A missing, lost,
malformed, revoked, replayed or foreign cookie produces the same unfamiliar
signal. Clearing browser data or racing requests can therefore trigger an
extra challenge. The result does not imply compromise and never locks the
account or silently creates a registration.

Use `Observation::unfamiliar` for the flow's new-device predicate and
`Observation::required` with the server's assurance policy. Unfamiliar
devices require MFA. A known device never waives mandatory MFA. A copied
cookie can win the race to recognition, so never use recognition as a
factor. Reject unavailable state instead of manufacturing a known device.

Run `cargo test --locked -p iam-core devices::` and
`cargo test --locked -p iam-core step_up::` for binding, replay, loss,
concurrency, outages, revocation, capacity and exact deadline checks.
Human review is required before connecting storage, consent UI or a real
browser. That integration needs HTTPS, host-only Secure and HttpOnly
cookies, an appropriate SameSite policy, CSRF defenses, redacted logs,
durable atomic replacement and a cross-instance revocation strategy.
