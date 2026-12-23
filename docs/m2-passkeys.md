# Synthetic passkey ceremonies

Run `cargo test --locked -p iam-core --test authenticators` for the
WebAuthn and [TOTP](m2-totp.md) fixtures. These libraries are development
dependencies only. The WebAuthn project supplies both the server verifier
and a software authenticator used only as a synthetic test peer.
The peer can simulate successful user verification. It provides no
evidence of a real biometric or PIN check.

The fixture fixes a single relying party, HTTPS origin and authorized
account under `.invalid`. Registration and authentication each keep one
pending server-side challenge for up to 60 seconds. Starting another
ceremony of the same kind replaces the first. Finishing consumes pending
state before verification, even if the request fails. The verifier checks
origin, relying party ID, signature, challenge and user verification.
The adapter checks realm, client, transaction, account handle and current
realm status. A successful response updates the stored credential before
returning. Do not log protocol objects or serialize server state to clients.

Tests cover concurrent replay, wrong origin and relying party, malformed
signatures, missing user verification capability, account and realm
mismatch, challenge replacement, expiry and disabled realms.

Live use needs human security review, verified recent authentication for
enrollment, credential uniqueness across accounts, a durable atomic
challenge store, risk policy for signature counter changes and a trusted
browser integration. Keep the software authenticator out of runtime builds.
