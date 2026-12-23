# Synthetic account lifecycle (#74, #75, #80)

The in-memory directory serializes changes within one realm. A trusted
caller resolves the realm state, registered client, registration setting,
effective password policy and risk. Run Argon2id work in a bounded blocking
worker. The existing limiter charges attempts before username lookup. This
prototype allows 10,000 accounts per directory with canonical ASCII logins.
Protect against source abuse separately.

Registration returns an internal binding and delivery object. Only a trusted
delivery adapter may consume its 32 random bytes. The activation and recovery
slots store separate SHA-256 digests, compared with RustCrypto's constant-time
Output equality. Each challenge expires after 15 minutes. A replacement
supersedes the previous challenge. Address revisions must never be reused.
The activation model invalidates the previous proof on address change.

Respond uniformly before scheduling recovery. Account lookup and delivery
must happen asynchronously outside the public response path. Deliver only
to the address resolved from the verified account binding. Never log codes,
delivery objects, user names or addresses. A valid proof buys one attempt.
The new password must pass screening and history checks. A successful reset
advances the credential revision. Check the session revision against the
authoritative account on every use. This only invalidates local references.

Run `cargo test --locked -p iam-core --lib accounts::` and
`cargo test --locked -p iam-core --lib activation::`. These tests use no
email or live identities. The directory has no public endpoints or durable
state. Before runtime use require security review, trusted address storage,
atomic database updates and revocation across every session and token store,
durable delivery and audit, and response timing tests.
