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

## PostgreSQL registration and recovery exercise

The separate [disposable schema](../examples/authentication/accounts.sql)
and `postgres::accounts::Accounts` adapter exercise the same policy with
two connections. Run `postgres::accounts::tests::durable_account_lifecycle`
in the realm persistence workflow. The test installs optional tables in a
fresh database after migrations 0001–0004. Never run this against a shared
identity database.

* Supply a verified realm scope, one shared admission limiter, a trusted
  client registration, an immutable delivery destination reference and a
  local password screening function. Reject requests before account lookup
  when the budget is spent. The database checks the active realm and its
  registration switch again before reserving the login.
* Registration writes a disabled user, credential history and proof digest
  atomically. Only the trusted delivery worker receives the opaque
  destination and one-time proof. Replacing a pending destination issues
  a fresh challenge and invalidates the old one. A pending user cannot
  start a session. Activation enables that user exactly once.
* Call `request_reset` with a bounded queue. Return its fixed acknowledgement
  without waiting for the worker. An unknown login, a full queue and an
  unavailable worker have the same acknowledgement. Only the worker calls
  `prepare_reset`. Deliver only to the verified reference it returns.
* The database checks purpose, destination and the exclusive 15-minute
  deadline while locked. A rejected replacement consumes a valid proof.
  Success changes the password and revokes existing database sessions in
  the same transaction. An interrupted write rolls back both effects.
* The adapter retains the current Argon2id verifier and up to three prior
  values. Loading checks the revision, history length and permitted hash
  parameters. Verification runs in a blocking pool with at most two
  concurrent jobs. Successful rehash cannot overwrite a concurrent reset.
  The sign-in operation rechecks the verified revision under lock when
  creating a session. It never accepts a revision from the caller.

No live mail, user-facing HTTP handler, production migration or automatic
deployment is provided. Production review must cover worker authorization,
reliable delivery, protected database roles and backups, timing of the
actual public response, canceling pending accounts and all other session
stores. The local queue is intentionally volatile.

### Credential upgrade evidence (#77)

The disposable lifecycle test seeds an older Argon2id record. A wrong
password returns only `Denied` and leaves the stored verifier unchanged.
A successful verification on a second connection writes the current
profile. The original connection verifies the result without changing
the password revision or rehashing again. Assertions suppress verifier
contents on failure. The core credential tests also cover fresh salts,
invalid parameters, account isolation and history integrity.

This completes the demo exercise. The [release review record](security/release-review.md)
tracks the outstanding human review required before live credential use.
