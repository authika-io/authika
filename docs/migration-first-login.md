# Create accounts at first login (#197 and #198)

The sign-in service has its own version of this, see
[first sign-in](first-login.md). This synthetic exercise checks a submitted password with one legacy service and
then creates the local account. **It needs a dedicated security review before
any use.** The maintainer chose this check over a redirect to the legacy issuer, which
would never show the password to Authika. It is the only exception to the
[compatibility contract](migration-compatibility.md)'s rule against forwarded
passwords, and reviewers must weigh that exposure. The server uses the password
check below with its own Keycloak transport, but not `Migrations::first_login`.

## Password check

`legacy_password::Validator` sends one attempt through a caller-supplied transport.

- The endpoint is one fixed path on the issuer's own HTTPS origin. In this
  exercise it is limited to `.test` names. Changing it requires a new verifier ID and a new approval.
- The realm's shared limiter admits each attempt first. A fixed number of
  checks can run at once. Add a [per-source failure budget](authentication-rate-limits.md)
  before exposing any login form.
- One deadline of at most 10 seconds covers the check. There is no retry,
  because repeated checks can lock the source account. Even if a slow
  transport prevents the async timer from running, a late answer is refused.
  The transport must yield promptly for cancellation to work.
- The reply must repeat the attempt ID, issuer and login. Disabled accounts and
  accounts with a second factor are refused, so a password never replaces MFA.
- The password type cannot be printed or copied and is overwritten on drop
  where the compiler allows. No password or hash is stored. Copies held by the
  web framework, TLS library or legacy service are outside its control.

Show the person one identical message for every refusal. The internal reasons
`Invalid`, `Limited` and `Unavailable` are for alerts only.

The transport is trusted. It must verify certificates, refuse redirects, send
the password only in a POST body and keep it out of logs.

## Account creation

`Migrations::first_login` consumes the resulting evidence once. It works only
while a reviewer has enabled that exact verifier and issuer for the realm, and
only within 30 seconds of the password check.

- The source's permanent subject ID selects the account. A matching login never
  links to an existing account and is refused.
- Parallel first logins of one subject create one account. Two subjects with
  the same login cannot both succeed.
- The account, its source link and an audit event commit together. Freshness
  is checked after the subject lock and again just before commit. Expiry
  while waiting for a user row or audit insert rolls back the transaction.
- Locally disabled accounts are refused even if the source accepts the
  password. This includes [bulk imports](migration-apply.md) awaiting activation.
- The result names an account. It does not create a session.

After an outage, start a new login attempt. The created account has no local password, so
each login needs the legacy service until the person enrols a new credential.
Keep the source account until then.

## Verification

Run `cargo test --locked -p iam-core --lib legacy_password` without a database.
The `first_login_races` test needs the disposable PostgreSQL setup in
`.github/workflows/realm-persistence.yml`.
