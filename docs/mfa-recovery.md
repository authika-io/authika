# MFA enrollment and recovery (#120, #121)

This isolated model covers one enrolled factor per account. The application
must verify the live session, active account, realm, policy and current
revision before every call. Session evidence comes only from trusted services.
An unavailable verifier supplies no evidence. Never take IDs, timestamps or
proof of possession directly from an HTTP request.

Enrollment needs reauthentication less than five minutes old. Only the same
session may cancel or confirm. A pending factor expires at five minutes.
Both cancellation and confirmation fail at the deadline, even after another
reauthentication. Never reuse factor IDs. The trusted verifier passed to
`confirm` must validate possession against the supplied session, revision
and factor. Return the actual verified factor ID. A mismatch or unavailable
verifier leaves the pending ceremony unchanged.

Removing the factor or regenerating codes requires fresh proof of the active
factor and caller authorization. The policy callback to `remove` must check
the effective realm and account policy for the supplied session and factor.
Return `LastFactor::MayRemove` only if removal is authorized and MFA is
optional. A mandatory factor, authorization failure or unavailable policy
keeps the active factor and all recovery codes. Removal clears all codes.
Resolve both callbacks against trusted evidence under the same transaction.
Never use a browser-supplied policy flag or an unverified factor ID.

Deliver eight lowercase hexadecimal codes once over a protected channel.
Each contains 128 random bits from the OS. Only SHA-256 digests of these
machine-generated codes remain in the record. Never use these rules for
passwords. Do not log, serialize or cache plaintext codes. Returning an owned
string does not guarantee erasure. Replacing the set invalidates the old set.

Recovery requires a verified primary session and consumes one code under
exclusive access. Success cannot authorize factor management. The operation
does not itself mint a session or change the enrolled factor. Bind consumption
and any resulting assurance change to one transaction. Recheck the revision
under lock, sample monotonic time and fail closed on storage outages. A
single-process mutex cannot prevent replay across independent instances.
Tests exercise simultaneous redemptions, cancellation racing confirmation,
and removal racing redemption. For one revision, only one write can succeed.

Run `cargo test --locked -p iam-core --lib mfa_recovery::` with synthetic
accounts. Require human security review of enrollment proof, limits, secure
delivery, audit and notification, revocation and durable storage before runtime
use. No live factor enrollment or notification endpoint is enabled.

## Step-up verification (#124)

An authorized service resolves the immutable operation, client and minimum
assurance. The verifier must return evidence for this exact challenge and
live session. A UUID alone never proves authentication. A challenge expires
at five minutes and succeeds once. Changes to account, session revision,
client, required assurance or operation invalidate the supplied proof.
Use one serialized transaction for verification and the protected action.
Run `cargo test --locked -p iam-core --lib step_up::`.
