# Email provider and delivery contracts

The Rust `iam_core::notifications` module implements the process-local
worker contract from the [authentication design](authentication-sdk-contracts.md).
The module itself does not contact a mail service. See the
[SMTP and provider adapters](m2-email-providers.md) for that boundary. The examples below assume authorized
server-side callers and synthetic inputs.

## Preparing an intent

Use one long-lived `Mailbox` per realm with a provider fixed at construction.
The realm display label must be approved public text. It is the only free-text template
variable. Validation rejects markup, control characters and oversized input.
The renderer escapes the label in an HTML text node. The subject is fixed.
New-device and password-change notices never accept passwords, login links,
device fingerprints, arbitrary template substitutions or provider errors.

Resolve a trusted locale with `Language::resolve`. Two-letter language
and optional two-letter region codes are case insensitive. French and
English tags select their language regardless of region. Unsupported
languages use the configured realm fallback. Malformed tags fail closed.

A trusted outbox must supply a stable realm and intent UUID pair, immutable
verified destination reference, template, resolved language and deadline.
Check worker permissions, active realm, destination ownership and current
notification eligibility before each call. The adapter must resolve
references within that realm and keep provider credentials private.
Never accept these fields or authorization decisions from an HTTP client.

## Sending and reconciling

Call `send` from a bounded worker, outside the authentication response path.
The transport must enforce the absolute deadline and use the same realm
and intent key on every attempt. A synchronous callback cannot forcibly
interrupt blocked I/O. Use a transport with a real cancellation deadline.

| Result | Worker action |
| --- | --- |
| Accepted or permanent failure | Stop. Replays return the stored result. |
| Transient failure known to precede delivery | Schedule a delayed retry only if ready. |
| Timeout, late result or uncertain acceptance | Call `reconcile` before attempting another send. |
| Busy | Another worker owns the operation. Do not start a parallel call. |
| Expired or exhausted | Stop. Three attempts is the maximum. |

Only authoritative non-delivery can release an ambiguous attempt for retry.
A lookup never restores the attempt budget. A changed destination, template,
language or expiry under the original key is rejected. Provider results
never determine the sign-in outcome.

## Limits and verification

Run `cargo test --locked -p iam-core --lib notifications::` and
`python3 -B tests/flows.py`. The fake provider exercises concurrent duplicates,
late results, failures, retries, expiry, tenant isolation and localization.

The in-memory map fails closed at 10,000 retained intents per realm.
It does not survive restart or coordinate multiple processes. A provider
panic can leave an entry busy. The [email worker](email-delivery.md) uses this
mailbox for single attempts and keeps the durable state in PostgreSQL. For
any other integration, review provider credentials,
authorization, timeouts, outage handling and data retention. Integrate a
transactional outbox with durable deduplication, scheduled retry delays and
reconciliation after worker crashes. Never assume a lost response means
non-delivery.

## New login events and crash recovery (#127, #140)

For a login notice, use the authorized source event ID as the intent ID.
Resolve the current verified destination within its realm. Specify an
approximate UTC hour, device class and region comparison. Choose unknown
device and withheld location when consent or evidence is missing. No free
text, network address, exact location or device ID is accepted for these
fields. A failed send does not change the result of authentication.

The [PostgreSQL example](../examples/notifications/outbox.sql) runs only
in a disposable database. Call `notice_demo.record_login` in the same
transaction as the login decision. It writes one event and one intent
or neither. A worker calls `notice_demo.claim` with its trusted realm,
commits the claim, then rechecks the identity and delivery permissions.
A disconnected transaction leaves the intent pending. After commit,
an unresolved attempt stays unknown. Reconcile with the provider using
the same realm and event ID before any retry. The example deliberately
leaves ambiguous rows for reconciliation.

Run `bash tests/postgres/upgrade.sh` with Docker to exercise the contract
including simultaneous writers, disabled realms and interrupted claims.
The fixture has no production grants. Human review of database roles,
retention and migration is required. The Rust worker and SQL contract
are tested separately. Persistent worker wiring and live delivery remain
open.
