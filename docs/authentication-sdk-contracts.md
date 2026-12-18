# Authentication configuration and SDK contracts (proposed)

Refs #7. Design only; no runtime authentication or new dependencies.

## Configuration hierarchy
Realm owns users, passwords, credential lifecycle and minimum authentication assurance.
Clients may override presentation, locale, enabled approved identity providers and
strengthen authentication requirements. They cannot weaken realm minimum assurance,
password policy, redirect validation or session limits. Resolve immutable published
configuration versions server-side; reject unknown clients and invalid overrides.
A password is shared across clients within one realm, never across realms.

## Flow contract
Draft -> validated -> published -> retired. A transaction pins its configuration
version. Allowed steps are typed: identify, password, broker, MFA challenge, passkey,
consent and completion. Server owns transition decisions, nonce, expiry and replay
protection. Browser-provided step or assurance values are untrusted.
Step-up binds requested assurance to the session, client and operation.

## SDK contracts
TypeScript browser SDK: authorize, callback, session status, logout; public clients
use authorization code with PKCE. Swift and Kotlin Compose SDKs use system browsers
and platform-protected token storage; hosted UI reflects validated client settings.
Do not collect passwords in native SDKs. Backend SDKs expose token verification
and scoped Admin API clients separately. Cache JWKS with bounded lifetime, refresh
on unknown key under rate limits, fail closed for invalid signature/issuer/audience.
Admin SDKs use narrowly scoped service credentials, pagination and explicit timeouts;
retry only idempotent operations or requests with supported idempotency keys.

## Notification provider contract
Provider adapter accepts a typed template, destination and idempotency key.
Return accepted, transient failure, permanent failure or unknown delivery. Store only redacted
delivery metadata. Transactional outbox is written atomically with the event.
Deduplicate new-device login notifications and bound retries; never send passwords,
tokens or raw device fingerprints. Provider credentials remain server-side.
Provider selection and SDK dependencies require separate validation.

## Acceptance fixtures
| Scenario | Expected |
|---|---|
| Client attempts weaker MFA | Publication rejected |
| Client changes theme only | Allowed without reducing assurance |
| Realm password change | All clients use updated realm credential |
| Same email in another realm | Independent identity |
| Flow updated during transaction | Existing transaction uses pinned version |
| Native callback replay | Rejected |
| Wrong issuer or audience | Rejected |
| Unknown signing key flood | Bounded refresh; fail closed |
| Duplicate login event | One notification intent |
| Provider transient failure | Bounded retry, no secret in logs |

## Review gates
Threat model: downgrade, redirect abuse, login CSRF, account linking, replay,
credential theft, tenant leakage, provider compromise and event flooding.
OIDC library selection, token lifetimes, MFA enrollment/recovery, key rotation and
tenant authorization require review before implementation. This proposal is not
evidence of conformance or completed runtime fixtures.

## Interface v1 and trust boundaries

- Browser authorize(client, returnPath) stores a one-use transaction containing
  the expected issuer, nonce, state and verifier. Permit local return paths
  only. callback(url) consumes state before exchange, validates issuer and
  ID token, then returns a session handle. logout(handle) revokes and clears it.
  The [protocol exercise](../tests/oidc.py) drives the callback and logout.
- begin(session, operation, version) returns an opaque transaction ID and
  WebAuthn request options. Bind a random challenge to realm, subject, client,
  operation digest, approved origin, RP ID, deadline and session generation.
  Require recent authentication before adding a credential.
- finish(id, assertion) atomically consumes the challenge. A reviewed WebAuthn
  library verifies challenge, exact origin, RP ID hash, signature, user handle,
  presence and verification. Reject expired, substituted or unverified proofs.
  Treat unexpected counter changes as risk signals for synchronized credentials.
  Issue one operation-bound permit and rotate the session on success. Never
  downgrade to SMS on cancellation. Recovery requires separate approval.
- deliver(intent, template, destinationRef) maps ambiguous timeouts to unknown.
  Reconcile by intent with the provider before retry. Cap attempts at three
  within expiry and scope deduplication to realm and intent. Provider failure
  cannot change authentication success.

[Machine-readable vectors](../tests/flows.json) specify expected adapter outcomes.
They model decisions after cryptographic verification and do not test hardware.

Run `python3 tests/flows.py` to check the vectors against the v1 reference decisions.

### Fixture semantics

The server supplies trusted realm context and time. Each case starts with a
fresh transaction and a simulated verifier result. The first claim in the
correct realm consumes the pending transaction even when the proof fails.
A wrong realm or unknown ID cannot consume another transaction. Concurrent
claims yield at most one permit. The in-memory lock models atomic consumption
within one process. Production adapters need a conditional database write
and fresh, unpredictable transaction IDs. Human security review is required
before deploying any authentication adapter.

Delivery events advance the test clock by one tick each, starting at zero.
Only a send consumes an attempt. A timeout blocks sends until reconciliation
confirms acceptance or establishes non-delivery. Reconciliation never resets
the attempt budget. No new send may start at or beyond expiry. The fixture
models one intent at a time and makes no live provider calls.
