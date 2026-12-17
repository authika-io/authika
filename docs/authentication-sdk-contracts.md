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
Return accepted, transient failure or permanent failure. Store only redacted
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
