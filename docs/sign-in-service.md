# Sign-in service

The [synthetic issuer](oidc-demo.md) proves the protocol with fictional users.
This page describes the service that signs in real accounts from the main
server. It is built in three steps so that each one can be reviewed.

| Step | Content | State |
|---|---|---|
| 1 | [Migration 0006](../migrations/0006_sign_in.sql) and the [storage adapter](../crates/iam-core/src/postgres/sign_in.rs) | Built, not exposed |
| 2 | Hosted sign-in page and OpenID Connect endpoints in the server | Planned |
| 3 | Clients with a secret, the open [conformance gaps](oidc-conformance.md) and login abuse tests | Planned |

**Do not use it for real identities yet.** The code has had no independent
security review, and no managed signer has been selected as
[ADR 0004](adr/0004-keys-and-extensions.md) requires.

## Flow

1. The application sends the browser to the realm's authorization endpoint
   with an exact registered callback and an S256 challenge.
2. Without a usable browser session the server shows the sign-in page. The
   request stays in the page address, so an anonymous visitor stores nothing.
3. A correct password opens a browser session with a new random secret.
4. The server starts one client session for the application and returns a
   code that works once within 60 seconds.
5. The application exchanges the code and its verifier for an access token, a
   refresh token and an ID token.

A second application in the same browser skips step 3 while the browser
session lasts.

## Storage

| Table | Content | Protection |
|---|---|---|
| `user_passwords` | Current and up to three earlier verifiers | Argon2id |
| `browser_sessions` | One signed-in browser | Digest of the cookie secret |
| `session_grants` | Code, request binding and current access token of a client session | Digests |
| `refresh_tokens` | Current and spent refresh tokens | Digests |
| `sign_in_budgets` | Attempt counts | Bucket number instead of a login name |

`auth_sessions` stays the authority on whether a client session is valid, so
the [session gate](session.md) and account disablement keep working unchanged.

## Rules

| Subject | Rule |
|---|---|
| Access token | 5 minutes, replaced by each refresh |
| Client session | 30 minutes idle, 10 hours in total |
| Browser session | 1 hour idle, 10 hours in total |
| Code misuse | A wrong client, callback or verifier, a late exchange or a second use ends the client session |
| Refresh misuse | A spent token or a token from another client ends the client session |
| Password change, account disablement, revocation of a user | Ends every browser and client session |
| Sign-out | Ends the browser session and every client session that started from it |

The database clock decides every limit. Competing requests on different nodes
are ordered by row locks, always taken in the order realm, user, client,
browser, session. An application must send one refresh at a time.

## Password guessing

Each realm has 4096 buckets, and a login name always maps to the same one. A
bucket allows ten attempts in five minutes. A correct password returns its own
attempt. An unknown name, a disabled account and a spent budget run the same
Argon2id work and get the same answer as a wrong password.

- An attacker who knows a login name can lock it for up to five minutes at a
  time. Existing sessions continue.
- Two names share a bucket with a probability of 1 in 4096. They then share a budget.
- One attacker can try one common password against many names. The limit per
  name does not stop this. Limit requests per address at the proxy.
- At most two password checks run at once per process. Others wait up to
  three seconds, then fail as unavailable.

## Verification

Apply all migrations to a disposable PostgreSQL 17 on 127.0.0.1, set
`AUTHIKA_TEST_DATABASE_URL` and run
`cargo test --locked -p iam-core --lib postgres::sign_in:: -- --ignored`.
The tests cover the full flow, replay and races through two connections, realm
separation, uniform failures, budgets, account changes and expiry.
`bash tests/postgres/upgrade.sh` checks the migration and
`bash tests/postgres/privacy.sh` checks export, erasure and retention.
