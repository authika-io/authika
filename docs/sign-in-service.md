# Sign-in service

The [synthetic issuer](oidc-demo.md) proves the protocol with fictional users.
This page describes the service that signs in real accounts from the main
server. It is built in three steps so that each one can be reviewed.

| Step | Content | State |
|---|---|---|
| 1 | [Migration 0006](../migrations/0006_sign_in.sql) and the [storage adapter](../crates/iam-core/src/postgres/sign_in.rs) | Built |
| 2 | Hosted [sign-in page and OpenID Connect endpoints](../apps/server/src/oidc.rs) in the server | Built, off by default |
| 3 | [Clients with a secret](../migrations/0007_client_access.sql), sign-out started by an application, login abuse tests | Built |

**Do not use it for real identities yet.** The code has had no independent
security review, and no managed signer has been selected as
[ADR 0004](adr/0004-keys-and-extensions.md) requires.

## Try it

You need a database with all [migrations](migrations.md), verified TLS and the
[application role](production.md). Create one directory per realm with an RSA
key, then a realm, an application and an account. The password is read from
standard input and needs at least 15 characters.

```sh
mkdir -p /srv/authika-keys/demo
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out /srv/authika-keys/demo/active.pem
authika-server provision realm demo
authika-server provision client demo web http://127.0.0.1:3000/callback
authika-server provision password demo alice
AUTHIKA_PUBLIC_URL=http://127.0.0.1:8080 AUTHIKA_SIGNING_KEYS=/srv/authika-keys authika-server
```

The issuer is then `http://127.0.0.1:8080/realms/demo`. Both settings are
described in the [configuration](configuration.md). Without them no route
below exists.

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

## Endpoints

All paths start with `/realms/{realm}`. An unknown or disabled realm answers 404.

| Path | Use |
|---|---|
| `/.well-known/openid-configuration`, `/keys` | Metadata and public keys, cached for five minutes |
| `/authorize` | Starts sign-in, with GET or POST |
| `/sign-in` | Receives the form of the hosted page |
| `/token` | Exchanges a code or a refresh token. Clients with a secret authenticate here |
| `/userinfo` | Subject, plus `preferred_username` with the `profile` scope |
| `/revoke` | Ends the client session of a token |
| `/forgot`, `/reset` | [Password reset by email](email-delivery.md), only where a sender is set. `/reset` also serves [moved accounts](first-login.md) |
| `/logout` | Ends the browser session and can return to the application |

- Only an exact registered client and callback ever receive a redirect.
- `prompt=none`, `prompt=login` and `max_age` are supported. Unknown
  parameters and scopes are ignored. State and nonce are optional, PKCE is not.
- Every form carries a proof bound to a cookie. A foreign `Origin` is refused.
- Pages run no scripts, load nothing and cannot be framed.
- Cookies are `HttpOnly`, `SameSite=Lax` and, over HTTPS, `Secure` with the
  `__Host-` prefix.
- Scripts from any origin may call the API endpoints, never the pages.
- A request body must arrive within 5 seconds and fit in 16 KiB.

## Clients with a secret

`authika-server provision secret demo web` prints a new random secret once and
stores only its digest. From then on this client must send it with every
token, refresh and revocation request, in the `Authorization: Basic` header or
as `client_secret` in the body. PKCE stays required.

Run the command again to rotate. The replaced secret works for five more
minutes. After a leak, run it twice. A client with a secret cannot become
public again. Browser and mobile applications cannot keep a secret, so leave
them without one.

## Sign-out

An application may send the browser to `/logout` with `id_token_hint`,
`client_id`, `post_logout_redirect_uri` and `state`. Register each return
address first with `authika-server provision logout demo web ADDRESS`.

- With an ID token of the person who is signed in, sign-out happens at once.
  Expired ID tokens count.
- Without one, or with the token of someone else, the page asks first.
- A wrong client, token or address gives an error page and ends nothing.

Applications are not told when a session ends elsewhere. They notice at the
next refresh or UserInfo request.

## Signing keys

Each realm directory holds `active.pem`, which signs, and optionally
`next.pem` and `previous.pem`, which are only published. Keys are PKCS#8 RSA.
To rotate, publish the new key as `next.pem`, restart and wait five minutes.
Then rename `active.pem` to `previous.pem` and `next.pem` to `active.pem` and
restart. Remove the previous key after ten minutes. The server refuses to
start when two realms share a key.

Files are a stand-in. A stolen key file lets its holder sign ID tokens, so a
managed signer stays a condition for production.

## Storage

| Table | Content | Protection |
|---|---|---|
| `user_passwords` | Current and up to three earlier verifiers | Argon2id |
| `browser_sessions` | One signed-in browser | Digest of the cookie secret |
| `session_grants` | Code, request binding and current access token of a client session | Digests |
| `refresh_tokens` | Current and spent refresh tokens | Digests |
| `client_secrets` | Current and replaced client secret | Digests |
| `client_logout_redirects` | Return addresses after sign-out | None needed |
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

## Known limits

- PKCE is required for every client, which some server-side libraries do not send.
- There is no second factor or self-registration. Recovery needs [email](email-delivery.md).
- Accounts can [move from Keycloak](first-login.md), which needs its own review.
- Passwords are not compared with a list of breached ones.
- There is no front-channel or back-channel logout.
- Accounts and applications can only be created with the command above. It has
  no audit trail.

## Verification

[`tests/sdk_sign_in.py`](sdk-contract.md) uses the six backend SDKs with this service.

`python3 -B tests/sign_in.py` starts PostgreSQL with verified TLS, the
application role and the real server. It covers the flow, forged and stale
forms, uniform failures and their timing, a password flood, token rules,
client secrets, sign-out, realm separation, slow bodies, key rotation, an
outage and the privacy of the log. Build the server first and
install the [pinned packages](../tests/sdk-requirements.txt).


Apply all migrations to a disposable PostgreSQL 17 on 127.0.0.1, set
`AUTHIKA_TEST_DATABASE_URL` and run
`cargo test --locked -p iam-core --lib postgres::sign_in:: -- --ignored`, then
the same for `postgres::client_access::`.
The tests cover the full flow, replay and races through two connections, realm
separation, uniform failures, budgets, account changes and expiry.
`bash tests/postgres/upgrade.sh` checks the migration and
`bash tests/postgres/privacy.sh` checks export, erasure and retention.
