# API specifications and SDK contract (#156, #157, #158, #457, #458, #459, #460)

Refs #7. The specifications cover the synthetic loopback services only. The
sign-in rules also apply to the [sign-in service](sign-in-service.md). No API
here is stable, and human security review is required before production use.

## Specifications

`api/oidc-demo` and `api/admin-demo` hold one OpenAPI 3.1 file per version.
`api/versions.json` records the SHA-256 of each. A published file never
changes. To change an API:

1. Copy the latest file to the next version and edit `info.version`.
2. Record its digest in `api/versions.json`.
3. Run `python3 tools/api/contract.py generate` and copy the files below
   `api/generated` into the SDK repositories.
4. Run the checks below. Follow the [deprecation policy](api-deprecation.md)
   for anything stable.

`python3 tools/api/contract.py check` compares consecutive versions. An
incompatible change needs a new major version, or a new minor version before
1.0.0. Requests may only accept more and responses may only promise more:

| Reported as breaking | Allowed |
| --- | --- |
| Removed path, method, field, status or operation | New path, optional field or status |
| New required input, narrower range or fewer values | Wider range or more accepted values |
| Response field no longer guaranteed, or new values in it | New response field |
| Changed server, authentication, error meaning or retry safety | Changed description |

Unknown schema keywords fail the check instead of passing unnoticed. The
check cannot see behavior that a specification does not describe.

Generation needs only Python's standard library and gives the same bytes each
time. It covers the shared constants of the admin clients: endpoint, formats,
page limit, retryable operations and error codes. The clients themselves are
written by hand and reviewed in their repositories.

## Sign-in rules

The backend SDKs for Node.js, Python, Go, PHP, Java and Rust give the same answer
to the same input. The rules follow OpenID Connect Core and RFC 7517, but accept
only what Authika itself sends. `tests/sdk_cases.json` holds them as shared
cases. A new rule needs a case there and a change in every SDK.

**Configuration.** One client serves one issuer and one audience. The issuer is
HTTPS, or HTTP on `127.0.0.1` or `[::1]`, without user, query, dot segment or
trailing slash. A separate demo constructor accepts only the two synthetic
issuers on port 8081.

**Discovery.** `/.well-known/openid-configuration` below the issuer must return
200 with exactly the configured `issuer`. `jwks_uri` and `userinfo_endpoint` must
lie below the issuer. A valid document is kept for the life of the client, so
restart applications when endpoints move. A failure means `unavailable`, and the
next attempt waits five seconds.

**Signing keys.**

- Accept up to three RSA keys with distinct key IDs, because the sign-in service
  publishes the previous, active and next key. The modulus has 2048 to 4096 bits
  and the exponent is 65537. `alg`, `use` and `key_ops` may be absent, but must
  allow RS256 verification when present. Ignore other fields.
- Reject the whole set when any key breaks a rule or has private members.
- Keep keys for 60 seconds. Start lookups at most every five seconds, also for
  unknown key IDs, and share one lookup between concurrent callers. PHP shares it
  only as far as its cache store allows.
- HTTP 200 is an answer and replaces the keys, so an empty, malformed or too large
  set fails closed. Everything else is an outage and leaves unexpired keys usable.

**ID token.** At most 8192 characters. The header holds exactly `alg` RS256, `typ`
JWT and a known `kid`. Issuer and nonce match exactly. The audience is the client
alone, as text or as a list with one entry. The subject is text of 1 to 256
characters. The token is valid for at most 300 seconds, has not expired and was
issued at most 60 seconds in the future, because clocks differ. The same limit
applies to `nbf` when it is present. Ignore unknown claims. Never select an issuer or
key source from a token.

**Session.** Send the access token to UserInfo only after the ID token passed. The
subject must be the same. Ignore other fields. HTTP 401 and 403, and a 200 without
that subject, mean `denied`. Everything else means `unavailable`.

**Result.** A sign-in returns issuer and subject. The two failures are `denied`
and `unavailable`, without tokens or answers in the message. One callback allows
one attempt.

**Requests.** One limit of at most ten seconds covers a whole request. There are no
redirects, proxies or retries. Answers are at most 16 KiB.

An emergency revocation can take up to 60 seconds to reach a verifier that
sees no unknown key. Restart verifiers when that is too long.

## Whole sign-ins

Every backend SDK can also handle the redirect, the code exchange, refresh and
sign-out. `tests/sdk_flow.py` checks these rules.

**Configuration.** The redirect URI is HTTPS, or HTTP on `127.0.0.1` or `[::1]`,
without user or fragment. The scope starts with `openid`. A client secret travels
only in the HTTP Basic header, behind the form-encoded client ID. Without one, `client_id`
is in the form.

**Endpoints.** They come from the same discovery document and must lie below the
issuer. A missing or foreign one means `unavailable` when it is needed.

**Start.** Create a handle, state, nonce and PKCE verifier with 32 random bytes each.
Store the last three under the handle for ten minutes and return the authorization
address with an S256 challenge. The application ties the handle to the browser.

**Store.** `take` returns and removes an entry in one atomic step. The store in memory
holds 10000 entries and drops the oldest. PHP uses its session instead.

**Finish.** Take the entry before any other check, so that every callback works at most
once, also after a failure. `state`, `iss` and `code` must occur exactly once.
Compare `state` in constant time and `iss` exactly. An `error` parameter means
`denied`. Then exchange the code and apply all sign-in rules above.

**Token answers.** They need the type `Bearer` and opaque access and refresh tokens.
HTTP 400 and 401 mean `denied`, everything except 200 means `unavailable`. Send each
exchange, refresh and revocation once, because a lost answer may have used up
the code or token.

**Refresh.** Simultaneous callers share one request. Any failure ends the local
session, also when the issuer returns the same refresh token. Ignore a new ID token.

**Sign-out.** End local access first, wait for a running refresh and then revoke
the current refresh token. A second call does nothing. A separate address ends the
browser session at the issuer.

**Saved sessions.** They hold tokens in plain form, so the application protects
them. Only one holder may refresh at a time.

## Web frameworks

The SDKs contain optional integrations for Express, Fastify, FastAPI, Django, `net/http`,
Laravel and axum. The packages work without these frameworks. `tests/sdk_web.py` signs in at
the example server of each one.

**Routes.** GET on the login path starts a sign-in, GET on the path of the redirect URI
finishes it and POST on the logout path ends the session. Other methods get 405. Every
answer forbids caching.

**Guard.** A page request without a session goes to the login path. Every other one gets 401.
A refused sign-in is 403 and an unavailable issuer 503.

**Sessions.** Tokens stay on the server and the browser holds only a random ID. Every
sign-in creates a new ID, and a refused callback changes nothing. A session lasts one
hour by default and is not extended. A sign-out first ends it here, then at the issuer.

**Cookies.** They are `HttpOnly`, `SameSite=Lax` and without a domain. With an HTTPS redirect
URI they are also `Secure` and have the prefix `__Host-`. A session cookie that occurs
twice does not count. Django and Laravel use their own server-side sessions with their
own cookie settings and form protection, and refuse sessions stored in cookies.

**Redirects.** After a sign-in and a sign-out they lead to one configured path of the
application, never to an address from the request.

## Machine clients

Every backend SDK can get tokens for a service and inspect tokens for an API. Only
the synthetic issuer offers both today. `tests/sdk_machine.py` checks these rules.

**Credentials.** The audience of the client is its own client ID. The secret travels
only in the HTTP Basic header, to an endpoint below the issuer.

**Service tokens.** Request the configured scopes with `client_credentials`. The answer
needs the type `Bearer`, an opaque token and a whole number of seconds in `expires_in`.
When it names scopes, they must include all requested ones. Renew 30 seconds before
the token expires, or after half of a shorter life. Simultaneous callers share one
request.

**Failures.** After a failure wait five seconds before the next request. An outage leaves
an unexpired token usable. HTTP 400, 401 and unusable answers mean `denied` and
discard it.

**Inspection.** An answer with `active: false` has no other data. An active token
needs a client ID, and its scopes may be absent. A malformed token is inactive
without a request. Everything else, including refused credentials of the API, means
`unavailable`, because the state of the token is unknown. Never cache a result.

**Requests to an API.** The `Authorization` header holds exactly one bearer token. A
missing, malformed or inactive token and a missing scope mean `denied`.

## Admin clients

- One client holds one realm and one realm credential. It refuses credentials
  of other realms and of the platform operator before sending anything. The
  server still authorizes each request.
- `list` returns users or clients in ID order. Pass `next` as `cursor` until
  it is null. Clients reject pages that do not advance.
- Try reads and listings at most three times, only after `unavailable`. Send
  writes once, because a lost response leaves the outcome unknown.
- The time limit is at most ten seconds for each whole request. The wait before
  the second attempt is at most one second and doubles before the third.
- Report a stable error code without the request, response or credential.

## Features of the backend SDKs

All six check sign-ins and sessions, handle whole sign-ins, get and inspect machine tokens
and manage users and clients with typed records. All have pinned keys, a time limit
for the whole request, a configurable admin retry delay and a public contract
version. They differ only here:

| | Node | Python | Go | PHP | Java | Rust |
|---|---|---|---|---|---|---|
| Without blocking | yes | asyncio | goroutines | no | virtual threads | Tokio |
| Caller can stop waiting | `AbortSignal`, for checks and administration | asyncio | context | no | no | drop the future |
| Web frameworks | Express, Fastify | FastAPI, Django | `net/http` | Symfony, Laravel | Spring Boot | axum |

PHP handles one request per process, so the first two rows do not apply. Nobody has asked
for cancellation in Java yet. The Symfony bundle and the Spring Boot starter configure
the client and leave the routes to the application.

## Checks

The offline checks need Python 3.12. The live checks start their own servers
on ports 8081 and 8082 and need the verifier from
[the integration guide](sdk-integration.md).

```sh
python3 tests/api_contract.py
cargo build --locked --example oidc --example admin
python -B tests/admin_api.py
```

`tests/sdk_cases.py DIRECTORY` runs the shared cases against a fake issuer.
`tests/sdk_sign_in.py DIRECTORY` uses every SDK with the real sign-in service: both
realms, foreign tokens, a rotation with three keys, sign-out and an outage. It
needs the programs of `tests/sign_in.py`. `tests/sdk_flow.py DIRECTORY` lets every
SDK handle whole sign-ins at the synthetic issuer and at the sign-in service.
`tests/sdk_machine.py DIRECTORY` runs the machine clients, and with `--expiry` also
waits two minutes for a token to expire. `tests/sdk_web.py DIRECTORY` uses the example
servers of the web frameworks on port 9000 and takes their names instead. Add names such as `go rust` to check
only some SDKs.

`tests/sdk_contract_live.py DIRECTORY` runs local SDK checkouts against a
rotating issuer and the administration example, and compares their generated
files. `tests/build-sdks.sh` prepares them. The SDK workflow runs this check
against the commits in `tests/sdk.lock`. The Rust pin also
serves the [plugin SDK compatibility test](plugin-runtime.md).
