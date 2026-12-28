# API specifications and SDK contract (#156, #157, #158, #457, #458)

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
applies to `nbf` when it is present. Ignore unknown claims. Never select an issuer or key source from a token.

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
needs the programs of `tests/sign_in.py`. Add names such as `go rust` to check
only some SDKs.

`tests/sdk_contract_live.py DIRECTORY` runs local SDK checkouts against a
rotating issuer and the administration example, and compares their generated
files. `tests/build-sdks.sh` prepares them. The SDK workflow runs this check
against the commits in `tests/sdk.lock`. The Rust pin also
serves the [plugin SDK compatibility test](plugin-runtime.md).
