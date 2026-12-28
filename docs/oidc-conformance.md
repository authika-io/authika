# OpenID Connect conformance pre-check (#283)

**Authika is not certified and must not claim conformance.** No run of the
[OpenID Foundation suite](https://openid.net/certification/) has been made. The
suite needs a public HTTPS issuer, an interactive login page and registered
clients. The [synthetic issuer](oidc-demo.md) has none of these.

This pre-check runs the requirements that a loopback issuer can show. It fails
if an observed result differs from the table, including when a gap is closed.

```sh
cargo build --locked --example oidc
python3 -B tests/oidc_profile.py target/debug/examples/oidc
```

Install the [pinned client packages](../tests/sdk-requirements.txt) first.

| Check | Requirement | Source | Result |
|---|---|---|---|
| `discovery-members` | Required metadata is present | Discovery 3 | pass |
| `issuer-exact` | Metadata and token issuers match | Discovery 4.3 | pass |
| `issuer-https` | The issuer uses HTTPS | Discovery 3 | gap |
| `signing-key` | RS256 with a key ID found in the key set | Core 2, 10.1 | pass |
| `id-token-claims` | Required claims with a valid subject | Core 2 | pass |
| `nonce-returned` | The nonce is copied unchanged | Core 3.1.3.6 | pass |
| `token-no-store` | Token responses are not cached | Core 3.1.3.3 | pass |
| `userinfo-post` | UserInfo accepts GET and POST | Core 5.3.1 | pass |
| `bearer-challenge` | A missing token gets a Bearer challenge | RFC 6750 3 | pass |
| `code-single-use` | Code reuse fails and revokes the tokens | RFC 6749 4.1.2 | pass |
| `redirect-exact` | Unregistered redirects are not followed | Core 3.1.2.1 | pass |
| `invalid-client-code` | Unknown clients get status 400 or 401 | RFC 6749 5.2 | pass |
| `error-redirect` | Errors return to a valid redirect URI | RFC 6749 4.1.2.1 | gap |
| `nonce-optional` | The nonce is optional in the code flow | Core 3.1.2.1 | gap |
| `state-optional` | The state is optional | RFC 6749 4.1.1 | gap |
| `unknown-parameter-ignored` | Unknown parameters are ignored | RFC 6749 3.1 | gap |
| `unknown-scope-ignored` | Unknown scopes are ignored | Core 3.1.2.1 | gap |
| `prompt-none` | A silent request returns a code or an error | Core 3.1.2.1 | gap |
| `confidential-client` | The default mode offers client_secret_basic | Core 9 | gap |

## State of the sign-in service

The [sign-in service](sign-in-service.md) closes every gap of the example. Its
[end-to-end test](../tests/sign_in.py) checks each one except `issuer-https`,
which depends on the deployment. The test uses loopback HTTP.

One decision is open. The service requires PKCE from every client. If the
suite's basic plan sends no code challenge, its requests will be refused. Check
this in a first uncertified run. Allowing confidential clients without PKCE
would change [ADR 0003](adr/0003-protocol-security.md).

## Closing the gaps

The example rejects missing and unknown parameters on purpose, so mistakes in
the test clients surface early. A production issuer must decide each gap as a
protocol change with security review. Keep PKCE mandatory. Requiring state and
nonce from Authika's own SDKs remains possible at the client side.

## Before a certification run

1. Close the gaps above in the production issuer, not only in this example.
2. Deploy a dedicated HTTPS issuer with synthetic users and two static clients.
3. Record the suite version, plan, candidate commit and image digest.
4. Run the Basic OP and Config OP plans. Archive the results privately.
5. Fix failures and rerun the full plan. Explain each warning and exclusion.
6. Attach the outcome to the OIDC gate of the [release record](security/release-review.md).
