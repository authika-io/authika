# Synthetic OIDC exercise (#6)

Run `cargo run --locked --example oidc` with OpenSSL on PATH and CMake
available for the AWS-LC build. In another terminal with PyJWT[crypto] available,
run `python3 tests/oidc.py` without optimization. Requires free loopback port
8081. The test intercepts the callback before making any request to port 9000.

Each of /east and /west has a distinct in-memory signing key, public web client
(east-web or west-web), public [native client](#native-clients-260-263), simulated user (east-alice or west-alice) and session
store. Discover at http://127.0.0.1:8081/east/.well-known/openid-configuration.
The web client registers only http://127.0.0.1:9000/callback. Use openid, state, nonce and S256.
The client must check state, issuer, signature, audience, expiry and nonce.
Use the opaque bearer at /east/userinfo and POST /east/logout. Logout revokes
the session, including refresh. Offline ID tokens remain valid until expiry.

The example automatically selects a fictional user. Anyone with local access
can obtain a demo identity. Never proxy this HTTP endpoint or attach real data.
All state disappears on restart. A failed verifier consumes its code. Concurrent
refresh retries revoke the family. Session limits are 10 minutes idle, 30 minutes
absolute and 100 rotations. Bounded stores can deny service when full.

Review oxide-auth S256 verification, jsonwebtoken RS256 with AWS-LC,
realm selection and token lifetimes before merge. This tests a subset of
OIDC. Persistent user and client administration, interactive authentication,
consent, operational key rotation, abuse controls and conformance remain open.

## Public client PKCE checks (#92)

Generate a fresh verifier for every authorization and send its S256
challenge without padding. Never place the verifier in the authorization
URL. The issuer consumes the code on a parsed exchange with a missing,
wrong or malformed verifier. A duplicate form field fails parsing before
code lookup. Replay after successful exchange revokes that session. Start
a new authorization after an uncertain exchange.

Run `python3 tests/oidc.py` against the synthetic issuer to check both
realms, including missing and duplicate fields, method downgrade, invalid
challenge lengths, wrong proofs and replay. The existing concurrent exchange
test requires exactly one successful redemption. The issuer does not keep
a global database of past verifiers. Clients must generate fresh values.

## Local account lifecycle

For trusted local use, start `cargo run --locked --example oidc -- --console`.
Type one command per line in the server terminal. For example, try
`disable east east-alice`, then `enable east east-alice`. Substitute
`east-web` to change the client, or use `disable west west-web` to
exercise the other realm. Keep standard input under operator control.
The HTTP API has no administrative endpoints.

Each fixture contains one user, one public web client and one public native
client. Disabling the user immediately clears that realm's pending codes and
sessions under the same lock used for exchange. Disabling a client clears only
the grants of that client. Enabling one principal leaves any other disabled principal blocked.
After reactivation, start a new flow. Replaying a redeemed code also revokes
its session, even after refresh. A leaked code can therefore interrupt a
demo session. Never log codes or bearer credentials.

Run `cargo test --locked --example oidc` to check realm isolation, revocation
and expiration. The Python client additionally checks code replay after rotation.

## Revocation (#96)

POST form-encoded `client_id` and `token` to the discovered
`revocation_endpoint` (for example `/east/revoke`). The identifier selects
one of the realm's two registered public clients, while possession of the
token enables revocation. A client can revoke only its own grants. No client secret or
Authorization header is accepted. Keep credentials out of URLs and logs.

Revoking a current unexpired access token or a current or previously rotated
refresh token ends the entire grant. The latter covers a refresh that wins
a race with revocation. Type hints are ignored. Unknown, foreign and already
revoked tokens receive the same empty HTTP 200 response as a successful
revocation. Invalid form data and unsupported client authentication receive
generic HTTP 400 errors. Offline ID tokens remain valid through expiry.

Run `python3 tests/oidc.py` against the loopback example to check isolation,
malformed requests, concurrent repeats and revocation after rotation.
Require security review before extending this model beyond synthetic users.

## Exact callback checks (#84)

Each realm has one synthetic web client with the same fixed loopback
callback. Its native client has a different fixed callback, described below. The authorize and code exchange handlers compare the decoded
parameter byte for byte with that registration. They never normalize the
URI, follow the callback, accept a variable port or redirect to a supplied
return target. The successful redirect is built from the registered constant.

Run `python3 tests/oidc.py` against the example as above. The suite checks
both realms concurrently. Missing, duplicate, wildcard, altered, fragment,
query, alternate host, scheme and port cases at authorization must return
HTTP 400 with a generic error, no Location and no echoed inputs. Duplicate
form fields fail before code lookup. A parsed exchange with a missing or
wrong callback consumes the code, so retry requires a fresh authorization.

The separate [registration policy](identity-storage.md) describes the database
constraints. An exact match cannot prove that a registered site never forwards
a code to another destination. Review callback ownership and forwarding
behavior before approval. Production registration, including native app
callbacks, remains blocked on identity, authorization and protocol review.
This demo accepts one fixed custom scheme for its synthetic native clients
and no dynamic loopback ports.

## Native clients (#260, #263)

A phone app cannot receive a loopback web callback from the system browser.
Each realm therefore registers a second public client, `east-native` or
`west-native`, with the one callback `io.authika.demo:/callback`. This is the
private-use scheme form of RFC 8252 section 7.1, with a single slash. Neither
client can use the other's callback. All other rules are the same as for the
web client: S256, state, nonce, `iss` in the callback, one-use codes, rotating
refresh tokens and the same request limits, which both clients share.

- A code or refresh token works only with the client that received it. The
  other client's attempt fails and leaves the grant intact, except that a
  wrong client consumes an authorization code.
- To sign out, POST `client_id` and the current refresh token to `/revoke`.
  It ends the grant even when the access token has expired. The form of
  `/logout` that redirects is for the web client only.
- `disable east east-native` in the console ends only native grants.

Any app on a device can claim a custom scheme, so the scheme does not identify
the app. PKCE keeps an intercepted code useless without its verifier. Use an
authentication session that returns the callback to the app that started it.
Production registration should prefer claimed HTTPS links. This part has not
had a protocol review. It needs one before use beyond synthetic users.

## Refresh replay during concurrent requests (#95)

The protocol suite synchronizes two requests using one synthetic refresh
token in each realm. Exactly one rotates the credentials. The competing
reuse must return a generic invalid grant and invalidate both generations
while leaving an unrelated session usable. A client must serialize refresh
operations and require fresh sign-in after a lost response and replay.
Run `python3 tests/oidc.py` against the local demo or use the SDK integration
workflow. The exercise covers one issuer process. Persistent token families
and multi-replica serialization still require separate review.

## Realm discovery and availability (#90)

Use `disable east realm` in the optional local console to disable the whole
east fixture. Its endpoints, including discovery and public keys, return
an empty 404 for new requests. West stays available. A request already
admitted may finish. Disabling a realm clears outstanding grants under
the issuer lock. Use `enable east realm` to restore availability. This
does not restore grants or enable independently disabled principals.
By default the issuer advertises only the openid scope. The optional
machine clients add their own grant, scope and introspection metadata.

Use `target/debug/examples/oidc --port 0 --console` to let the OS choose
a free loopback port. The origin appears on standard error. You can also
specify a port before `--console` or `--service-file`. Port 9000 is reserved
for the callback. Without `--port`, existing SDK tests still use 8081.
Discovery URLs, authorization response issuer and signed ID token issuer
all use the actual listener address. No Host or forwarding header can
select an origin. Keep the listener local and never proxy it.

Run `python3 -B tests/oidc_discovery.py target/debug/examples/oidc` with
the same PyJWT environment. It starts and stops its own issuer on an
OS-assigned port, verifies signed tokens for both realms, and exercises
spoofed headers, invalid paths and realm disablement.

Run `cargo test --locked --example oidc` to check invalid realm paths,
concurrent requests, foreign host headers and revocation on disablement.
The trusted terminal controls synthetic fixtures only. Dynamic issuer
registration and administrative authorization remain outside the demo.

## Optional machine clients and introspection (#82, #97, #102)

On Unix, create a private directory with `mktemp -d` outside the checkout.
Start the synthetic issuer with `target/debug/examples/oidc --service-file
DIRECTORY/clients`, substituting that directory. The path must be new.
The issuer creates a mode 0600 file with four `client_id:secret` lines.
Read only the required line in a trusted local client and delete the file
after provisioning. Never log the lines or pass them on a command line.
Restarting invalidates all credentials and grants. Without this option,
discovery advertises only the public flow.

Use HTTP Basic with the matching line and form-encoded POST requests.

* `east-service` sends `grant_type=client_credentials&scope=demo.read` to
  `/east/token`. The opaque bearer expires after 120 seconds. It has no
  user identity, refresh token or access to UserInfo. At 128 outstanding
  service tokens the realm refuses issuance until expiry or revocation.
* Only `east-inspector` can submit `token` to `/east/introspect`. Active
  access tokens disclose only status, client ID and scope. Unknown, foreign,
  expired, revoked and refresh tokens return only `{"active":false}`.
* The service can submit `token` to `/east/revoke` for its own grants.
  The public client still uses its client ID without credentials. A request
  for another client's token has no effect. West uses separate credentials.

Run `python3 -B tests/oidc_services.py target/debug/examples/oidc` with
the same verifier environment and the issuer stopped. The suite starts its
own issuer. This fixture uses local HTTP, synthetic registrations and
in-memory state. Human review of client authentication, authorization,
secret delivery and persistence is required before runtime use.

## Session binding and logout (#95, #96, #98, #101)

UserInfo returns only the subject of a current, realm-local OpenID session.
Each access token belongs to one session. Rotation replaces the access
token and refresh token together. Reusing or revoking a spent refresh
token invalidates the entire family, including a concurrent successor.

For this demo, send a form-encoded POST to the realm's `/logout` with
the current bearer. An empty form returns 204. For a 303 redirect, include
both the registered `client_id` and `post_logout_redirect_uri` matching
`http://127.0.0.1:9000/callback` exactly. Invalid targets leave the
session intact. Only one concurrent logout can succeed. No credentials
appear in the redirect. This local extension does not implement full
OIDC RP-Initiated Logout or browser single sign-out.

## Local signing controls (#94, #99, #100)

Start the issuer with `--console` on a trusted terminal. Use `rotate east keys`
to install a new ephemeral RSA signer. The old public key remains in JWKS
for 180 seconds, covering the 120-second ID token lifetime and 60 seconds
of leeway. A second rotation during overlap fails. JWKS has a no-store
cache policy. Each verifier must select the correct issuer and key ID,
check RS256, audience, issuer, expiration and the original nonce.

For emergency invalidation, `revoke east keys` removes both keys and
invalidates that realm's pending codes and sessions. New authorizations
fail until `rotate east keys` succeeds. Verifiers that retained an old key
can still accept old tokens independently. Repeat with west to manage
that realm separately. No private-key persistence or external key service
is provided. Production custody and incident recovery require human review.

Run `python3 -B tests/oidc_signing.py target/debug/examples/oidc` with
the local port free. The suite also checks the disabled realm and
credential redaction. See [request limits](m1-limits.md) and the separate
[administration example](m1-admin.md).

## PostgreSQL code exchange exercise (#92)

The [disposable grant table](../examples/authentication/grants.sql) exercises
the single-use contract across independent database connections. The
protocol adapter must first reject duplicate inputs and require canonical
unpadded base64url. Pass the decoded 32 bytes and exact S256 method to
`S256::parse`. The repository checks the active session, user, client,
realm and registered callback before issuing a random one-time code.
Only the digest, challenge, binding, time and use flag enter storage.
Never log the code, nonce, verifier or bearer credentials.

A row lock serializes redemption. An invalid or missing proof consumes
the grant. A second redemption revokes the associated session. The
database clock sets the exclusive 60-second deadline. Check the session
again before issuing tokens. The caller must implement timely cleanup
and protect the transaction context from browser modification.

Run the realm persistence workflow for the concurrent PostgreSQL test.
The core suite checks the published RFC 7636 vector. The loopback HTTP
issuer continues to use oxide-auth and its in-memory store. A production
adapter joining the HTTP and database paths requires separate review.
