# Python backend SDK for the synthetic issuer (#153)

This source-only example uses the existing demo environment with Python 3.10+
and PyJWT[crypto] (tested with 2.13.0). Run from the repository root with
`python3 -B sdk/python/test_authika.py`. Use the live runner only with the
[synthetic issuer](../../docs/oidc-demo.md). Never use real credentials.

## Callback contract

Before redirecting the browser, generate a fresh random nonce and bind a
single `Login` object to the server-side transaction. Supply trusted realm
configuration and the matching public JWKS obtained directly from the
configured issuer's `/keys` endpoint. Do not select keys or servers from
incoming tokens. Validate state, callback issuer and PKCE before passing the
exchange result to the same object. With this directory on the import path:

```python
from authika import Login

login = Login("http://127.0.0.1:8081/east", "east-web", trusted_jwks, nonce)
# Retain this instance across the redirect. In an asynchronous callback:
subject = await login.verify_async(id_token, access_token)
```

For synchronous code call `login.verify(id_token, access_token)` instead.
One attempt consumes the object even on failure. Reject unknown, expired and
repeated callbacks. Never recreate the object from a replayed request.
The lock serializes consumption within one process. Multi-process deployments
would require an atomic shared transaction store and expiry policy.

Only the two fixed loopback demo issuers and their assigned web clients are
accepted. The ID token must match the synthetic RS256 profile, exact issuer,
single audience, nonce and time constraints. Only after verification will the
client send the opaque access token to the same realm's UserInfo route and
require a matching subject. No redirects, retries or caller-provided paths.
This corroborates identity for the demo. It cannot bind an access token to a
particular login for the same subject or authorize access to an arbitrary API.

Handle `VerificationError` by denying login and `Unavailable` by failing closed
and starting a new transaction if needed. The timeout bounds individual socket
operations in seconds (default 3, maximum 10). Cancellation of the async
wrapper cannot stop an already running worker. Limit concurrent work externally.
Never log inputs, exception chains or tracebacks containing local variables.

## Evidence and limits

Tests use ephemeral RSA keys and simulated HTTP responses for rejection of
incorrect signatures, issuers, audiences, nonce and expiry, replay races,
timeout, redirects, authorization failures and redacted public errors.
`python3 -B sdk/python/live.py` reads one harness-generated JSON object from
stdin containing `issuer`, `audience`, `jwks`, `nonce`, `id_token` and
`access_token`. It checks actual UserInfo and rejects a second use.
The harness supplies trusted transaction inputs for testing only.

Production use requires human security review, protected transport, key
rotation, dependency review and durable transaction management.
