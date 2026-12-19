# Node.js server demo (#155)

Use Node.js 22 or 24 and the [loopback issuer](../../docs/oidc-demo.md).
Requires only Node built-ins. This adapter accepts the two synthetic fixtures
on port 8081. Anyone on the host can obtain a demo identity. Keep it isolated.

```js
import { demoBackend } from "./sdk/node/index.mjs";

const client = demoBackend({
  issuer: "http://127.0.0.1:8081/east",
  audience: "east-web",
  timeoutMs: 2000,
});

// During authorization, save this function with one server-side transaction.
const complete = client.callback(expectedNonce);
// After state and PKCE checks, using the issuer's token response:
const identity = await complete(tokens.id_token);
const active = await client.userInfo(tokens.access_token);
if (identity.sub !== active.sub) throw new Error("identity mismatch");
```

Select the client from trusted configuration. Use a fresh unpredictable nonce
and bind state to the initiating browser. Consume the transaction atomically
before exchange, even on failure. The callback rejects reuse of that function
within one process. Reconstructing it with the same nonce loses replay protection.

The verifier uses Node crypto with RS256, the issuer's single RSA key, exact
issuer, audience, fixture subject, nonce and a maximum 120-second lifetime.
Share a client per realm. Key lookups coalesce, cache for 60 seconds and wait
at least five seconds between starts. Unknown keys during cooldown fail closed.
Use separate clients across realms. Checking a signed ID token cannot establish
session liveness. Only the opaque access token goes to the fixed UserInfo route.
Never accept ID tokens for API authorization or log credentials. Requests deny
redirects, cap response bytes and use a per-request timeout without retries.

Run `node --test sdk/node/index.test.mjs` for generated-key and transport
tests. The live harness runs `node sdk/node/live.mjs` with a synthetic
exchange on standard input, including issuer, audience, nonce, id_token and
access_token. It checks the signed response, UserInfo and callback replay.

The demo provides no Admin API. Service authorization, durable transaction
storage, TLS discovery, production JOSE library selection, key lifecycle and
human security review remain prerequisites for broader use.
