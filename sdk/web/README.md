# Authika loopback browser client

This ES module exercises [the synthetic demo](../../docs/oidc-demo.md).
Use a modern browser with Web Crypto, a single tab and the exact callback
`http://127.0.0.1:9000/callback`. Choose east or west from trusted app
configuration. Never choose the realm from the callback. Starting a new
transaction replaces the prior one for the same realm in that tab.

Supply two trusted adapters when constructing the client on both pages.

- `exchange(endpoint, form)` returns token response JSON after a successful
  form POST. The demo has no browser CORS grant. Use a same-origin backend
  adapter pinned to the chosen realm's loopback token endpoint. Reject
  redirects, errors and arbitrary destination URLs. Never log the form.
- `verifyIdToken(token, expected)` must verify the RS256 signature against
  trusted issuer keys with a reviewed library, validate issuer, audience,
  nonce and time constraints, and return verified claims. Throw on failure.
  Decoding a JWT alone is unsafe. The SDK requires this adapter and repeats
  the claim checks for the demo's single-audience profile.

```js
import { demoClient } from "./index.mjs";

// exchange and verifyIdToken are supplied by the host application.
const client = demoClient({ realm: "east", exchange, verifyIdToken });
if (location.pathname === "/callback") {
  const href = location.href;
  history.replaceState(null, "", "/callback");
  const session = await client.callback(href);
  // Keep the access token in memory. Avoid third-party scripts on this page.
} else {
  location.assign(await client.authorize());
}
```

The callback consumes matching state before exchange. Restart login after
failure. The 60-second transaction uses session storage. Cross-tab clones
can copy state, so server-side code consumption remains essential.
No refresh or logout manager is included. This module requires security
review and is limited to fictional users.

Run `node --test sdk/web/index.test.mjs` with Node 24 from the repository root.
Tests use simulated adapter results and independently reconstruct the S256
challenge. They do not verify real signatures or contact a provider.

For a live integration test, start the Rust demo with
`cargo run --locked --example oidc`. With Python 3 and PyJWT[crypto] available,
run `node sdk/web/live.mjs` in another terminal. It exercises both issuers,
verifies ID tokens with PyJWT, rejects replay and checks logout. The test
adapters run under Node. Browser storage and CORS still require browser testing.
