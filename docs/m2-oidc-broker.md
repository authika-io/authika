# OIDC broker callback rehearsal

Run the [offline example](../apps/server/examples/broker.rs) from the repository
root with OpenSSL on PATH. It creates a temporary signing key in memory, links
one synthetic subject after a simulated local MFA step, then signs in again
through the [identity broker](m2-broker.md). All four profiles use generated
tokens. No provider registration, credentials or network access are needed.

```sh
cargo run --locked -p authika-server --example broker
cargo test --locked -p authika-server --example broker
```

## Trust boundaries

The trusted flow selects the realm, provider registration, audience, issuer,
public key and key ID. The discovery document must advertise RS256 and match
all four pinned URLs exactly. No component fetches metadata, follows redirects
or uses an address or key supplied in a JWT header. The generic profile (#132)
accepts a single DNS label under `.example.invalid`.

| Profile | Additional constraints in this exercise |
| --- | --- |
| Google (#129) | Exact HTTPS issuer and Google endpoint pins. Refused consent ends the attempt without linking. |
| Microsoft Entra ID (#130) | A single tenant UUID selects the v2 issuer and endpoints. The signed tenant claim must match. |
| Okta (#131) | A configured organization and authorization server determine the issuer and endpoints. |

The browser interaction has independent random state and nonce values.
The callback must match the pending state, interaction, client, realm,
provider and issuer before consuming the simulated token response. The
broker consumes each attempt once, even on denial or exchange failure.

The verifier uses `jsonwebtoken` with RS256 and the registered key. It
requires the expected key ID and JWT type, a single audience, the correct
issuer and nonce, a valid lifetime of at most an hour and a matching
authorized party when present. Only one known synthetic subject has a
realm-local contact mapping. Linking requires a verified contact and
a separate local MFA proof. Logs expose neither token nor claims.

Tests cover altered metadata, private network destinations, issuer mix-up,
wrong signature or key ID, untrusted key URL, wrong audience or nonce,
invalid time bounds, mismatched tenant, denied consent, outage, missing
local proof, wrong realm, replay and two competing callbacks.

## Limits

These are offline policy and signature tests. Provider compatibility and live
OAuth exchanges remain unverified. The fixture uses UUID audiences, a strict
header shape and a synthetic verified-email claim. Real providers can use
different client IDs, claims and headers. Before live use, require human
security review, provider-specific contract tests, protected state storage,
authorized contact resolution, code exchange with PKCE, key rotation and
persistent single-use enforcement. Any future fetcher must validate TLS,
restrict egress and resolved addresses, reject redirects and bound responses.
