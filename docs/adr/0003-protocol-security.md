# ADR 0003 — Authorization code and PKCE (#56)

Status accepted. Scope is the [loopback exercise](../oidc-demo.md).
The health server exposes no login. Neither the database adapter nor the
example authenticates a real person.

## Decision and alternatives

Use hosted login and the system browser on native clients. Require an exact
registered redirect, a one-use code and S256. Plain PKCE exposes the verifier
in the authorization request. Implicit flow exposes tokens at the redirect,
and a password grant would hand credentials to the client. Exclude all three.
Clients bind issuer, state, nonce and verifier to one interaction, then check
the signature, algorithm, issuer, audience, expiry and nonce before using an
ID token. An ID token cannot authorize API access.

The exercise rotates opaque refresh tokens under a realm-local lock. Replaying
a redeemed code or spent refresh token revokes the associated session.
Disabling either synthetic principal purges all grants in that fixture.
Offline ID tokens can remain valid until expiry. Production needs per-principal
indexes, atomic shared grant storage and lifecycle checks coordinated with
[realm and identity storage](https://github.com/authika-io/authika/pull/309). Require fresh assurance
bound to the operation for step-up. Apply the same rules to migration brokers.

## Library assessment

| Component in the locked example | Accepted use | Limits and review work |
|---|---|---|
| oxide-auth 0.6.1 | Check S256 using the library's required PKCE extension. | The application still handles request validation, single use and replay revocation. RustSec flagged transitive chrono 0.4.46 as unmaintained under [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html). Recheck maintenance and upgrade or replace the dependency before broadening use. |
| jsonwebtoken 12.0.0 with aws-lc-rs 1.20.0 | Sign RS256 claims and derive public JWKs. A separate PyJWT client verifies the signature and claims. | Signing alone cannot establish protocol conformance. Review algorithm pinning, issuer-scoped key caching and key rollover with [ADR 0004](0004-keys-and-extensions.md). |
| OpenSSL CLI | Generate a fresh RSA key per demo realm. | The executable comes from PATH outside Cargo's lockfile. Use only a trusted local installation. Production requires a managed signing boundary. |

Run `cargo tree --locked -i chrono` and `cargo audit --file Cargo.lock` to
recheck exposure. Run `cargo test --locked --example oidc` and the
[client exercise](../../tests/oidc.py) for the [negative test matrix](../security/threat-model.md).
These tests do not certify OIDC compliance. Record new dependency findings
and the reviewer's disposition here when the library choices change.

## Review record

| Date | Reviewer | Decision | Reviewed text |
|---|---|---|---|
| 2026-12-27 | Project owner, GitHub `walidjlidi` | Accepted, no objections recorded | Commit [ce0ea14](https://github.com/authika-io/authika/commit/ce0ea14) |

This is a maintainer decision, not an independent security review. Changing it
needs a new review entry or a superseding record.
