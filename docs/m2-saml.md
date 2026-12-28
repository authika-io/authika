# SAML identity provider checks (#133)

[`Registration`](../crates/iam-core/src/federation/saml.rs) connects a SAML 2.0
provider to the existing [identity broker](m2-broker.md).
[`Verifier`](../crates/iam-core/src/federation/saml/verifier.rs) verifies the XML
signature with pinned certificates and hands typed fields to those checks. **No
HTTP route uses either yet, and neither has had an independent security review.**

## Checks

| Topic | Requirement |
| --- | --- |
| Signature | A pinned key, RSA or ECDSA with SHA-256, and a signature that covers the only assertion in the document |
| Issuer | The assertion, and the response when it names one, match the pinned issuer |
| Audience | The entity ID `urn:uuid:<audience>` is listed |
| Destination | The response destination and the signed recipient both equal the configured callback URL |
| Request | Both `InResponseTo` values match the pending broker interaction, so unsolicited responses fail |
| Time | Valid now with 60 seconds of clock skew, expiring at most ten minutes ahead |
| Subject | A persistent name ID with a bearer confirmation |
| Replay | The broker consumes each interaction once, and an accepted assertion ID is refused until it expires |

Linking and first login keep the broker's rules. SAML has no verified-email
claim, so a trusted local lookup decides whether the contact is verified. A
failure or outage consumes the interaction and the person must start again.
Errors never include response content.

`authenticated_at` may be old when the provider reuses its own session. It is
no proof of fresh authentication or of MFA.

## Signature library

`samael-crypto` parses, canonicalizes and verifies the XML, and `samael-schema`
reads the fields. Both are pinned to 0.1.0, MIT licensed and forbid unsafe Rust.
They add four packages to the lock file and no native code. They also bring about
25 packages into the server binary that only tests used before, mostly the
RustCrypto RSA, elliptic curve and X.509 crates. Compared options:

| Library | Why not |
| --- | --- |
| `bergshamra-dsig` | About 45 new packages, including prereleases, and a wider feature set to restrict |
| `saml-rs` | MPL-2.0, which the dependency policy does not allow at runtime |
| `xmlsec` | Wraps the C libraries xmlsec1 and libxml2 |

**Accepted risk:** the `samael` project dates from 2020, but these two crates are
a Rust rewrite published on 21 December 2026. No independent audit of them was
found. Review them before exposing SAML to users, and watch their advisories.

The verifier accepts only:

- RSA of at least 2048 bits or ECDSA P-256, with SHA-256 and exclusive
  canonicalization without comments
- One reference per signature, to the element that contains the signature, with
  the enveloped and canonicalization transforms and nothing else
- One pinned certificate for every signature in the document. Certificates in
  the document are ignored
- One assertion, with one bearer confirmation, audience restriction and
  authentication statement

DTDs, duplicate IDs, encrypted assertions, unknown conditions and foreign name
qualifiers are refused. Fields of the assertion come from the verified bytes. If
only the assertion is signed, the response attributes are unsigned and serve
only to reject.

Pinned certificates are not checked for expiry, chain or revocation. Remove a
certificate from the configuration to stop trusting it. `SessionNotOnOrAfter`,
the confirmation's `Address` and `ProxyRestriction` are not enforced.

`decode_response` and `encode_request` handle the form fields of the HTTP-POST
binding. Requests are unsigned, so register the callback URL with the provider.

Single logout, encrypted assertions, metadata download, provider-initiated
login, signed requests and artifact binding are not supported.

## Tests

Run `cargo test --locked -p iam-core --lib federation::saml`. The policy tests
cover linking through the broker, 33 altered results, clock limits, replay,
foreign realms and providers, malformed input, outages and competing posts.

The verifier tests read responses signed by xmlsec1 and by pysaml2, which share
no code with the library. They cover both signature positions, ECDSA, altered
content and digests, wrong, short and embedded keys, weaker algorithms and
transforms, signature wrapping, comment injection, DTDs and encrypted
assertions. No commercial identity provider has been tested.

[`tests/saml/fixtures.sh`](../tests/saml/fixtures.sh) recreates the fixtures with
new keys and discards the private keys.
