# SAML identity provider checks (#133)

[`Registration`](../crates/iam-core/src/federation/saml.rs) connects a SAML 2.0
provider to the existing [identity broker](m2-broker.md). It checks a response
that a separate library has already parsed and verified. **No such library is
selected yet, so no XML signature has been verified and the provider cannot be
used.** The tests supply synthetic typed results in its place.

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

## Choosing the library

The `SignatureLibrary` comment lists what the implementation must refuse,
including DTDs, duplicate IDs, encrypted assertions and keys supplied in the
document. It must return fields from the verified bytes, which prevents
signature wrapping. Review maintenance, advisories, native code and licenses
before adding the dependency. Then add signed fixtures for wrapping, altered
digests, a wrong key, comment injection and canonicalization.

Single logout, encrypted assertions, metadata download, provider-initiated
login and artifact binding are not supported.

Run `cargo test --locked -p iam-core --lib federation::saml`. The tests cover
linking through the broker, 33 altered results, clock limits, replay, foreign
realms and providers, malformed input, outages and competing posts.
