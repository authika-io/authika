# Synthetic identity broker

The in-memory broker exercises #128, #134 and the first-login decisions in #135. It accepts a provider chosen by the trusted [flow policy](authentication-sdk-contracts.md). It neither contacts external services nor starts sessions.

## Trusted inputs

Provision one authoritative broker per realm and immutable provider. Validate the provider, realm, audience and opaque secret reference before use. The synthetic issuer is derived from a canonical slug under `.example.invalid`. The adapter must resolve its secret using the matching realm and provider. No secret bytes or callback data belong in logs. The adapter verifies the response signature, lifetime, state and upstream grant before returning typed evidence. The broker checks the exact issuer, audience, challenge, realm, client and interaction.

Protect mutations with a single writer. A callback consumes its challenge even on failure. Up to 256 interactions may be pending for five minutes. Recheck the provider and realm on callback. The directory must use authoritative account status and canonical contact references.

## First login and linking

* An existing provider subject resolves only to the linked active local account. A provider email alone never selects a local account.
* Unknown subjects require registration permission, verified contact and a successful collision check. Missing profile fields require collection before registration. Both outcomes hand off to the local registration service without creating a session or silently binding a user.
* An explicit link requires policy permission, verified provider evidence and a fresh local MFA step bound to the same account, session, revision, client and interaction. One account may link one subject per provider. A conflict or dependency outage denies the operation.

Run `cargo test --locked -p iam-core broker::` for malformed metadata, provider failure, tenant mismatch, stale or absent proof, conflict, profile requirements, replay and competing links. The tests use synthetic adapters. A reviewed protocol verifier, atomic persistent uniqueness constraints, audit, account provisioning and runtime flow integration are required before live use.
