# Synthetic identity broker

The in-memory broker exercises #128, #134 and the first-login flow in #135. It accepts a provider chosen by the trusted [flow policy](authentication-sdk-contracts.md). It neither contacts external services nor starts sessions.

## Trusted inputs

Provision one authoritative broker per realm and immutable provider. Validate the provider, realm, audience and opaque secret reference before use. The synthetic issuer is derived from a canonical slug under `.example.invalid`. For offline protocol fixtures, `Metadata::pinned` takes an exact HTTPS issuer from trusted configuration. It accepts lowercase ASCII DNS names and optional unreserved path segments. It performs no discovery or outbound request. An accepted identifier never authorizes a network connection. The adapter must resolve its secret using the matching realm and provider. No secret bytes or callback data belong in logs. The adapter verifies the response signature, lifetime, state and upstream grant before returning typed evidence. The broker checks the exact issuer, audience, challenge, realm, client and interaction.

Protect mutations with a single writer. A callback consumes its challenge even on failure. Up to 256 interactions may be pending for five minutes. Recheck the provider and realm on callback. The directory must use authoritative account status and canonical contact references.

## First login and linking

* An existing provider subject resolves only to the linked active local account. A provider email alone never selects a local account.
* Unknown subjects require registration permission, verified contact and a successful collision check. Missing profile fields require collection before registration. Both outcomes retain the verified subject and contact on the server pending explicit registration.
* An explicit link requires policy permission, verified provider evidence and a fresh local MFA step bound to the same account, session, revision, client and interaction. One account may link one subject per provider. A conflict or dependency outage denies the operation.

## Completing first login

After `Broker::finish` returns `RegistrationRequired` or `ProfileRequired`, the trusted flow service collects consent. For an incomplete profile this exercise requires a display label of 1–128 bytes without surrounding whitespace or control characters. Submit only the choice and optional label through a protected interaction. Keep the nonce and callback binding in the trusted service. Never accept a replacement contact, subject or local account from the form.

Call `Broker::register` with that binding, refreshed realm and provider status, and the current monotonic time. The deadline stays five minutes from the original start. Pending registrations share the 256 interaction limit. A decline, error, expiry or success consumes the continuation. Restart login after failure. The broker rechecks the subject and contact for collisions before proposing a fresh account ID. The trusted `RegistrationDirectory::create` implementation must check current registration policy, validate the full local profile and enforce account and contact uniqueness at write time. It must leave the directory unchanged on failure. Only a successful creation links the account. The caller must still run remaining authentication steps before issuing a session.

Serialize the broker and synthetic directory together. Two independent logins for the same subject cannot both register it under this single writer. A persistent implementation must commit registration and the provider link in one transaction to handle crashes. Review that transaction and authentication boundaries before runtime use.

Run `cargo test --locked -p iam-core broker::` for malformed metadata, provider failure, tenant mismatch, stale or absent proof, conflict, profile requirements, replay, competing links, competing registrations and writer outages. The tests use synthetic adapters. A reviewed protocol verifier, atomic persistent uniqueness constraints, audit, account provisioning and runtime flow integration are required before live use.
