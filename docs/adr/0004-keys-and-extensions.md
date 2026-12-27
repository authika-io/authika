# ADR 0004 • Signing authority and untrusted extensions (accepted)

Browser → realm-bound issuer → policy and session store → signer. The signer
accepts only validated claims from core. Production keys stay non-exportable
in a managed signer. Separate environments, realms and purposes. Publish the
next public key before signing, wait one cache lifetime, then retain the old
verification key through maximum token lifetime plus clock skew. On compromise
deny the key immediately, invalidate affected sessions and force reauthentication.
Security owns rotation drills and records key IDs and outcomes only.

Prefer process isolation for providers with network access. WASM guests receive
a versioned, size-limited projection of one event. No ambient filesystem, clock,
network, signing or database access. Core checks realm and grants on every host
call. Abort on fuel, memory or deadline exhaustion and deny any dependent login.
An in-process native ABI would expose the signer's caller and bypass quotas.

The [plugin host](../plugin-runtime.md) implements these guest limits with
Wasmtime's long-term support line. The server does not link it. No managed
signer has been selected.

| Reviewer | Negative fixture | Required observation |
|---|---|---|
| Identity | Correct signature from another issuer with same kid | Reject before session creation |
| Security | Stale cache after emergency revocation | Deny compromised kid even during signer outage |
| Platform | Guest asks for another realm's record | No read or side effect |
| Platform | Infinite guest loop or malformed output | Terminate guest and deny transition |
| Storage | Reused pool connection changes tenant | Prior tenant rows invisible |

Residual risks include stale distributed revocation and host runtime defects.
Block rollout until independent reviewers attach drill and isolation evidence.

## Review record

| Date | Reviewer | Decision | Reviewed text |
|---|---|---|---|
| 2026-12-27 | Project owner, GitHub `walidjlidi` | Accepted, no objections recorded | Commit [ce0ea14](https://github.com/authika-io/authika/commit/ce0ea14) |

This is a maintainer decision, not an independent security review. Changing it
needs a new review entry or a superseding record.
