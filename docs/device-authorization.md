# Device authorization grant (#225)

[`DeviceGrants`](../crates/iam-core/src/grants/device.rs) models the device
flow from [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628) for one realm. It
has no HTTP endpoint and signs no tokens. A successful poll returns the
account, client, session and scopes as evidence for a trusted signer.

## Flow

1. The device calls `begin` with an enabled client registration and a scope
   that the registration permits. It receives a random 32-byte device code and
   an eight-letter user code. Only a digest of the device code is kept. The
   user code alphabet has 20 consonants, so a code has about 34 bits.
2. A signed-in person types the user code. `review` claims it for their
   account, session and session revision, and returns the client and scopes.
   Show both and require an explicit choice. No other session can claim the
   same code afterwards.
3. `decide` accepts one approval or refusal from that same session.
4. The device polls. The code is removed on success, refusal or expiry, so a
   replay returns `Denied`.

| `PollError` | OAuth error | Code afterwards |
| --- | --- | --- |
| `Pending` | `authorization_pending` | Kept |
| `SlowDown` | `slow_down` | Kept, interval grows by five seconds |
| `Refused` | `access_denied` | Removed |
| `Expired` | `expired_token` | Removed |
| `Unavailable` | HTTP 503 | Kept, including any approval |
| `Denied` | `invalid_grant` | No effect |

Codes last ten minutes and the interval starts at five seconds. An early poll
never returns a grant, even after approval. Polls from another client or realm
change nothing. Before release, the `Authority` checks the current account,
session revision and client. An outage there keeps the approval for a retry.

## Limits

An account may enter five wrong codes per ten minutes, across all of its
sessions. A client may hold 64 pending codes and a realm 256. The `begin`
endpoint is public, so rate limit it by network source first. Otherwise one
client ID can exhaust its own allowance.

Phishing remains the main risk of this flow. An attacker can send their own
code to a victim. Show the client name, warn against codes received from
others, and never approve from a prefilled link without confirmation.

Run `cargo test --locked -p iam-core --lib grants::device`. The tests cover
success, malformed codes and scopes, foreign clients, sessions and realms,
interval enforcement, exact expiry, replay, guessing, capacity, outage and
competing polls. State is process-local and a restart discards pending codes.
Human security review, atomic shared storage, CSRF protection, audit records
and token issuance are required before runtime use.
