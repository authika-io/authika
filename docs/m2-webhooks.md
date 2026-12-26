# Signed audit webhooks (#145)

Run `cargo run --locked --example webhooks` for one synthetic delivery and
`cargo test --locked --example webhooks` for failure and replay tests. Both
use an in-process receiver. Neither command sends network traffic.

## Authorization and event selection

Provision one sender and receiver per realm. The example uses the
[audit journal](m2-audit-events.md) to check the writer, realm, event shape
and event ID before queueing. The trusted application supplies current
principals and Unix seconds. A separate worker must authorize each attempt.
The only permitted route is exactly `https://audit.example.invalid/v1/events`.
The worker supplies no URL. A redirect is a permanent failure.

## Receiver contract

The entire request body is a compact JWS signed with HS256 using
`jsonwebtoken`. Provisioning generates a fresh 32-byte key for this pair.
Never reuse that key for identity tokens or across subscribers. Both ends
can sign with a shared key. Authenticate the sender independently before
using this design for a live service.

The version 1 body contains only the realm UUID (`iss`), route (`aud`),
event UUID (`jti`), issue and expiration times, schema version, and
`administrative` and `succeeded` flags. A signature provides integrity.
Anyone with the body can read it. Keep keys, bodies and identifiers out
of logs. No subject, administrator or target identifiers are transmitted.

Verify signature, algorithm, realm, audience and the exact 60-second
window before accepting an event. Serialize acceptance by event UUID.
Return success for duplicates without applying the event again. The
receiver rejects expired bodies and clock regression. Both queues and
replay tracking are bounded at 4,096 entries per subscription.

## Delivery policy

Retry the same signed body after one second and then two seconds for
timeouts, HTTP 408, 429 and 5xx. Stop after three attempts or expiry.
A 2xx response completes delivery. All other responses stop delivery.
The tests simulate lost acknowledgements, throttling, outage, conflicting
events, concurrent replay, signature modification and unauthorized routes.

This rehearsal loses state on restart. Live use requires human security
review, a transactional outbox with leases and dead letters, durable
receiver deduplication atomic with the side effect, protected keys and
rotation, authenticated TLS, restricted egress, DNS and address checks at
connection time, disabled redirects and bounded transport timeouts.
