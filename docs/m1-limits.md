# Loopback authentication limits (#103, #104)

The synthetic issuer shares one in-memory limiter across the workers of each
realm. It admits at most 1,024 authentication requests per realm and 768 per
client in a ten-second fixed window. Each client may spend at most 256 of its
requests on elevated risk operations. Discovery and JWKS are outside this
budget. The three client slots correspond to the only possible verifiers in
each fixture, even when machine accounts are disabled.

| Verifier | Elevated operations | Maximum pending or failed attempts per ten seconds |
| --- | --- | --- |
| Public web client | Token exchanges without an Authorization header | 96 |
| Service | Token exchange and revocation with an Authorization header | 16 |
| Inspector | Introspection | 16 |

The route and credential channel determine which verifier can run. Unknown
client IDs and forwarded addresses never allocate counters. The only trusted
source is the local machine. The issuer does not collect user passwords or
count failures against an account name.

The issuer reserves capacity before running an elevated handler. Only a
successful response refunds a pending slot in its original window. A failed
verification, cancellation or malformed request consumes its slot without
extending the deadline. The request budget still applies to successes.
Exhausted or unavailable counters deny admission with an empty HTTP 429.
No request details or credentials appear in this response.

Run `cargo test --locked --example oidc limits::` and
`cargo test --locked -p iam-core rate_limit` to check concurrency, rollover,
unavailable counters, forged forwarding headers and realm isolation.

These limits are sized for synthetic tests. A local process can temporarily
throttle other clients sharing a verifier. Fixed windows allow bursts across
boundaries and restarting the issuer resets state. Production use requires
human review, trusted ingress identity, limits before expensive request
parsing and shared counters across replicas.

The separate [PostgreSQL adapter](m1-realm-isolation.md) exercises
cross-worker failure budgets for preconfigured direct peers.
