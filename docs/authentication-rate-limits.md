# Authentication rate limits (#103)

Construct one shared `rate_limit::Limiter` per active realm with a trusted
registry of up to 10,000 distinct client UUIDs. Use a positive fixed window
and nonzero budgets ordered from smallest to largest for elevated risk,
client traffic and realm traffic. Resolve realm, client and risk on the
server. A client may never choose a lower risk class. Check admission
before expensive credential work. Never use an admission as authorization.

Each admitted request spends one realm and one client slot. Elevated risk
also spends one elevated slot for that client. A rejection spends nothing.
The first valid request at or after the boundary starts the next window.
Concurrent workers use the same lock and monotonic clock. Unknown clients
cannot grow the counter map. Disabled realms, missing risk data and poisoned
locks deny admission with the same opaque error as exhausted budgets.
Do not log identifiers, submitted credentials or risk inputs.

Run `cargo test --locked -p iam-core rate_limit` to check malformed
configuration, isolation, concurrent admission, timing boundaries and an
interrupted writer. A fixed window can admit two budgets close together
across a boundary. Restart or replacement resets counters. This in-memory
model does not coordinate replicas. Before runtime use, review trusted risk
classification, ingress protection, shared storage, configuration rollover
and recovery from unavailable counters. Keep affected traffic denied until
the authoritative budget is available.

## Repeated credential failures (#104)

Create one long-lived `FailureGuard` per registered client and share it
between workers. Pass the same realm limiter to each guard. Use a stable,
server-assigned source UUID derived from trusted ingress context. An account
name, caller-supplied forwarding header or resettable cookie is unsuitable.
Never create a fresh guard per request. Calls to `verify` charge the shared
limiter once, before the source-specific check.

The guard reserves a slot before invoking the local verifier. Invalid
credentials, missing accounts, interruptions and unavailable verification
consume that slot until the source window expires. A timely success returns
only its own reservation. An expired result cannot refund a newer window.
Failure does not extend the deadline. The verifier must use equivalent work
for unknown and known users and return the same external error for denial.
Recheck account eligibility before issuing credentials. No account identifier
enters the guard, so submitting a victim's name does not lock their account.

Each client holds at most 10,000 configured source slots. At capacity, new
sources fail closed until an expired slot is available. Shared networks can
experience collateral throttling, and distributed attempts can exhaust the
client budget. Review capacity, proxy trust, timing and replica coordination
before runtime use. The single-process model has no network endpoint.
Run `cargo test --locked -p iam-core rate_limit` to verify isolation, outage,
concurrent reservation, expiration and stale completion handling.
