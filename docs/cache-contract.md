# Configuration cache contract (#241)

The adapter holds only a scoped client password constraint. Never cache
passwords, tokens, effective decisions or actor permissions. The trusted
caller resolves active realm, client and actor authorization on each read.
The key includes both IDs and a never-reused committed version. A recreated
object needs a new ID. Compare the version again when committing a decision.

Expiry is exclusive, at most 60 seconds after the authoritative load on a
monotonic clock. Hits cannot extend it. A miss permits an authoritative
reload. Denial, unavailable storage or a conflicting key must stop evaluation.
Invalidate through the old version only after commit. Readers must still
check the current version because event delivery can fail. The account-wide
password resolver must validate all applicable clients and the realm floor.

Run `cargo test --locked -p iam-core --lib cache::` for synthetic checks.
Runtime integration requires authorization and consistency review.

## In-memory adapter (#242)

Memory accepts 1 through 1,024 fixed-size entries per instance. It serializes
operations with one mutex, scans a bounded queue and evicts the oldest entry
after removing expired records. Replaying a live version never renews its
deadline. Conflicting values for a resident version are errors. Immutability
across evictions is a store guarantee. A poisoned lock reports unavailable.
The shared bound provides no per-tenant capacity guarantee. Measure contention
and review tenant quotas before runtime use.
