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

## Committed revisions (#244)

Feed after_commit only from trusted committed change receipts. Pass an
authoritative revision reader scoped to that event. A rollback must emit
nothing. Reject invalid transitions, unauthorized scopes and versions ahead
of the store. On outage retry the receipt. Duplicate or delayed events can
remove only superseded versions from that client in that realm.

Use checked_read for versioned candidates. It resolves current access and
revision before and after a hit. Lost events or late inserts can leave old
entries resident but cannot make a current lookup select them. A miss still
requires a fresh authorized read. On denial, outage or conflict stop and
discard the candidate. A later write must compare the returned version in
its own transaction. No event transport or production reader is installed.

## Shared adapter (#243)

`cache::shared` speaks the Redis protocol. TLS with a private CA and a named
account are mandatory. Keys start with the deployment namespace, realm and
client, so grant the account only `~authika:NAMESPACE:*`. Each operation has
750 ms. After a failure the adapter fails fast for one second. Scripts refuse
to replace a newer revision, so a slow node cannot restore an old value.

The cache never decides alone. `cached_constraint` reads the committed
revision from PostgreSQL and accepts only an entry with that revision. A lost
or partitioned cache costs one extra read. A lost database stops the lookup.

The outage and recovery rehearsal is in [high availability](high-availability.md).
Unit checks that start a TLS server need `redis-server` 7 or later.

```sh
cargo test --locked -p iam-core --lib cache::shared -- --include-ignored
```

The TLS setup uses the same ring provider as SQLx and needs cryptographic review.
