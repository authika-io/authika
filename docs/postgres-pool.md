# Repository connection budgets (#247)

RealmRepository::connect retains ten slots and a five-second acquisition
deadline. Use connect_with_limits to reduce either ceiling. Zero and larger
limits are errors. TLS hostname and certificate verification remain mandatory
on both public paths. The loopback integration fixture alone disables TLS.

Session checks and readiness also bound the query and discard a connection
that goes silent. Other repository calls do not yet. After a network partition
they can hold a slot until TCP gives up.

A new connection is closed if it reached a standby, because a standby can lag
behind a revocation. Callers then see the database as unavailable.

Budget each repository pool separately across all replicas, including rollout
overlap. Reserve capacity for readiness (one additional slot per configured
probe pool), maintenance and other services. Share the repository instead
of opening a pool per request. Acquisition includes the wait for capacity
and connection checks. It does not bound query execution or waiter count.
Apply admission limits upstream. A timeout never establishes eligibility.

On a migrated disposable PostgreSQL instance follow the [repository test
setup](realm-persistence.md), then run the following command.

```sh
cargo test --locked -p iam-core postgres::pool::tests::saturation_and_recovery -- --ignored --exact
```

The test holds the only slot, observes two concurrent failures, releases it,
verifies recovery without granting access, then verifies closed-pool refusal.
Review deployment budgets and authorization before changing runtime wiring.
