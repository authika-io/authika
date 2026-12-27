# Multi-instance consistency rehearsal (#250)

Use a disposable migrated loopback database per the [repository test
guide](realm-persistence.md). The test creates synthetic rows and expects
the operator to discard the database afterwards.

```sh
cargo test --locked -p iam-core postgres::consistency::committed_state_across_nodes -- --ignored --exact
```

Two independent pools race to disable the same realm at version zero.
Exactly one update wins. Both readers must see the published lifecycle
configuration, including reactivation at version two. A stale disable fails.
A competing refresh may finish before revocation, but neither an existing
reader nor a reconnect may find a live revoked session. Another realm with
identical user, client and session identifiers must stay active throughout.

This exercises a shared primary and independent pool lifetimes. It does
not verify network partitions. The [failover and outage
rehearsals](high-availability.md) do, and also cover policy publication
through the shared cache and a lagging standby. Authentication and actor
authorization remain separate runtime review requirements.
