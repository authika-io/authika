# High availability (#248, #249, #250, #280, #293)

This page records the design, what the rehearsals prove and what still blocks
production use. All rehearsals use synthetic data on one machine. The public
server is tested with its [sign-in service](sign-in-service.md). Further session,
policy and cache paths run in the `replica` example, which exists for these
rehearsals and must not be deployed.

## Design

Any number of identical replicas sit behind a load balancer. PostgreSQL holds
all state that decides access. One synchronous standby confirms every commit.
The shared cache holds only policy values that can be read again.

| Failure | Effect | Recovery |
|---|---|---|
| One replica | Its open requests fail. Others continue. | Readiness removes it, a replacement joins. |
| Planned replica restart | None measured | Drain, see [configuration](configuration.md). |
| Shared cache | One extra database read per lookup | Automatic, about one second after it returns |
| Database slow or partitioned | Access is refused within two seconds, readiness fails | Automatic once it answers |
| Database primary lost | Access is refused until promotion | Promote the synchronous standby |
| Standby lost | Commits wait | Restore a standby, or accept possible data loss in writing |
| Whole region | See [multi-region](multi-region.md) | |

## Consistency requirements

- Session checks, refresh and revocation read the writable primary. A standby
  may lag, so it never answers them and never reports ready. The server closes
  every new connection that reaches one.
- An acknowledged revocation holds on every replica from the next request on
  and survives a failover.
- Uncertain answers refuse access. A caller must repeat a revocation that
  ended without an answer.
- A policy change is visible once committed. Cache entries carry the committed
  revision and cannot hide a newer one.

## Targets and results

| Target | Rehearsal on 2026-12-27 |
|---|---|
| No acknowledged session change lost when the primary fails | 863 issued and 864 revoked, none lost |
| Service back within 30 seconds of the decision to promote | 3.9 seconds from the kill, promotion included |
| No failed request in a rolling restart | 6,156 requests, none failed |
| Even load | 679, 677 and 677 requests over three replicas |
| Refusal within two seconds when the database hangs | 4 refusals in 6.5 seconds |

The real sign-in service on 2026-12-28, with two servers and six signed-in people:

| Check | Result |
|---|---|
| Confirmed tokens still work, revoked ones stay refused | About 80 checked per run, none lost |
| Used codes and refresh tokens stay used | Up to 40 of each tried, all refused |
| Sign-in works again after the standby is promoted | 0.6 seconds |
| Refusal while the database is silent | 5 seconds, longer than the session target above |

The harness detected the loss and promoted at once. In production, detection
and the decision to promote come on top.

## Run the rehearsals

They need Python 3.11, OpenSSL, `redis-server` 7 and PostgreSQL 16 or 17
server binaries. Each run creates private servers on loopback ports with
random passwords and removes them afterwards.

```sh
cargo build --locked -p authika-server --example replica
python3 -B tests/rehearsal.py
python3 -B tests/sign_in_failover.py
```

The last one also needs the server binary and the packages of `tests/sign_in.py`.

`Scaling` covers rolling restarts, distribution and concurrent updates.
`Outages` covers a cache loss, a hanging database and a refused connection.
`Failover` kills the primary under load. `Regions` adds delay and a stale
standby.

## Risks and release blockers

- Nothing detects a failed primary or promotes a standby automatically, and
  nothing fences an old primary that returns. Choose and rehearse a failover
  manager or a managed service first. Two writable primaries would break the
  revocation guarantee.
- A single synchronous standby stops all writes when it fails. Use at least
  two candidates.
- Repository calls other than session checks and readiness do not yet discard
  a silent connection, see [pool budgets](postgres-pool.md).
- Sign-in was tested with synthetic people on one machine, not with real traffic.
- Backups and point-in-time recovery are separate, see
  [recovery](security/recovery.md). A replica is not a backup.
- Locking, migration 0004 and the cache TLS setup need independent review.
- One machine cannot show real network partitions between hosts, clock faults
  or disk failures.
