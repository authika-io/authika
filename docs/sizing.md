# Sizing baselines (#305)

Use these numbers to plan a test, not to promise capacity. Authika has no
production login path, so full sign-in throughput is unknown.

## Measurements

Taken on 2026-12-27 on a shared cloud machine with four Intel Xeon vCPUs at
2.1 GHz and 15 GiB of memory, Linux x86_64. Single runs with release builds.
PostgreSQL 17 ran in a container limited to 2 CPUs and 1 GiB with default
settings. The load generator shared those 2 CPUs.

| Measurement | Result |
|---|---|
| Server binary | 6.1 MB |
| Server peak memory, 1,000 health requests, 4 workers | 4.6 MiB |
| Server CPU for that run, including startup | 128 ms |
| Time to a not-ready answer when the database is unreachable | 2.0 s |
| Argon2id, current profile, one core | 61 ms at p50, 63 ms at p95, 32 MiB |
| Argon2id, previous profile, one core | 18 ms at p50, 19 ms at p95, 19 MiB |
| Storage per user, with indexes | 254 bytes |
| Storage per session, with indexes | 197 bytes |
| Session lookup, 4 connections, 100,000 users and sessions | 18,800 per second, 0.21 ms average |
| Session refresh, 4 connections, same data | 7,100 per second, 0.56 ms average |
| Write-ahead log per session refresh | About 500 bytes |
| Logical dump of 100,000 users and sessions | 7.7 MB in 0.65 s |

## Repeat them

```sh
cargo build --locked --release -p authika-server
python3 -B -m tools.resources --samples 1000 --workers 4
cargo run --locked --release -p iam-core --example password_cost
bash tools/sizing.sh 100000 10
```

Use an idle machine, repeat each run at least five times and keep all results.
`sizing.sh` needs Docker and accepts the row count and seconds per workload. It
fails if any transaction fails. Discard failed runs.

## Estimate a deployment

- **CPU.** Password hashing dominates. One core of this machine completes about
  16 current-profile hashes per second. For a peak of 50 password sign-ins per
  second, plan at least 4 cores for hashing, plus headroom. Passkey and session
  traffic is far cheaper.
- **Memory.** Allow 32 MiB for each hash that runs at the same time. The
  account module runs at most two per process, so 64 MiB. A 128 MiB limit
  leaves little room for connections. Start at 256 MiB once login exists.
- **Storage.** Multiply users and retained sessions by the values above. Allow
  twice that for bloat from session updates. One million users with five
  retained sessions each need about 1.3 GB before that allowance. Add space
  for logs until they are archived.
- **Connections.** Keep total pool size across replicas below the database
  limit. See [pool settings](postgres-pool.md).

## Limits of these numbers

A shared machine adds noise. The data fits in memory. Audit events, email,
federation, organizations, replicas and network latency are not included.
Repeat the measurements on the target hardware and record them with the
candidate before a release.
