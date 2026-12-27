# Local resource measurements (#257)

Run on an idle, isolated Linux machine with Python 3.11+, readable procfs
and a trusted local build. Use a fresh CLI process for every run. The tool
starts and stops its own server. It accepts no address, executable path or
database URL. No service needs to be running.

```sh
cargo build --locked -p authika-server --release
python3 -B -m tools.resources --samples 100 --workers 1
python3 -B -m tools.resources --samples 100 --workers 4 --outage
```

For a development build, omit `--release` from Cargo and pass `--debug`
to the benchmark. Reports identify the profile. Record the revision,
machine, load and profile with each run. Repeat each case several times.
These workloads measure local health endpoints and offline counting only.
They establish no production capacity or CI performance threshold.

## Server metrics

The child receives a fresh environment with an IPv4 loopback bind.
The harness checks that the listener belongs to the child before each
batch. It makes fresh connections to `/health/live`, requiring 200 and
the exact body `ok`. Requests run in batches of one to eight workers,
with a shorter final batch when needed. Samples must be at least the
worker count and at most 1,000. Defaults are 100 samples and four workers.

- `startup_ms` runs from just before process launch through the first
  successful liveness response. It includes ownership checks and startup
  polling at approximately 10 ms intervals.
- `load_ms` covers the measured samples, connection setup, socket ownership
  checks and thread pool overhead. For per-request latency, use the
  [liveness benchmark](benchmarks.md).
- `lifetime_cpu_ms` sums child user and system CPU time through termination
  using the difference in Linux child resource counters. This includes
  startup and optional outage work. Running unrelated children within the
  same Python process would contaminate this counter.
- `peak_rss_kib` reads the server's Linux VmHWM before stopping it.
- `readiness_503_ms` is null unless `--outage` reserves a non-listening
  loopback port as an unavailable synthetic PostgreSQL endpoint. After
  the load, the tool times one `/health/ready` request, requires 503 and
  checks liveness again. No credentials or external database are used.

## Database metrics and failure handling

After the server stops, each run creates a private SQLite migration ledger
with 1,000 synthetic users from one realm. `checkpoint_ms` measures ledger
creation and ten 100-record commits including validation of each input.
The harness verifies stored batch and user totals, measures the final file
size in `ledger_bytes`, then removes the fixture. The file size excludes
transient journals. This measures the existing offline migration workload.
The next section covers PostgreSQL.

Discard failed runs. Invalid arguments, unavailable services, a listener
owned by another process or unexpected HTTP status produce exit 1 and
a generic error without paths, URLs or response bodies. Check the build,
procfs access and local resources, then rerun from a fresh process.

Run `python3 -B tests/resources.py` for synthetic child startup, concurrent
requests, environment isolation, outage handling, refusal and recovery.

## Replicas with PostgreSQL and the shared cache

`python3 -B -m tools.rehearsal --samples 1500 --workers 4 --profile release`
starts a private PostgreSQL pair, a TLS cache and two loopback replicas. Each
journey issues, checks, refreshes and revokes one synthetic session. Build
the replica first with
`cargo build --locked --release -p authika-server --example replica`.

Measured on 2026-12-27 on a shared 4 CPU container, client included:

| Measure | 4 workers | 16 workers |
|---|---|---|
| Journeys per second | 277.7 | 243.4 |
| Median latency | 14.1 ms | 65 ms |
| p99 latency | 20.3 ms | 86 ms |

With four workers PostgreSQL used 2.39 CPU seconds and 65 MiB, the replicas
1.96 CPU seconds and 7.8 MiB, and the cache 6.6 MiB. Ten database connections
were open. Replicas started within 27 to 31 ms. More workers only added
waiting, so this machine was saturated. These are not capacity figures.
