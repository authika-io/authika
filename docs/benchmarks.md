# Local liveness baseline (#55)

Use the pinned Rust toolchain, Python 3 and an idle machine. Build with
`cargo build --locked -p authika-server`. Start the binary in a dedicated
terminal with request logging redirected consistently across measurements.

```sh
env -u AUTHIKA_DATABASE_URL AUTHIKA_BIND=127.0.0.1:19055 target/debug/authika-server 2>/dev/null
```

In a second terminal run the following, then stop the server with Ctrl+C.

```sh
python3 tests/benchmark.py
python3 tools/benchmark.py --port 19055 --warmup 10 --samples 100
```

The client opens a fresh loopback TCP connection per sequential GET to
`/health/live`. It accepts only HTTP 200 with the exact body `ok`. It follows
no redirects, uses no proxy and accepts no host or URL. Use only a port you
control. Each socket operation has a two-second timeout. The limits are 100
warmups and 1,000 measured requests. Timing uses the monotonic performance
counter from connection setup through response handling and connection close.

The JSON report separates warmup and measured errors by category. Any failure
makes the command exit nonzero. Discard such runs for comparisons. Percentiles
use nearest rank among successful measured requests, with null for no successes.
Environment fields exclude machine names, paths, network addresses and user data.

## Example measured run

On Linux x86_64 with three reported logical CPUs, Python 3.12.14 and the
debug binary, all 10 warmups and 100 measured requests succeeded. Latencies
in microseconds were p50 588.257, p95 2654.981 and p99 6062.101.
The local binary SHA-256 was
`f03a5b6117298ea11359813bc48def49f99e92e851e1260cb99a425957d2888d`.

This single development run includes client overhead and scheduler noise.
For comparisons, record the revision, build profile and environment, repeat
several times on the same host and retain every JSON report. These numbers
establish no CI threshold, authentication throughput or production capacity.

## Paired performance check (#256)

The performance workflow compares the PR merge commit with the exact base
commit on a single Linux runner. It builds both release binaries separately
and prints both SHAs and raw pairs in the job summary. To reproduce, run
`python3 -B -m tools.regression BASE_BINARY CANDIDATE_BINARY` from the root
using two trusted local builds. Each process receives only a loopback bind
address. No database or credentials are provided.

Discard one run per binary, then alternate order over seven pairs. Each
number measures 200 fresh liveness requests at concurrency four, excluding
startup. Compare the median of candidate/base ratios to one plus the larger
of 20% and three median absolute deviations (MAD) of those ratios.
A MAD above 0.15 is inconclusive and fails for investigation. Missing
samples or failed requests cannot pass. These initial thresholds need
calibration against runner history. Review raw samples before changing them.
The check measures health handler throughput only. Run
`python3 -B tests/regression.py` for controlled failures and outliers.

## Authentication workload

Add `--workload authentication` with two builds of the `oidc` example to
compare whole sign-in sessions the same way. Every report also contains a
control that compares the baseline with itself. A control outside the
threshold means the machine is too noisy, so the result is inconclusive
rather than a regression. CI keeps the JSON reports as artifacts.

Against the main branch on 2026-12-27 the liveness ratios in three runs were
1.001, 1.021 and 1.043, and the authentication ratios in two runs were 1.003
and 1.013. The controls stayed between 0.987 and 1.010.
