# Synthetic authentication load (#255)

Use an isolated machine you control with Linux or macOS, Python 3.11+,
OpenSSL and the pinned Rust toolchain. Start a fresh [OIDC demo](oidc-demo.md)
from the repository root in one terminal. Confirm it bound to 127.0.0.1
on port 8081 and did not exit due to another listener.

```sh
cargo run --locked --example oidc
```

In a second terminal run the local checks, then compare sequential and
concurrent sessions. Stop the disposable demo after testing.

```sh
python3 -B tests/auth_load.py
python3 -B -m tools.auth_load --samples 20 --workers 1
python3 -B -m tools.auth_load --samples 20 --workers 4
```

## Workload

Each session alternates by index between east and west. It obtains a fresh
S256 authorization code, checks the exact callback, state and issuer,
exchanges the code and checks the expected synthetic subject. The same
access token must receive HTTP 401 in the opposite realm. The session logs
out and confirms HTTP 401 in its original realm. Each successful session
uses six fresh connections. No redirect is followed. The client reads no
proxy settings or credentials and accepts no host, URL or port options.

Use 2 to 100 sessions per run and 1 to 8 workers, at most one worker per
session. Each socket operation has a two-second timeout. There are no
automatic retries. The demo supplies synthetic users without
a password prompt. Signature verification, database performance, password
hashing and production capacity are outside this measurement.

## Reading the JSON report

- Throughput counts successful sessions per wall second including failures,
  pool startup and shutdown. Individual latency starts when a worker begins
  a session, excluding time queued for a worker.
- Latencies use nearest-rank p50, p95 and p99 in microseconds over successful
  sessions only. All-failure runs report null percentiles and zero throughput.
- CPU milliseconds measure the client process over the run. Peak resident
  memory in KiB covers the client process lifetime. Neither measures server
  resources. Compare repeat runs on the same host, build and revision.
- Failure counts contain only fixed stages or transport categories. Exit 1
  indicates one or more failed sessions. Exit 2 indicates invalid arguments.
  Never retain raw tokens, redirects, authorization headers or request logs.

A failed request can leave a short-lived code or active session. Discard
the fixture, restart a clean process and rerun after diagnosing the cause.
Record failed runs separately. The local tests cover parallel sessions,
cross-realm leakage detection, redirect refusal, transport outages, partial
recovery and redaction. Review identity and authorization contracts and
resource limits before any future runtime integration.

## Managed runs

`python3 -B -m tools.auth_load --start release --samples 40 --workers 4
--refusals 20` starts and stops the demo itself. The report then adds server
CPU and peak memory. Refusals send codes and tokens that must be rejected and
time those answers separately. A few untimed sessions first create the
signing keys.

One run on 2026-12-27 on a shared 4 CPU Linux container had no failures.
Median session latency was 2.2 ms with one worker and 7.7 ms with four. The
demo peaked near 6 MiB. The demo keeps state in memory. For the PostgreSQL
path see [resources](resources.md).
