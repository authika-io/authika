# Tracing (#252)

The server can send one span per request to an OpenTelemetry collector on the
same host or in the same pod. It is off by default. Set
`AUTHIKA_OTLP_ENDPOINT=127.0.0.1:4318` and choose a share of requests with
`AUTHIKA_TRACE_RATIO`. Only loopback addresses are accepted, because the export
is plain OTLP over HTTP. Let the collector add TLS and authentication.

## Propagation and sampling

A valid `traceparent` header continues the caller's trace ID. A malformed one
starts a new trace. The caller's sampling flag is ignored, so a client cannot
force recording. The decision depends on the trace ID and is the same on each
replica. `tracestate` and `baggage` are dropped, because they can carry
arbitrary data.

## Limits

At most 200 spans a second are recorded and 1,024 wait for export. Anything
beyond that is dropped and counted in `authika_trace_dropped_total`. A slow or
missing collector never delays a request. On shutdown the queue is flushed
within the drain time.

## Recorded data

Spans contain the method, a known route name, the status and timing. Unknown
and methods get a fixed placeholder. Paths as sent, queries, headers,
addresses, realms and users never appear.

## Verification

```sh
cargo test --locked -p authika-server trace::
cargo build --locked -p authika-server
python3 -B tests/server_live.py
```

The last command needs Docker. It starts a real collector, checks that a
received trace continues and that planted secrets are absent. The unit tests
cover a missing collector and its return.

## Limits of this evidence

Database and cache calls have no spans of their own yet. Trace IDs from
untrusted clients are accepted, so a client can link its own requests. Drop the
header at the edge where that matters.
