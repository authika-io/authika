# Internal Prometheus metrics (#253)

Set `AUTHIKA_METRICS_BIND=127.0.0.1:9100` on the health server and scrape
`http://127.0.0.1:9100/metrics` from the same trusted network namespace
with job name authika. The default is off. Invalid, wildcard, non-loopback,
zero or occupied addresses stop startup. The public listener has no metrics
route. No authentication is provided on the private socket. Keep it off on
shared hosts and never publish or forward it to an untrusted network.

- authika_http_requests_total uses only success (2xx or 3xx) and failure.
  Cancellation before a response counts as failure.
- authika_http_duration_seconds measures handler time through response
  construction, excluding body delivery, with seven finite latency buckets.
- authika_http_in_flight and authika_http_peak_in_flight report current and
  process-lifetime peak concurrency. They measure demand, not available slots.
- authika_http_capacity is the configured request limit.
- authika_http_shed_total counts requests refused at that limit. They also
  count as failures.
- authika_trace_dropped_total counts spans discarded by a full queue, the
  rate limit or a failed export.

No request IDs, paths, query strings or tenant labels are recorded. Scrapes
do not record themselves. Restarting clears counters. Run
`cargo test --locked -p authika-server --bin authika-server metrics::`.
Review network isolation before enabling collection.
