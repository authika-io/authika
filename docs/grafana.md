# HTTP health dashboard (#254)

The version 2 dashboard uses Grafana's classic JSON schema 39 and the built-in
Prometheus data source. It covers one isolated Authika environment per data
source. No endpoint, credential, service deployment or access grant is included.

## Provisioning contract

1. In a disposable Grafana organization with ID 1, provision a read-only
   Prometheus data source with UID `authika-prometheus`. Limit access to
   trusted operators and scope the backend itself to this environment.
   Use the scrape job `authika` and an interval of at most one minute.
2. Mount `deploy/grafana/dashboards/` read-only at
   `/var/lib/grafana/dashboards/authika/`. Mount
   `deploy/grafana/provisioning/dashboards/authika.yaml` read-only at
   `/etc/grafana/provisioning/dashboards/authika.yaml` or the equivalent
   path under a custom provisioning root. Leave Grafana's own database
   writable. The provider file is JSON-compatible YAML.
3. On startup, check provisioning logs for errors and open **Authika
   operations → Authika HTTP health**. Expect dashboard UID `authika-http`
   and eight time-series panels. Restrict folder view access to operators
   and disable anonymous access. Verify an unauthorized account cannot
   open the dashboard or query the data source. Folder permissions alone
   cannot isolate Prometheus data.
4. Keep changes in version control. The provider polls every 60 seconds
   and disallows UI saves. Preserve the UID and increment the dashboard
   version when revising it. To recover, restore the previous reviewed
   files and verify the panels after a poll. Removing the file leaves
   the last provisioned dashboard in place because deletion is disabled.

## Read the signals

HTTP availability measures successful responses divided by all requests
over five minutes. It excludes idle windows and cannot count requests that
never reached the service. Compare it with the fraction of successful
scrapes and discovered versus reachable target counts. A missing job or
data source outage must never produce a synthetic healthy value.

Latency uses p50, p95 and p99 from aggregate histogram bucket rates.
Throughput shows total and failed requests per second. Compare current
fleet concurrency to the largest single-process peak since startup. A
restart resets that process's peak. A peak is neither a configured limit
nor a measure of spare capacity. The capacity panel divides current requests
by the configured limit of each process and shows the busiest one. The shed
panel shows requests refused at that limit. Only aggregate values appear in legends.
Keep credentials, realm identifiers and user data out of labels.

## Verification

Run `python3 -B tests/grafana.py` from the repository root. The offline
checks validate the file layout, provider restrictions, fixed data source,
bounded queries, panel layout and gaps. They exercise concurrent reads,
unsafe substitutions, missing files and recovery. They do not execute
PromQL, prove Grafana permissions or start services.

Before runtime adoption, use two synthetic scrape targets in a reviewed
sandbox. Send nine successes and one failure at a steady cadence to expect
about 90% HTTP availability over a full window. Stop one target while it
remains configured and verify 50% scrape health. Restore it and verify
recovery. Remove all samples to check for gaps, then restore them. Require
operator review of permissions, metrics exposure and resource costs.

## Live check

`python3 -B tests/grafana_live.py` needs Docker. It provisions these files into
real Grafana and Prometheus containers, feeds synthetic targets and executes
every panel query through Grafana. It checks an outage, recovery and the
refusal of anonymous access. It does not cover your own folder permissions.
