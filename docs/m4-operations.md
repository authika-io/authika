# Configuration, administration CLI and status pages

These exercises use synthetic data. None is connected to a production service.

## Import and export settings (#235)

`Configuration` exports a realm's current policy as text. The six lines always
appear in this order:

```text
authika-config=1
realm=00000000-0000-0000-0000-000000000001
version=0
password_minimum=15
idle_seconds=300
absolute_seconds=3600
```

Run `dry_run` to validate a document and list its changes. `import` applies all
of them or none. Both refuse a document for another realm or for an older
version. The format covers the settings above and has no field for secrets.
Lines that look like a secret are refused by line number. Neither the error nor
a log should repeat them. If one was committed to Git, rotate it.

To recover, export before a change. Set `version` in that file to the current
one after review, then import it.

## Apply settings from Git (#236)

`gitops::Controller` separates two people. A planner submits the full commit ID
and the document. A reviewer reads the stored plan and approves it. Apply works
once, and only while the realm is at the planned version. A new plan discards
the earlier approval. Use `version=*` in Git, or pin a version to require it.

Check `drift` on a schedule. It lists the changes needed to return to the last
applied commit. The realm administrator can still make an emergency change,
which then appears as drift. Roll back by planning an earlier commit again.

The caller must verify the commit and its branch. The controller does not
contact Git, and restart loses its plan and history.

## Administration CLI (#238)

Start the [administration exercise](m1-admin.md), then run from the repository
root with Python 3.11 or newer on Unix:

```sh
python3 tools/admin_cli.py --credential-file "$directory/credentials" \
  --as east-admin read east realm east
```

The command sends only the chosen credential, and only to `127.0.0.1:8082`. It
requires a private file that you own. `disable` and `delete` need the current
`--version` and an exact `--confirm`, for example `east/user/alice`. Results are
JSON on stdout and errors are JSON on stderr.

| Exit | Error | Exit | Error |
|---|---|---|---|
| 0 | Success | 5 | `not_found` |
| 1 | `unexpected_response` | 6 | `conflict` |
| 2 | `invalid` | 7 | `unavailable` |
| 3 | `unauthorized` | 8 | `confirmation_required` |
| 4 | `forbidden` | 9 | `outcome_unknown` |

Exit 9 means that a change was sent and the answer was lost. Read the record
before trying again. The command never retries by itself.

## Status pages (#239)

The status process runs separately from the health server and keeps answering
while that server is down.

```sh
directory=$(mktemp -d)
cargo run --locked --example status -- "$directory/credentials"
```

| Page | Shows |
|---|---|
| [Public](http://127.0.0.1:8083/) and [JSON](http://127.0.0.1:8083/status.json) | Operational, degraded, outage or unknown |
| [Internal](http://127.0.0.1:8084/) | Target, last failure, latency and failure count |

Sign in to the internal page as `operator` with the text after the colon in the
file. The two pages use separate listeners. Expose only the public one.

Checks run every 15 seconds against liveness and readiness on
`127.0.0.1:8080`. Three failures in a row mean an outage, or degraded service if
only readiness fails. One success restores the state. A redirect counts as a
failure and is never followed. The page shows unknown when no check has
finished for 60 seconds. A short failure can therefore take about 45 seconds to
appear. For real use, host this process on separate infrastructure, since a
failure of the shared machine stops both.

## Verification

```sh
cargo test --locked -p iam-core --lib realm::
cargo test --locked --example status
python3 -B tests/admin_cli.py
```

These cover denied callers, malformed input, stale and concurrent changes,
outage, disclosure and recovery. Live authorization, durable storage and remote
administration are not covered and need human review.
