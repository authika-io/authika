# Security analytics, risk and alerts

These in-memory models consume [audit events](m2-audit-events.md) for one realm.
The trusted application authenticates callers and supplies UTC time.

## Activity totals (#226, #227)

`Activity` keeps 30 UTC days of login or administrative totals. The feed and the
reader are separate principals. Login totals contain only the outcome.
Administrative totals contain the action, target kind and outcome. No report
contains a person, target or event ID.

| Result | Meaning |
|---|---|
| `Missing` | Nothing arrived and the feed was never confirmed for these days |
| `AtLeast(n)` | Some day is open, unconfirmed or lost events |
| `Exact(n)` | The feed confirmed every finished day, so zero means zero |

The consumer calls `confirm` after acknowledging every event for a day. A later
event reopens the day. A day that exceeds 4,096 events can never be confirmed.
Restart loses all totals. Replay the outbox and confirm again. In a very small
realm even a total may describe one person, so limit who can read it.

## Risk signals (#233)

`Detector` keeps 15 minutes of login outcomes, at most 4,096.

| Signal | Condition | Weight |
|---|---|---|
| Repeated failures | 5 or more for this account | 40 |
| Success after failures | Repeated failures, then a login | 20 |
| Broad failures | 10 or more accounts in the realm | 20 |
| Unfamiliar device | The device check says no | 20 |

The score is the sum of the listed reasons. Elevated starts at 40 and high at
70. No single 20-point signal is enough, so a new device or a realm-wide attack
does not flag every user. Missing history or device data gives `Inconclusive`,
never `Low`. Failures without a resolved account are not attributed.

Use the result as advice, for example to ask for step-up. Never lock an account
or allow a login on it alone. An attacker can cause failures for someone else.
The thresholds are proposals. Measure false positives before relying on them.

## Alerts (#234)

`alerts::Router` keeps one open alert per kind and subject, and counts repeats.
It notifies the primary contact and retries after 30, 60 and 120 seconds. Three
failures, or 15 minutes without acknowledgement, move it to the escalation
contact. Failed escalations repeat every 5 minutes at most and stay visible as
undelivered. A higher severity notifies again. Only resolving closes an alert.

Notices omit the subject. Contacts see it after signing in. At 256 open alerts
new problems are refused and the source must retry them.

## Dashboard (#228)

Create a private directory outside the checkout, then start the page:

```sh
directory=$(mktemp -d)
cargo run --locked --example dashboard -- "$directory/credentials"
```

Open [the east realm](http://127.0.0.1:8085/east) and sign in with the first
line of the file, `east` and the text after the colon. The west realm has no
activity feed and shows **No data** instead of zero. A partial count shows
**At least**. It can prove a problem but never rules one out. Use synthetic data
only, do not proxy the port and delete the file afterwards.

## Verification

Run `cargo test --locked -p iam-core --lib analytics::` and
`cargo test --locked --example dashboard`. They cover windows, missing data,
false positives, denied and foreign callers, redaction, concurrency, delivery
failure and recovery. Durable storage, several replicas and real notification
channels are not covered. Privacy and authorization need human review.
