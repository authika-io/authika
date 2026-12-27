# Disaster recovery runbook (#291)

**Proposed procedure. Production readiness remains blocked.** Only the local
synthetic exercise below is executable here. Live recovery requires approved
site-specific procedures, named operators and independent authorization.
Never use a customer backup in the exercise.

## Exercise the database path

From the repository root with Bash and Docker available, run the following
in a fresh shell. Save the output in the exercise record.

```bash
set -euo pipefail
date -u
bash tests/postgres/recovery.sh
date -u
```

[The drill](../../tests/postgres/recovery.sh) uses a digest-pinned PostgreSQL
17 image, no network and two disposable databases in one container. Check
the exit status and both checkpoints.

1. Expect `Truncated backup rejected, target rolled back and source unchanged`.
   A readable archive catalog alone cannot establish recoverability. Missing
   payload bytes must abort the transaction and leave the target schema empty.
2. Expect `Recovered realms, identities, exact redirects and active view with constraints`
   followed by elapsed seconds. The retry must reproduce both realms, their
   users, clients and exact callbacks. Only the active east identity and web
   client may appear in the registration view. The disabled west realm shares
   identifiers with east, so this also checks for accidental cross-realm joins.

Treat a missing checkpoint or nonzero exit as a failed drill. Preserve redacted
diagnostics and check image availability, database startup, archive errors and
schema versions. Correct the cause and repeat in a fresh container. Confirm
cleanup if the shell was interrupted. The timer covers the successful retry
and checks only. A passing view test does not demonstrate login enforcement.

## Exercise point-in-time recovery and failback

Run `bash tests/postgres/pitr.sh`. It covers log replay to a recorded timestamp,
refusal of a missing log segment, fencing of the damaged writer and failback to
a rebuilt site. Two sites must never accept writes at once. Use the
[backup guide](../backup.md) for encrypted exports, settings and measured times.

## Assign responsibility and define success

| Role | Authority and evidence |
|---|---|
| Incident commander | Declare scope and affected realms, authorize isolation, record decisions and designate a separate cutover reviewer. |
| Database operator | Fence writers, preserve snapshots and logs, restore into isolation and record recovery point and integrity comparisons. |
| Security lead | Approve time-limited recovery access and key use, investigate compromise and validate revocations, tenant boundaries and audit continuity. |
| Service owner | Define critical journeys, recovery targets and observation window before the exercise. Verify canaries and approve return to service with security. |
| Recorder and privacy lead | Maintain a restricted UTC timeline, document data loss and coordinate authorized notices under the applicable incident policy. |

Provision scoped recovery credentials through an approved independent access
path. Record who granted access and when it expires. Do not waive identity
checks when the primary identity service is unavailable. Stop if authorization,
key custody or isolation cannot be confirmed.

Record approved **RPO** (maximum tolerated loss interval) and **RTO** (maximum
service interruption) per affected service before the drill. Neither target
has an approved value here. Use synchronized UTC clocks and record uncertainty.

- Mark the earliest confirmed service impact, including time before detection.
  Record the last contiguous verified commit recovered at or before that point
  using a transaction marker and log position. The interval between these times
  is the observed recovery-point gap. Separately reconcile all acknowledged
  writes through fencing, including writes accepted during degradation.
- Measure recovery time from first impact until all required journeys pass for
  the approved observation window after cutover. Include detection, approvals,
  restore, validation and routing. Report failback interruption separately.
- Example only. Impact at 10:00 UTC, verified data through 09:56 and service
  accepted at 10:35 imply a four-minute gap and 35-minute recovery time.
  Compare each against its approved limit. Missing markers, uncertain bounds
  or absent targets leave the gate unresolved. Never report unknown loss as zero.

## Recovery order and stop conditions

1. **Contain.** Pause writes, token issuance, background consumers and outbound
   notifications. Fence the original writer at the storage or network layer
   and independently verify that it cannot accept writes. Preserve immutable
   forensic copies. If fencing fails, keep the replacement offline.
2. **Choose a safe point.** Validate backup provenance, checksums, encryption
   access and transaction log continuity. For corruption or suspected intrusion,
   select a point before the first unsafe change. Quarantine suspect archives.
   If a log segment is missing, stop at the last verifiable point and escalate
   any loss beyond the approved limit. Never silently skip a gap.
3. **Restore in isolation.** Recreate trusted infrastructure and access controls
   before restoring the encrypted database and replaying logs. Verify schema
   and application compatibility before starting a service without external
   traffic or side effects. Keep signing keys under approved custody. Do not
   restore compromised credentials or re-enable retired keys.
4. **Reconcile security state.** Compare per-realm counts and integrity checks.
   Reapply verified disablements, deletions, credential resets and revocations
   after the recovery point. Invalidate uncertain sessions and refresh grants.
   Require fresh authentication and block affected accounts if their current
   state cannot be proved. Suppress duplicate deliveries and reconcile pending
   audit events before resuming consumers.
5. **Authorize cutover.** Require positive and negative canaries for login,
   exact redirects, issuer and audience checks, disabled principals, cross-realm
   isolation, logout and revoked tokens. Verify monitoring and audit delivery.
   Record independent security and service approvals, promote one writer and
   gradually route traffic. On a failed check, stop traffic and fence writes
   before deciding whether to retry. Never direct writes to a stale copy.

## Failback and review

Keep the recovered writer authoritative. Rebuild the former primary from
trusted media, replicate from the recovered writer and verify matching data,
schema, security controls and log positions. In an approved window, pause
writes, drain work and capture the final commit marker. Fence the recovered
writer, verify the rebuilt site contains that marker, then repeat validation
and authorization before switching. If parity fails, retain the current site
after confirming the other is fenced. If the rebuilt site has already accepted
writes, reconcile its changes before any reversal.

Record the candidate commit and image digest, scenario, operators, authorized
scope, timeline, approved targets, measured gaps, outstanding writes, canary
outcomes, failback decision and reviewer in the restricted incident record.
Keep keys, tokens and personal data out of logs. Revoke temporary access,
remove disposable copies under retention policy and preserve required evidence.

**Remaining release blockers** include approved objectives, an independent restore
at production size with encrypted logs, regional isolation, key recovery,
application-level authorization tests and a witnessed failback. Assign owners
and retest failures. Link restricted evidence in the
[release review record](release-review.md) before requesting independent review.
