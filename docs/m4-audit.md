# Audit retention, integrity, export and SIEM

These in-memory models extend the [audit journal](m2-audit-events.md) for one
realm. They have no public API. The trusted application authenticates callers,
supplies UTC seconds and serializes access.

## Retention and legal holds (#230)

Provision a custodian with `Journal::with_custodian`. This person can neither
write events nor run ordinary searches. Without one, the policy is fixed.

- Choose 1 to 90 days. The deadline is exclusive. Shortening the period erases
  newly expired records before the call returns. Lengthening it never makes an
  expired record visible again.
- A hold preserves a time range, optionally for one actor, agent or target. It
  cannot recover records that expired earlier. Overlapping holds are independent.
- Held records leave ordinary search and export once they expire. Only the
  custodian can read them, by hold ID.
- Every change names the current policy revision. A stale one conflicts.

Held records use journal capacity. When it is full the journal refuses new
events, so alert on `Unavailable`. Agree the periods, hold procedure and
erasure duties with legal and privacy reviewers before live use.

## Tamper evidence (#231)

`Chain` links each event to the previous one with SHA-256. `verify` compares
stored records with two trusted checkpoints and reports the first position that
is missing, altered, reordered or unexpected.

A chain cannot stop a change. Someone able to rewrite all records can recompute
it. Send checkpoints on a schedule to storage that the record store's
administrators cannot write. Events after the latest checkpoint have weaker
protection. Verify from a later trusted checkpoint after retention erases a
prefix. Do not erase the middle of a chain that you still need to verify, which
means a subject-specific hold leaves records that must be checked individually.

The store must insert atomically and refuse a repeated realm and sequence.
After a failed or uncertain write, reload with `Chain::resume` before the next
append. A failed check must stop ingestion and start incident response.

## Export (#229)

`Journal::export` asks the application to authorize the exact caller, then
returns JSON Lines and a manifest with the range, record count, last sequence
and digest. It refuses a range that reaches into erased history, because the
result would be silently incomplete. Completeness means every event accepted up
to `through`. Events refused at capacity or not yet delivered are absent.

Agent events name the accountable person as the actor and add the agent, audience
and phase. Exports contain pseudonymous actor, agent and target IDs. They contain no credentials,
addresses or free text. On Unix, `store` writes a new 0600 file and requires a
directory closed to other users. It does not encrypt. Keep the manifest apart
from the file and check both with `load`. The digest detects damage and is not a
signature. Record each export attempt as an administrative event.

## SIEM forwarding (#232)

`Forwarder` queues schema `authika.audit.siem/1`, which omits every actor,
agent, subject, audience and target ID. Each record carries its realm, event ID, time, class and
outcome, plus the action and target kind for administrative and agent events.
Agent events also carry their phase.

Delivery is at least once and in order, in batches of up to 100. The receiver
must deduplicate on the event ID. Retries wait from 1 second up to 5 minutes and
never drop a record. A full queue refuses events, so the outbox must keep them.
A permanent rejection halts forwarding until an operator resumes it. No network
client is included. Review egress, TLS and credentials before adding one.

## Verification

Run `cargo test --locked -p iam-core --lib audit_events::`. The tests use
synthetic events and cover denied and foreign callers, malformed input,
concurrent use, outage and recovery. They do not test a database, several
replicas or a real SIEM. Cryptographic use and erasure need human review.
