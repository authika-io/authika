# Audit events and search

This in-memory model covers authentication outcomes (#142), administrator changes (#143) and realm-scoped search (#144). It has no public API. The trusted application resolves current accounts, event IDs, ownership and UTC time. Provision one authoritative journal per realm with separate ingestion and search principals. Deny missing or unavailable authorization on every call.

## Event version 1

Use a fresh event UUID, realm UUID, Unix timestamp in seconds and a success or failure outcome. A login success requires a local subject. A failed login can omit the subject to avoid collecting an attempted username. For administrative events record the local actor, target realm, target kind, target ID and a typed action. A failed administrative operation is still auditable. The writer is a trusted service distinct from the actor whose action it records.

The schema excludes free text, headers, IP addresses, passwords, email addresses and tokens. Treat the remaining pseudonymous IDs as personal data. Only login events produce an analytics projection containing the event ID, realm, UTC day and outcome category.

Agent activity is an additive event kind in version 1. It records the agent, the accountable person, the exact permission and whether the event describes a decision or an execution. The actor filter matches either identity. The [agent guide](agent-identities.md) explains the two phases. The synthetic webhook notice cannot describe this kind, so that exercise refuses it.

## Delivery and retrieval

Serialize writes. A trusted idempotent sink must accept a new event before it becomes searchable. Identical retries within retention return a duplicate result. Changed payloads with the same ID conflict. A failed sink or a full 4,096-record journal refuses new events. Callers must surface these failures and coordinate delivery with the protected mutation.

Search in ascending ingestion order. Filter by event class, outcome, action, actor or target. Request 1–100 rows and pass the previous page's private cursor with the same filter. It pins the journal instance and last visible sequence. Later writes do not enter the result set. Expired events disappear even while paginating. Never serialize this cursor directly to a client.

Choose a rehearsal retention window of 1–90 days. The exact deadline is exclusive. Advance the clock from a trusted scheduler even on inactive realms. Reads and writes also prune expired rows and reject clock regression.

Run `cargo test --locked -p iam-core --lib audit_events::`. These tests cover realm and privilege mismatches, redacted projection, missing evidence, sink failure, concurrent replay, conflicting content, cursor isolation and expiry. Live integration still needs reviewed authorization, an atomic outbox, durable protected storage, approved retention and erasure policy, and operational alerts.
