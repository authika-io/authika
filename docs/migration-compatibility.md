# Keycloak migration compatibility — proposed contract

## Try a migration without writing identities

**No upstream Keycloak release is certified for import.** Only the synthetic
single-realm JSON subset below and Authika target schema version 1 are tested.
The snapshot number is a target revision, never a Keycloak version. The
commands on this page never write identities. Separate synthetic exercises cover
[HTTP reads](migration-connector.md), [reviewed apply and rollback](migration-apply.md)
and [first login](migration-first-login.md). Use generated data
only. A real export can contain credentials even when users are disabled.

From the repository root with Python 3.11 or later, run the following as an
operator authorized for the synthetic east realm.

```bash
fixtures=tests/fixtures/migration
python3 -B -m tools.migration.cli discover east "$fixtures/keycloak-east.json"
python3 -B -m tools.migration.cli dry-run east "$fixtures/keycloak-east.json" "$fixtures/target-east.json" --snapshot 7
```

Expect two records and a plan ID on the second command. Keep that ID private.
No checkpoint is needed. Try snapshot 8 or realm west with the same files.
The CLI should refuse with exit 1 and no plan. Restore the matching inputs
and rerun discovery before reviewing a new plan. Never edit a revision to
force a match. See the offline CLI section for counting and recovery.

### Rehearse rollback

A dry run leaves nothing to undo. To practice recovery separately, use this
Python session with a simulated receipt for one created user. The function
returns a new snapshot. The existing west user and original input survive.

```pycon
>>> from tools.migration.preview import Record, simulate_rollback
>>> east, west = ("east", "user", "u1"), ("west", "user", "u1")
>>> receipt = {east: Record("Aster", 1, "demo")}
>>> current = receipt | {west: Record("Aster", 1, None)}
>>> after = simulate_rollback("demo", receipt, current, set(), realm="east")
>>> after == {west: current[west]} and east in current
True
>>> changed = current | {east: Record("Aster", 2, "demo")}
>>> simulate_rollback("demo", receipt, changed, set(), realm="east")
Traceback (most recent call last):
...
ValueError: missing or changed record

```

On refusal preserve the receipt, check revisions and references with the
realm owner, and stop. Never delete records by matching usernames. Run
`python3 tests/migration_fixtures.py` to verify this example and the
cross-realm, concurrency and refusal cases.

Read-only discovery and dry run precede any writes. No real identity data in fixtures. M1 persistence and security review are prerequisites for implementation.

| Source | Target | Dry-run behavior |
|---|---|---|
| Realm | Realm | Map source ID to target UUID; reject ambiguous names |
| User | Realm user | Preserve source reference; flag duplicate normalized identifiers |
| Client | Realm client | Validate redirect URIs and client type; never export secrets in reports |
| Realm/client role | Scoped role | Preserve scope; reject unresolved references |
| Group | Proposed group mapping | Report unsupported nesting until reviewed |
| Credentials, sessions, keys | Not automatically imported | Explicit unsupported status; no silent conversion |
| Broker and custom flow | Review required | Report unsupported configuration; never weaken authentication |

## Synthetic acceptance fixtures
| Fixture | Expected result |
|---|---|
| Two realms each with user alice | Separate target mappings; no cross-realm references |
| Duplicate identifier within one realm | Conflict; no writes |
| Client with unresolved role | Blocking diagnostic |
| Unsupported credential type | Explicit unsupported diagnostic, no password data |
| Same export twice | Identical mapping plan given identical target snapshot |
| Target changes after dry run | Stale plan rejected |
| Interrupted apply | Resume only from recorded committed checkpoints |

## Reconciliation and rollback
Record source fingerprint, target snapshot version, mapping decisions, counts and redacted diagnostics. Dry run must perform zero target writes. Apply requires explicit approval of the plan digest and revalidation of target state. Reconcile by realm and object type; report missing, extra and conflicting records. Rollback may remove only objects created by the migration and must refuse deletion when subsequent changes or references make it unsafe. Never overwrite existing credentials or keys. JIT migration requires a separate threat model and review.

## Discovery, cutover and just-in-time proof

Use a read-only service account restricted to the approved source realm.
Page over an allowlist of metadata fields. Reject unknown schema versions,
interrupted pagination and changing source snapshots. Never request credential
exports. Index mappings by source issuer, realm ID, object kind and immutable
source ID. Resolve roles after clients and users. Freeze writes for final delta,
reconcile counts and exact mapped IDs before switching a canary client.
On mismatch stop imports, restore routing to the source, revoke target sessions
and retain the checkpoint ledger for review. Keep source accounts intact.

For JIT, redirect to an allowlisted legacy issuer via code and S256. Bind state,
nonce, tenant and client to a short-lived single-use transaction. Verify signature,
issuer, audience, freshness and required assurance before atomically claiming
the mapped subject. Never link by email or accept a forwarded password. The
maintainer chose one exception, the [password check](migration-first-login.md)
against a pinned legacy service. It still needs security review. Reject
conflicts, disabled accounts, stale mappings and weaker MFA. Require fresh
enrollment before disabling the legacy link. Rollback restores routing only
after confirming the source still enforces equivalent assurance.

Run `python3 tests/migration.py` for a read-only synthetic mapping exercise.
It uses ASCII logins and a projected schema. Live discovery and JIT require
separate review and do not run in this fixture.

### Scope of the synthetic checks

The fixture models one trusted source issuer. Each client has one approved
callback in an independent target registry keyed by realm and client ID.
Require an exact match, including path and query. Reject unregistered clients,
wildcards, userinfo, fragments and callbacks registered to a different realm.
Importing an unfamiliar callback requires separate registration review.

Reconciliation compares the same scoped projection on both sides. Equal counts
can conceal substitutions, so report missing, extra and conflicting keys without
including user values. An approved plan is distinct from a creation receipt.
Only a committed receipt containing the run ID, created keys and revisions can
supply rollback candidates. The fixture returns an ordered proposal, with roles
before clients. A changed revision, missing row, foreign owner or surviving
reference blocks the entire proposal. A live adapter must load the trusted
receipt and complete dependency graph itself and recheck them inside the
transaction that performs removal. No live deletion occurs in these tests.

## Scoped rollback simulation (#195)

Pass the trusted realm separately from the creation receipt. For that realm,
the receipt must contain exactly the keys still attributed to the requested
run. The receipt and current records must agree on values, owners and positive
integer revisions. The caller must supply a complete snapshot and external
reference set. An unavailable set is never interpreted as an empty set.

`simulate_rollback` validates the snapshot and returns a copy without the
approved records. Independent previews of the same snapshot are repeatable.
Retrying on the resulting snapshot fails because the receipt no longer
matches. After a denial, reload trusted data and resolve references through
review. Never edit a receipt to force a match. Keep snapshots out of logs.
Run `python3 tests/migration_fixtures.py` for synthetic recovery checks.
This model provides no live transaction or authorization service.

## Offline projection checker

Run `python3 tools/migration/preview.py source.json target.json` with Python
3.10 or later. Use synthetic metadata only. Never pass a raw Keycloak export.
The first file contains the source projection and the target snapshot number
used when planning.

```json
{
  "version": 1,
  "snapshot": 3,
  "rows": [
    {"realm":"east","kind":"user","id":"1","value":"Alice"},
    {"realm":"east","kind":"client","id":"2","value":"https://app.example.test/login"},
    {"realm":"east","kind":"role","id":"3","value":"2"}
  ]
}
```

Supply the current snapshot and approved clients independently from a trusted
target. Never derive the approved list from the export.

```json
{
  "version": 1,
  "snapshot": 3,
  "clients": [
    {"realm":"east","kind":"client","id":"2","value":"https://app.example.test/login"}
  ]
}
```

Optionally include `observed` in the target file with the same record shape
as `rows`. This compares the entire scoped projection after migration.
An empty array means no records exist. Omission skips reconciliation.
User values are ASCII logins, role values are same-realm client IDs and
client values are simple HTTPS URLs with lowercase DNS names. Ports, queries,
fragments, escapes and wildcard callbacks are outside this projection.
Inputs are limited to 1 MiB per file and 10,000 rows per array. Duplicate
JSON keys and unknown fields are rejected.

The command reads two files and prints counts and fixed diagnostics without
identifiers. Exit 0 means the supplied checks passed, 1 means a conflict or
stale snapshot, and 2 means invalid input or usage. It cannot verify the
origin or freshness of supplied files, authorize a cutover or modify a target.

### Discover one synthetic Keycloak realm

Run `python3 tools/migration/preview.py --keycloak 3 realm.json target.json`
using the target example above. The number is the independently recorded
target snapshot at discovery. The checker converts the following synthetic
realm in memory and applies the same registration and reconciliation checks.

```json
{
  "id": "east",
  "realm": "east",
  "enabled": true,
  "users": [{"id":"1","username":"Alice","enabled":true}],
  "clients": [{
    "id":"2",
    "clientId":"web",
    "enabled":true,
    "protocol":"openid-connect",
    "publicClient":true,
    "redirectUris":["https://app.example.test/login"]
  }]
}
```

All displayed fields are required. The realm ID must equal the canonical
realm name. Each enabled public OIDC client must have one callback and a
unique clientId. Target registration uses the immutable client id. The
clientId is checked for uniqueness only. No account or client is provisioned.

Unsupported fields anywhere in this profile, including credentials, keys,
roles or client secrets, block the whole export with exit 1 and a fixed
diagnostic. Malformed JSON and invalid snapshot arguments return 2. Never
supply real identity data or strip security fields from a real export to
force a pass. No projection, filename or supplied field is printed.

## Reusable synthetic scenarios (#203)

Run from the repository root with Python 3.10 or later.

```sh
fixtures=tests/fixtures/migration
python3 tools/migration/preview.py --keycloak 7 "$fixtures/keycloak-east.json" "$fixtures/target-east.json"
python3 tests/migration_fixtures.py
```

The example should return two records with no errors and zero differences.
Each target includes an independent callback registration and a projected
post-migration snapshot. The test suite checks temporary copies before and
after execution and matches entire reports to detect unexpected disclosure.

| Input pair or change | Expected result |
|---|---|
| East and west exports against matching targets in parallel | Both pass, including a repeated read of east |
| Swap targets without changing login, object IDs or callback | Reject the other realm's registration |
| keycloak-duplicate with target-east | Block a case-insensitive login collision |
| keycloak-credential with target-east | Reject the entire export without printing the synthetic marker |
| projection-missing-client with target-east | A west role cannot reference the east client |
| Snapshot 6 or absent target | Report stale state or invalid input respectively |
| projection-rollback with a simulated receipt | Reject the wrong run, changed revision or external reference. On unchanged state propose roles before clients and preserve west |

Role relationships use projected rows because the narrow Keycloak discovery
profile blocks role exports. The rollback test constructs an in-memory receipt
for a hypothetical committed run. Never use a source export as proof of
ownership. The tests exercise parallel reads only. Transactional concurrency,
write authorization and restoration against a live database require separate
review before any real migration.

## Local preview audit (#196)

On POSIX systems, use a private working directory on a filesystem that supports
hard links. The following example creates one event for a synthetic preview.

```sh
root="$PWD"
fixtures="$root/tests/fixtures/migration"
(
  cd "$(mktemp -d)" || exit 1
  python3 "$root/tools/migration/preview.py" --audit east-run.jsonl --keycloak 7 \
    "$fixtures/keycloak-east.json" "$fixtures/target-east.json" &&
    cat east-run.jsonl
)
```

Choose a fresh filename for each run. Use 1–80 letters, digits, underscores
or hyphens followed by `.jsonl`. A preexisting name, symlink, invalid path
or publication failure returns 2 and suppresses the preview report. The
checker never overwrites a journal. Omitting `--audit` keeps checks read-only.

Each private file contains one JSON line with a random event ID, UTC time,
schema version, preview action, approval state and outcome. Source realm
ordinals start at one in order of appearance and apply only within that
event. Counts include rejected records when the projection passed structural
validation. Unsupported exports and invalid inputs have no trusted scope.
The file excludes raw names, identifiers, paths and diagnostics. Counts
can still reveal sensitive information. Keep these files private and use
synthetic inputs only.

Standalone preview approval always reads `not_requested`. The checker has no authenticated
reviewer or apply operation. The local owner can change or remove these
files. Before enabling writes, require human security review of authenticated
approval bound to a plan digest, persistent realm identity, access controls
and durable storage of approval and apply outcomes.

Run `python3 tests/migration.py` and `python3 tests/migration_fixtures.py`
to verify scope separation, redaction, duplicate destinations, malformed
input, missing files and rejection of symlinks.

## Resume synthetic preview counts (#193)

Run `python3 tests/checkpoints.py` from the repository root. The test uses
the rollback projection and an independently registered east callback. It
interrupts a transaction after inserting counts, retries concurrently and
checks that missing, changed and out-of-scope inputs cannot advance the job.

For a trusted offline caller, `tools.migration.checkpoints.start` takes a
fresh ledger path, a version 1 projection path, a target snapshot path and
the authorized realm. Use pathlib paths in a private local directory with
SQLite locking. Keep the two input files immutable throughout the job.
Call `resume` with the same arguments and the last returned committed row
count. Repeat until committed equals total. The default batch is 100 rows.
Retry a lost response with the previous cursor. A replay returns current
progress without adding another batch. A future cursor fails.

Each call revalidates the full projection. The fingerprint covers the realm,
ordered source rows, target snapshot and registrations. A changed input
requires a new preview and ledger. Each transaction commits batch counts by
kind and the next cursor together. A failed initialization may leave an empty
file. Preserve failed ledgers for inspection and choose a new path. Protect
the fingerprint and counts as sensitive metadata.

This exercise counts synthetic records only. File ownership and a trusted
caller supply the authorization boundary. The ledger cannot attest to an
approved plan or serve as a creation receipt. Before live use, require human
review of migration authorization and atomic target writes with receipts,
including revalidation of the approved plan and current snapshot in the
target transaction.

## Reconcile a synthetic realm (#194)

Use one invocation per authorized realm in a private offline workspace.
The first command below should pass. The second exits 1 because the
expected role is missing from the observed snapshot.

```sh
fixtures=tests/fixtures/migration
python3 tools/migration/preview.py --reconcile east --keycloak 7 "$fixtures/keycloak-east.json" "$fixtures/target-east.json"
python3 tools/migration/preview.py --reconcile east "$fixtures/projection-rollback.json" "$fixtures/target-east.json"
```

With `--reconcile REALM`, supply a complete `observed` array. The checker
rejects omitted observations and foreign realms anywhere in the source,
registration list or observations with exit 2. A stale snapshot or blocked
plan yields no comparison. For valid inputs, `by_kind` counts expected,
observed, missing, extra and conflicting rows separately for users, clients
and roles. A changed value at the same scoped ID counts as conflicting.
A substituted ID counts as both missing and extra. The separate
`unresolved_clients` count measures observed roles without an observed
client, even if the role itself matches. Avoid adding that count to row
differences because the same problem can affect both totals.

Repeat reads have no target effects. Treat counts as sensitive. The realm
argument checks scope consistency only. A trusted operator must enforce file
access and obtain authorized, complete snapshots. Live reconciliation,
cutover and target writes require independent migration and security review.
Run `python3 tests/migration.py` for repeated comparisons, substitutions,
broken references, stale or absent inputs, scope mismatch and redaction.

## Local checkpoint audit (#196)

Each new private counting ledger belongs to a single fingerprint that binds
the validated realm, export and target. Its events table records UTC time,
cursor, action and outcome. Start records confirmed for a matching Keycloak
plan ID or not_requested for the projection API. Confirmation is a local
operator acknowledgement only. No actor identity is inferred.

A count event commits with the batch and cursor. Replays produce no duplicate
event. An unavailable event table or a mismatch between the latest event and
job cursor stops recovery. Preserve older ledgers without events for review
and start a new counting job after checking the inputs again. No automatic
backfill is possible because prior confirmations cannot be reconstructed.

Rejected requests do not change the ledger. Local events cannot prove who
made a request or detect all tampering. Production approval, denied-attempt
logging and durable audit retention still require security review.
Run `python3 tests/checkpoints.py` and `python3 tests/migration_cli.py`.

## Offline migration CLI (#201)

Use Python 3.11+ from the repository root with synthetic Keycloak fixtures.
Run as an authorized operator with a trusted, private local directory. The
realm argument limits scope. It cannot grant permissions. The CLI has no
network client or target write mode.

```bash
fixtures=tests/fixtures/migration
job=$(mktemp -d)
cli=(python3 -B -m tools.migration.cli)
inputs=(east "$fixtures/keycloak-east.json" "$fixtures/target-east.json" --snapshot 7)
"${cli[@]}" discover east "$fixtures/keycloak-east.json"
"${cli[@]}" dry-run "${inputs[@]}"
```

Dry run prints the count-v1 operation, target snapshot, user and client
counts, total records and plan ID. It creates no ledger and writes neither
input. Object key order and spacing are ignored. Array order matters for
checkpoint positions. A stale snapshot or missing target produces no plan.

Check the export, target, snapshot and record count before copying the
returned plan ID into the approval prompt. The ID binds the full parsed
inputs and realm to this counting job. Treat it as sensitive metadata.
It records explicit confirmation and does not authenticate a reviewer.

```bash
read -r -p "Reviewed plan ID: " plan
"${cli[@]}" start "${inputs[@]}" --ledger "$job/counts.db" --approve "$plan"
"${cli[@]}" resume "${inputs[@]}" --ledger "$job/counts.db" --expected 0 --batch-size 1
"${cli[@]}" resume "${inputs[@]}" --ledger "$job/counts.db" --expected 1
```

Each resume commits at most one batch. Use the returned committed count
as the next expected cursor. After interruption retry the same cursor.
A replay returns current progress. Stop when committed equals total.
A changed input requires a new review and a fresh ledger. Never use an
untrusted ledger. Exit 1 indicates refusal or unavailable input and exit
2 indicates invalid arguments. Run `python3 tests/migration_cli.py` for
recovery, concurrent replay, redaction and approval checks. Applying any
migration still requires a reviewed target contract and authorization.

## Maximum-size counting benchmark (#204)

Run `python3 -B tests/migration_volume.py` on Linux. CI runs this on both
architectures. The test generates 10,000 synthetic users, refuses 10,001
and a foreign realm, then launches a new CLI process per batch. It retries
a lost response across a missing target file and checks that four committed
batches account for every user exactly once. Target bytes must stay unchanged.

The 128 MiB regression budget covers the largest child process RSS. Each
batch still loads and validates the entire bounded export. Throughput counts
unique records per wall second including process starts, outage and replay,
excluding setup and approval. Replay latency measures the successful retry.
Timings depend on the runner and are informational. This measures offline
counting only. It cannot predict database import or network performance.
