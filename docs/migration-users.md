# Preview new Keycloak users (#184)

Run this offline rehearsal with Python 3.11+ from the repository root.
Use the checked-in synthetic discovery fixture only. An authorized operator
must provide the trusted realm, expected revision, proposed ID mappings and
complete existing account inventory for that realm. A command argument
cannot authenticate an operator.

```sh
work=$(mktemp -d)
cat > "$work/users.json" <<'JSON'
{
  "version": 1, "realm": "east", "snapshot": 7,
  "users": [{"realm":"east","source":"u1","target":"account1"}],
  "observed": [
    {"realm":"east","source":null,"target":"account0","username":"Birch"}
  ]
}
JSON
python3 -B -m tools.migration.users east 7 tests/fixtures/migration/keycloak-east.json "$work/users.json"
```

Expect one disabled account pending review. Each proposed source ID maps
to exactly one new target ID. Existing accounts without an upstream link
use a null source. An ID collision in either namespace, duplicate login
under ASCII case folding, unknown field, stale revision, foreign scope or
unreadable file blocks the batch with exit 1 and a fixed diagnostic.
No implicit linking or updates occur. Restore unavailable files or obtain
a fresh reviewed mapping before retrying. Never infer an empty inventory
from a missing target file.

The source uses the existing narrow Keycloak discovery profile. Only
enabled users with id, username and enabled fields are accepted.
Credential fields, even empty arrays, and federated identities block
discovery. Clients pass through structural validation only. This command
does not plan or approve them. Each file is limited to 1 MiB. Discovery
accepts up to 10,000 users and clients combined. The target accepts up to
10,000 mappings and 10,000 existing accounts.

The Python function `plan` returns a deterministic, private tuple of
disabled proposals. For a group plan at the same trusted snapshot, use
`[user.reference() for user in pending]` as its users array. Keep all
references and usernames out of logs. Only aggregate counts go to stdout.
No live accounts are written. Apply requires reviewed target models,
authorization, revalidation and human review. Credential migration and
activation require separate security review.

Run `python3 -B tests/migration_users.py` to verify scope, duplicate
detection, concurrent replay, unsupported credentials, redaction and
unavailable inputs.
