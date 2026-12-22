# Preview group nesting and direct memberships (#187)

Use this offline rehearsal with synthetic data from the repository root.
An authorized operator supplies the realm and a trusted mapping of source
IDs to proposed target IDs. The realm argument checks scope and grants no
permissions. Do not construct the target mapping from untrusted input.

```sh
work=$(mktemp -d)
cat > "$work/source.json" <<'JSON'
{
  "version": 1, "snapshot": 7, "realm": "east",
  "groups": [
    {"id":"g2","name":"Support","parent":{"realm":"east","id":"g1"},
     "members":[{"realm":"east","id":"u1"}]},
    {"id":"g1","name":"Operations","parent":null,"members":[]}
  ]
}
JSON
cat > "$work/target.json" <<'JSON'
{
  "version": 1, "snapshot": 7, "realm": "east",
  "groups": [
    {"realm":"east","source":"g1","target":"team1"},
    {"realm":"east","source":"g2","target":"team2"}
  ],
  "users": [{"realm":"east","source":"u1","target":"account1"}]
}
JSON
python3 -B -m tools.migration.groups east "$work/source.json" "$work/target.json"
```

Expect two groups, one nested group and one direct membership. The command
prints counts and a review status only. A refusal exits 1 with a fixed error.
Retry the same inputs after restoring unavailable files. On a revision
mismatch, obtain a fresh trusted mapping and review the plan again.

The source is a flat v1 projection with one optional parent per group.
Each reference includes its realm. Supply all groups in the mapping exactly
once. Each user and group mapping must be one-to-one within its own type.
Names use the existing ASCII identifier profile and must be unique among
siblings ignoring case. Files are limited to 1 MiB each, with up to 10,000
groups, 10,000 user mappings and 10,000 direct membership edges.

The Python function `map_groups` returns the complete plan in parent-first
order with translated parent and user IDs. Treat it as sensitive. No
membership inheritance, role grants, native Keycloak export parsing or
target writes are performed. Cycles, missing IDs, foreign references and
unknown fields block the whole plan. Any future apply path requires reviewed
target models, authorization, revalidation and human migration review.

Run `python3 -B tests/migration_groups.py` for concurrent retries, deep
nesting, cycles, collisions, scope, missing input and redaction checks.
