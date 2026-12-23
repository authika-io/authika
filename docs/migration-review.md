# Review migration conflicts (#202)

Use synthetic version 1 projections with an authorized operator and a trusted
realm and snapshot. From the repository root in Bash, inspect the two
collisions between the sample plan and the pre-import inventory.

```bash
fixtures=tests/fixtures/migration
work=$(mktemp -d)
printf '%s\n' '{"version":1,"snapshot":7,"choices":[]}' > "$work/choices.json"
inputs=(east 7 "$fixtures/projection-rollback.json" "$fixtures/target-east.json" "$work/choices.json")
python3 -B -m tools.migration.review show "${inputs[@]}"
```

Exit 1 reports two unresolved collisions and one proposed creation. Check the
source references and callbacks independently. For this fixture only, both
existing records correspond to the same synthetic subjects.

```bash
cat > "$work/choices.json" <<'JSON'
{"version":1,"snapshot":7,"choices":[
  {"realm":"east","kind":"user","id":"u1","action":"map","target":"u1"},
  {"realm":"east","kind":"client","id":"c1","action":"map","target":"c1"}
]}
JSON
python3 -B -m tools.migration.review show "${inputs[@]}"
python3 -B -m tools.migration.review confirm "${inputs[@]}"
```

Paste the reviewed plan ID on stdin when confirm waits for input. Keep it
private. Confirmation reloads all files and binds the decisions, inventory,
realm and source. An unavailable file, scope mismatch, stale digest or apply
request returns exit 2. Restore trusted inputs and repeat review after changes.
An offline confirmation is ephemeral. It authenticates nobody and cannot
authorize writes. Use the [decision rules](migration-conflicts.md) and run
`python3 -B tests/migration_review.py` for repeatable checks.
