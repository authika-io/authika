# User attribute mapping (#188)

Use synthetic data and trusted realm and snapshot arguments. The command
checks scope without authenticating the operator. Run from the repository root.

```sh
printf '%s\n' '{"version":1,"realm":"east","snapshot":3,"users":[{"id":"u1","attributes":{"displayName":[" Aster "]}}]}' > synthetic-profile.json
python3 -B -m tools.migration.attributes east 3 synthetic-profile.json
python3 -B tests/migration_attributes.py
```

The example reports one user and one field. The in-memory map uses realm
and source ID together. Missing fields mean no change, never deletion.
Only single string arrays are accepted. Display names lose outer whitespace.
Department and support references are copied exactly. The corresponding
Profile fields are display_label, department and support_reference with
128, 64 and 32 UTF-8 byte limits. References allow ASCII letters, digits
and hyphens. Unknown keys including claims, roles and credentials block
the entire projection, as do duplicate IDs, controls and invalid values.

Keep the in-memory values private. Only aggregate counts go to stdout.
No identities are written. A future writer must resolve the scoped target,
verify manager authority and review the plan before applying fields.
