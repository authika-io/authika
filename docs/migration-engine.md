# Rehearse a complete realm migration (#180)

Use the version 1 synthetic export and independently maintained target
allocation below. Never pass production data. Run in Bash from the repository
root with Python 3.11 or later.

```bash
fixtures=tests/fixtures/migration
work=$(mktemp -d)
inputs=(east "$fixtures/bundle-source.json" "$fixtures/bundle-target.json")
python3 -B -m tools.migration.engine "${inputs[@]}" > "$work/previous.json"
python3 -B -m tools.migration.engine "${inputs[@]}" "$work/previous.json"
```

The sample proposes one realm, one disabled user, a department, one group
membership, one public client, two role definitions and a disabled provider.
Only counts, snapshot, review status and a plan digest leave the process.
Keep the digest private. A matching checkpoint indicates a repeatable preview,
never operator authentication or approval.

## Adapter contract

Both files use the same schema version, snapshot, realm slug and source realm
ID. The caller supplies authorized scope and a trusted target. The source
contains projected settings, users, attributes, groups, clients, roles and
providers. The target reserves IDs and provides an inventory, registrations
and permitted mappings. All seven sections are required by this full example.
Use the individual planners for smaller projections.

1. Check the [realm allocation](migration-realms.md) and settings. The complete
   rehearsal requires an active source. Disabled realms cannot stage users.
2. Resolve [users](migration-users.md), require exactly one [profile row](migration-attributes.md)
   per account and pass their scoped source references to [groups](migration-groups.md).
3. Resolve [role definitions](migration-roles.md) against the full allowlist.
   [Clients](migration-clients.md) must consume exactly the client-scoped subset.
4. Stage [providers](migration-providers.md) disabled, leaving secrets outside
   the plan. No roles are granted and no accounts are activated.

The digest binds the adapter version and both complete parsed inputs. Array
order matters. On interruption, rerun with the previous complete report.
The command recomputes all mappings and rejects any mismatch, invalid file
or unresolved link with exit 1. Review changed inputs independently and save
a fresh report. For incremental counting use the separate [SQLite checkpoint
CLI](migration-compatibility.md). Neither command writes identities.

Run `python3 -B tests/migration_engine.py` for concurrent replay, changed
allocations, broken references, unavailable inputs and redacted output.
Live apply requires approved target adapters, actor checks and a separate
review of migration and credential handling.
