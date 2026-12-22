# Scoped role import rehearsal (#186)

Use Python 3.11+ and synthetic inputs. This offline planner resolves definitions
to [realm or client role keys](roles.md). It never creates roles, grants
memberships or accepts composite roles. The generic projection checker covers
client references only. This stricter role projection requires independently
approved mappings for every definition.

Save this example as `source.json` in a private directory. Use a normalized
list of Keycloak role definitions. The realm container uses the source realm
ID. Client containers use internal client IDs, not display names.

```json
{
  "version": 1, "snapshot": 3, "realm": "east", "realmId": "r1",
  "roles": [
    {"id":"a","name":"read","clientRole":false,"containerId":"r1","composite":false},
    {"id":"a","name":"read","clientRole":true,"containerId":"app","composite":false}
  ]
}
```

Save the following independent provisioning snapshot as `target.json`. The
authorized operator must supply a trusted realm mapping, active client
bindings and a least-privilege allowlist. Never derive this file from the
untrusted export. A matching revision checks consistency only. Local file
access and a realm argument cannot authenticate an operator.

```json
{
  "version": 1, "snapshot": 3, "realm": "east", "realmId": "r1",
  "targetRealm": "00000000-0000-0000-0000-000000000001",
  "clients": [
    {"source":"app","target":"00000000-0000-0000-0000-000000000002"}
  ],
  "allowed": [
    {"client":null,"id":"a","name":"read","target":"00000000-0000-0000-0000-000000000003"},
    {"client":"app","id":"a","name":"read","target":"00000000-0000-0000-0000-000000000004"}
  ]
}
```

From the repository root, replace the example paths with your private paths.

```sh
python3 -B -m tools.migration.roles east /private/source.json /private/target.json
python3 -B tests/migration_roles.py
```

Expect exit 0 and a `review_required` report with one role in each scope.
Change the client role name to `admin` or change the requested realm to
`west`. Expect exit 1 and only `blocked`, with no partial plan. Repeating an
unchanged request returns the same counts. Input files are limited to 1 MiB
each and lists to 10,000 rows. IDs and names use the existing ASCII migration
identifier profile. Unknown fields, duplicate keys, ambiguous mappings,
unsupported definitions and unavailable inputs block the whole plan.

The Python API returns sensitive scoped mappings in memory. Keep them out of
logs. Before any apply operation require human migration and authorization
review, authenticated plan approval, current role and client authority,
transactional scope checks and audit evidence. No live apply is implemented.
