# Public client import rehearsal (#185)

Use Python 3.11+ and synthetic inputs only. This offline planner maps enabled
public OpenID Connect clients to approved target UUIDs. It accepts a single
exact registered HTTPS callback on a reserved `.test` host. Confidential
clients, secret fields, unknown options, callback patterns and grants block
the entire rehearsal. No live registration, secret handling or role assignment
is enabled.

Save the following normalized projection as `source.json` in a private
directory. Each client carries references to its own client roles only.

```json
{
  "version":1,"snapshot":5,"realm":"east","realmId":"r1",
  "clients":[{
    "id":"a","clientId":"portal","enabled":true,"protocol":"openid-connect",
    "publicClient":true,"redirectUris":["https://portal.example.test/login"],
    "roles":[{"id":"read","name":"view"}]
  }]
}
```

A trusted operator supplies an independent `target.json` for exactly the
reviewed clients. Never populate it from the untrusted source. The clients and
allowed arrays use the same source IDs and target UUIDs as the scoped role
planner. Include client roles only. Bind registrations by internal source ID,
not by display name. Include empty role lists for clients with no roles and
omit their entries from allowed.

```json
{
  "version":1,"snapshot":5,"realm":"east","realmId":"r1",
  "targetRealm":"00000000-0000-0000-0000-000000000001",
  "clients":[{"source":"a","target":"00000000-0000-0000-0000-000000000002"}],
  "registrations":[{"source":"a","clientId":"portal","redirectUri":"https://portal.example.test/login"}],
  "allowed":[{"client":"a","id":"read","name":"view","target":"00000000-0000-0000-0000-000000000004"}]
}
```

Run from the repository root with the paths to those private files.

```sh
python3 -B -m tools.migration.clients east /private/source.json /private/target.json
python3 -B tests/migration_clients.py
```

Expect exit 0 with `review_required`, one client and one role. Try changing
the source callback path, the requested realm or the role name. Expect exit 1
with `blocked` only. Unreadable inputs, files over 1 MiB, arrays over 10,000
entries, duplicate bindings and mismatched revisions also stop planning.
Repeating a valid request gives the same mappings and writes nothing.

The API returns sensitive mappings in memory. Keep them out of logs. Realm
arguments and snapshots check consistency only. Live apply requires human
migration and authorization review, authenticated plan approval, current
ownership and status checks, and transactional revalidation of the full
registration and role policy.
