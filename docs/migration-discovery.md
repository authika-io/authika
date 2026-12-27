# Read-only user discovery (#181 and #199)

These Python 3.11+ adapters rehearse pagination and mapping offline. They
have no token acquisition or destination writes. The separate
[connector](migration-connector.md) adds HTTP reads. No upstream
version is certified. Never put credentials or identity exports in fixtures.

From the repository root, run this Bash example with a synthetic legacy page.

```bash
work=$(mktemp -d)
cat > "$work/pages.json" <<'JSON'
{"version":1,"snapshot":7,"pages":[
  {"version":1,"source":"legacy","issuer":"https://legacy.example.test",
   "realm":"east","snapshot":7,"status":200,"offset":0,"total":1,
   "items":[{"externalId":"u1","login":"Aster","active":true}]}
]}
JSON
python3 -B -m tools.migration.discovery legacy east 7 "$work/pages.json"
python3 -B tests/migration_discovery.py
```

Expect one user and review_required. The CLI supplies a simulated read
grant and clock and only prints aggregate counts. Missing, extra, malformed
or rejected pages print a fixed blocked status on stderr and exit 1.

## Version 1 contract

An authorized caller supplies a trusted Scope and a separate expiring Grant.
The adapter rechecks the grant before and after each page and before returning.
The injected get function receives the grant, a fixed relative path and query.
It owns the scoped credential and returns the page envelope above. No secrets
belong in Grant. The transport must attest the issuer, realm, immutable source
snapshot and total count independently. These fields are synthetic envelope
metadata, not a claim about a native Keycloak response.

| Source | Permission | Request and accepted user fields |
| --- | --- | --- |
| keycloak | view-users | GET /admin/realms/{realm}/users with first, max and briefRepresentation=true. Only id, username and enabled=true. |
| legacy | users:read | GET /v1/realms/{realm}/users with offset and limit. Only externalId, login and active=true. |

Use the fixed issuer https://keycloak.example.test or https://legacy.example.test
for the respective adapter. The canonical synthetic realm slug is the realm ID.
The caller must validate the source ID binding before supporting other formats.
Keep returned Account objects private. Each reference preserves issuer, realm,
user kind and immutable ID. A matching login alone never authorizes linking.

Read 1 to 10,000 users in pages of 100 with an exact final remainder. The
offline fixture has a 1 MiB limit. Duplicate IDs, case-insensitive login
collisions, disabled users, credentials, unexpected fields, redirects, expired
grants, denial, throttling or outages discard the entire batch. Restart from
offset zero with a fresh authorized grant and stable snapshot after recovery.
There is no automatic retry. Require human review of issuer trust, transport
security, credential custody, pagination consistency and target authorization
before connecting a live source or implementing apply.
