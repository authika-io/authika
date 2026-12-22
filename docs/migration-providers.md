# Offline OIDC provider mapping (#189)

Use Python 3.11 or later from the repository root with synthetic files only.
The planner accepts a narrow projection of Keycloak OIDC providers. It does
not accept raw realm exports. No network discovery, broker activation,
credential copying or target writes occur.

An authorized operator supplies the realm and an independent, trusted
snapshot of the exact source aliases, available destination aliases,
issuers and client IDs approved for that realm. Never derive that approval
from the export. A realm argument alone cannot establish authorization.

## Try a synthetic mapping

```sh
job=$(mktemp -d)
cat > "$job/source.json" <<'JSON'
{"version":1,"snapshot":3,"realm":"east","identityProviders":[
  {"alias":"legacy","enabled":true,"providerId":"oidc",
   "config":{"issuer":"https://login.example.test/team","clientId":"demo"}}
]}
JSON
cat > "$job/target.json" <<'JSON'
{"version":1,"snapshot":3,"realm":"east","bindings":[
  {"sourceAlias":"legacy","targetAlias":"partner",
   "issuer":"https://login.example.test/team","clientId":"demo"}
]}
JSON
python3 -B -m tools.migration.providers east "$job/source.json" "$job/target.json"
```

Expect exit 0 with one disabled provider and one required secret. This
means the mapping is ready for review. The in-memory `plan` function
returns immutable records in destination alias order. Each retains the
realm, snapshot, source alias, target alias, issuer and client ID. Both
enabled and disabled sources produce disabled records requiring separate
secret provisioning. Keep these records private.

Use one to 256 bindings per snapshot and at most 1 MiB per file. Aliases
use lowercase realm slug syntax. Issuers require exact HTTPS URLs on
synthetic `.test` hosts with simple paths. Additional fields, including
secret values, secret references, mapper settings and endpoint overrides,
block the entire plan. Foreign scopes, stale snapshots, duplicate aliases,
unmatched bindings and unavailable files also return exit 1 with only
`{"status":"blocked"}`. Invalid argument count returns exit 2. Restore
the trusted inputs or obtain a new review before retrying.

## Activation boundary

Before any future apply, require reviewed migration and broker contracts,
authenticated realm authorization, fresh conflict checks, and explicit
approval bound to the exact plan. Provision a new client secret through a
separate realm-scoped secret manager and verify the binding, issuer,
callback registration and account-linking policy before enabling login.
The planner has no provisioning mechanism and cannot authorize activation.

Run `python3 -B tests/migration_providers.py` for mapping, rejection,
redaction, concurrency and outage recovery checks.
