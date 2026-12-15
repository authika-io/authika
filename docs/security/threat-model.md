# Initial threat model (draft)
Assets: credentials, keys, tokens, sessions, tenant data, audit records, configuration and migration secrets. Trust boundaries: browser/native client, ingress, server, database, external IdP/notification providers, plugin sandbox, admin API and CI.
| Threat | Required control and test |
|---|---|
| Cross-tenant access | Trusted realm context, scoped queries and foreign keys; negative tests across realms |
| Code/token replay | One-time atomic consumption, PKCE, refresh reuse detection; concurrent replay tests |
| Redirect/issuer confusion | Exact allowlist and issuer/audience validation; malicious redirect and token fixtures |
| Credential stuffing | Rate limits, generic errors, vetted password hashing; abuse tests |
| Privilege escalation | Deny by default, explicit permissions, admin MFA; role matrix tests |
| Plugin compromise | Capability allowlist, isolation, resource limits; escape and timeout tests |
| Migration takeover | Trusted legacy proof, account linking safeguards, idempotency; collision tests |
| Supply chain compromise | Reviewed dependencies, pinned CI, SBOM, signing; release verification |
| Secret leakage | Redaction, no token/password logs, secret references; log scanning |
| Data loss | Encrypted backups, recovery drills and key lifecycle procedures |
This is not an audit. Expand with data flow diagrams, risk owners, residual risk and evidence before implementing identity features.
