# Plugin permissions and version catalog (#265, #267)

The [extension decision](adr/0004-keys-and-extensions.md) and
[platform RFC](platform-rfcs.md) describe an isolated event transform.
This in-memory catalog stores metadata only. It never loads a guest,
executes a module, verifies a signature or opens host resources. The
[plugin runtime](plugin-runtime.md) adds those steps in a separate crate.

Provision one canonical catalog per realm and plugin UUID with a trusted
manager. Authenticate and authorize each operation externally. Check realm
and actor lifecycle on every access. Supply the expected catalog revision
under the same lock as the update. A missing verifier or host decision must
supply no approval. Never trust a module, request or stored manifest to grant
its own authority.

## Version changes

The exercise accepts host API 1 and event schema 1. A verified manifest
must bind the module digest, realm, plugin and version under the external
signature policy. Keep at most 64 immutable records. Reject duplicate digests,
reused versions, unknown schemas and publication below the high watermark.
Versions are monotonically increasing integers, independent of the catalog
revision used for concurrency. Successful publication activates the new
version and clears permissions. Failed publication preserves the old state.

Rollback needs fresh verification of an exact earlier, unrevoked record.
Revoking the active version disables the plugin until explicit rollback
or a new publication. Revoked digests cannot return under a new number.
There is no automatic fallback. To avoid stale authority, reapprove grants
after rollback, publication or revocation.

## Host request boundary

The sole grant is one transformation of a specific 1–4,096 byte event,
bound to realm, plugin, immutable manifest and event ID. The host resolves
the actual digest and event schema and measures the projection itself.
The model consumes the grant once before guest work. A separate authorized
decision is required for retry. Never log event contents or expose internal
identifiers. The only error is Denied. Filesystem, network, secrets, clock,
database and signing access are always denied.

Run `cargo test --locked -p iam-core --lib plugin_catalog::` for synthetic
scope, replay, capacity, compatibility, rollback and concurrent use checks.
Before runtime integration require human review of signing and revocation,
transactional storage, immutable artifact retention, cross-instance replay,
sandbox isolation, memory, fuel, timeout limits and output validation.
The event and catalog bounds are proposals. No runtime guarantee is implied.
