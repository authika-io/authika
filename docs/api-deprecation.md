# Public API deprecation (#303)

Proposed for maintainer approval. Authika is pre-alpha. No API is declared
stable or scheduled for removal here. This policy applies to explicitly
stable public server endpoints, methods, fields and documented behavior
starting with 1.0.0. Label previews and demos separately in each version's
reference and announce incompatible preview changes before upgrades.
Standalone SDK repositories own their package schedules.

## Notice and migration

1. The API maintainer inventories affected operations, SDKs and supported
   releases. Treat narrower input ranges, changed response semantics and
   new required fields as removals of the previous contract.
2. Ship the replacement alongside the old behavior. Publish a dated notice
   in both versioned API reference and release notes. Link the same notice
   from affected SDK guides. Include the operation and versions, reason,
   first deprecated release, earliest removal date and target release,
   owner, support route, synthetic before and after examples, migration
   steps, verification and rollback. Preserve notices in archived docs.
3. Keep the old behavior working for **at least 180 days** after the later
   of complete public notice and stable replacement availability. Count
   UTC dates from midnight, rounding partial start days up. A missing
   notice, unavailable replacement or material change to migration steps
   restarts the period when corrected. Announce extensions in every channel.
4. Remove only at a new major boundary (X.0.0) after the full window.
   Never backport a removal to a supported older line. Record final dates,
   versions, migration link and affected operations in the removal release.

## Synthetic notice example

The example API owner proposes retiring the optional `label` response field
on `GET /example` in favor of the clearer `display_name`. Affected versions
are 1.0.0 through 1.x. Both names ship together in 1.4.0 on 2028-01-02.
Complete notice takes effect on 2028-01-01. The earliest removal is
2028-06-30 in 2.0.0. Before upgrading the server, update readers from
`{"label":"Demo"}` to `{"display_name":"Demo"}`. Compare both values on
1.4.0 using synthetic realms. Keep the prior reader on 1.4.0 if they differ.
Report public migration problems through [support](../GOVERNANCE.md).

Use the offline schedule check with the first deprecated version, effective
notice date, effective replacement date, removal version and removal date.

```sh
python3 tools/release/deprecation.py 1.4.0 2028-01-01 2028-01-02 2.0.0 2028-06-30
python3 tests/deprecation.py
python3 tests/docs_site.py
```

## Removal review and recovery

- The release owner records the immutable candidate, public notices, supported
  versions and migration results in the [release review](security/release-review.md).
  The checker only validates calendar and final release version constraints.
  It cannot confirm publication, availability, approvals or client readiness.
- Require independent human review and a synthetic rehearsal against the last
  supported version and candidate. Verify allowed access in two realms,
  rejection across realms and with missing privileges, an upgraded reader,
  retired behavior and a tested return to a compatible safe build. Never
  redirect clients to a less restricted endpoint. Never put tokens, tenant
  identifiers, user data or private findings in notices or test evidence.
- Missing evidence, unresolved regressions or a failed rehearsal block removal.
  Defer it, restore compatible behavior if safe and repeat review. If restoration
  would reopen a security issue, contain it under the
  [incident procedure](security/incident-response.md), disclose privately
  under the [security policy](../SECURITY.md) and require a reviewed safe fix.
  An incident cannot grant an automatic release exception.

Stable contract inventory, actual migration evidence and independent sign-off
remain outstanding. A passing example alone cannot unblock production.
