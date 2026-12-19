# Offline migration conflict decisions (#192)

Run `python3 tools/migration/conflicts.py SOURCE.json TARGET.json DECISIONS.json`
on synthetic data only. Use the [version 1 projection](migration-compatibility.md)
with the complete pre-import inventory in target `observed` and the independent
callback registry in `clients`. All files must carry the same snapshot number.
Start with empty choices to count unresolved collisions.

```json
{
  "version": 1,
  "snapshot": 3,
  "choices": [
    {"realm":"east","kind":"user","id":"source1","action":"map","target":"dest"},
    {"realm":"east","kind":"client","id":"app","action":"skip"},
    {"realm":"west","kind":"role","id":"reader","action":"reject"}
  ]
}
```

Supply exactly one decision for each collision by realm, kind and source ID.
Users also collide on ASCII case-insensitive login within their realm.

- **skip** excludes a row. Skipping a client requires skipping its dependent
  roles too. A new dependent role blocks that plan.
- **map** proposes reusing the sole colliding record in the same realm and
  kind. The normalized login, exact client callback or role client ID must
  agree. A matching login alone cannot prove identity.
- **reject** blocks the entire proposal. Missing decisions also block it.

Output contains only aggregate counts. Exit 0 means every collision has a
nonblocking decision, 1 means blocked, and 2 means invalid or unavailable
inputs, including stale, duplicate or irrelevant decisions. Run
`python3 tests/conflicts.py` for repeatable CLI checks.

The checker trusts local inventory completeness and snapshot labels. It
does no network access, authorization, account linking or target writes.
Before any apply, require human migration and security review, verified
identity correspondence, realm authorization, an approved plan digest
and transactional revalidation of the inventory and source.
