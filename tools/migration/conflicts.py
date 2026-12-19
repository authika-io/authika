"""Offline conflict decisions for synthetic migration projections."""
import json
import sys
from collections import Counter

if __name__ == "__main__":
    sys.dont_write_bytecode = True

if __package__:
    from .preview import load, preview, require, rows
else:
    from preview import load, preview, require, rows


def index(records):
    values, logins = {}, {}
    for realm, kind, key, value in rows(records):
        scoped = realm, kind, key
        require(scoped not in values)
        if kind == "user":
            value = value.lower()
            require((realm, value) not in logins)
            logins[realm, value] = scoped
        values[scoped] = value
    return values, logins


def resolve(source, target, decisions):
    """Return redacted counts only. No decision can update an existing row."""
    require(set(target) == {"version", "snapshot", "clients", "observed"})
    require(set(decisions) == {"version", "snapshot", "choices"})
    require(decisions["snapshot"] == source["snapshot"] == target["snapshot"])
    # Preserve the independent callback and role checks. Observed rows are
    # pre-import inventory, so reconciliation belongs after a future apply.
    registry = {k: v for k, v in target.items() if k != "observed"}
    require(not preview(source, registry)["errors"])
    incoming, _ = index(source["rows"])
    existing, logins = index(target["observed"])
    choices = decisions["choices"]
    require(isinstance(choices, list) and len(choices) <= len(incoming))
    pending = {}
    for item in choices:
        require(isinstance(item, dict) and all(isinstance(v, str) for v in item.values()))
        action = item.get("action")
        require(action in ("skip", "map", "reject"))
        fields = {"realm", "kind", "id", "action"}
        require(set(item) == (fields | {"target"} if action == "map" else fields))
        key = item["realm"], item["kind"], item["id"]
        require(key in incoming and key not in pending)
        pending[key] = item

    counts = Counter(create=0, skip=0, map=0, reject=0, unresolved=0)
    skipped = set()
    for key, value in incoming.items():
        realm, kind, _ = key
        candidates = {key} if key in existing else set()
        if kind == "user" and (realm, value) in logins:
            candidates.add(logins[realm, value])
        if not candidates:
            counts["create"] += 1
            continue
        choice = pending.pop(key, None)
        action = choice["action"] if choice else "unresolved"
        if action == "map":
            destination = realm, kind, choice["target"]
            # Never merge two accounts or change an existing callback or role.
            require(candidates == {destination} and existing[destination] == value)
        if action == "skip":
            skipped.add(key)
        counts[action] += 1
    require(not pending)  # No speculative choices for absent conflicts.
    for key, client in incoming.items():
        realm, kind, _ = key
        if kind == "role" and (realm, "client", client) in skipped:
            require(key in skipped)
    return {"counts": counts, "blocked": bool(counts["reject"] or counts["unresolved"])}


def main(args):
    try:
        require(len(args) == 3)
        report = resolve(*(load(path) for path in args))
    except (ValueError, OSError, RecursionError):
        print('{"errors":["invalid or unavailable conflict plan"]}')
        return 2
    print(json.dumps(report, sort_keys=True))
    return int(report["blocked"])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
