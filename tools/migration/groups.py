"""Offline v1 group projection. Requires trusted scope and target ID mappings."""
from collections import defaultdict, deque
from dataclasses import dataclass
import json
import sys

from .preview import IDENTIFIER, REALM, load, require


@dataclass(frozen=True, repr=False)
class Group:
    realm: str
    source: str
    target: str
    name: str
    parent: str | None
    members: tuple[str, ...]


def _identifier(value):
    require(isinstance(value, str) and IDENTIFIER.fullmatch(value))
    return value


def _reference(ref, realm):
    require(isinstance(ref, dict) and set(ref) == {"realm", "id"} and ref["realm"] == realm)
    return _identifier(ref["id"])


def _mapping(rows, realm):
    require(isinstance(rows, list) and len(rows) <= 10000)
    result = {}
    targets = set()
    for row in rows:
        require(isinstance(row, dict) and set(row) == {"realm", "source", "target"})
        require(row["realm"] == realm)
        source, target = _identifier(row["source"]), _identifier(row["target"])
        require(source not in result and target not in targets)
        result[source] = target
        targets.add(target)
    return result


def map_groups(realm, source, target):
    """Return a complete parent-first plan. Never infer inherited memberships."""
    require(isinstance(realm, str) and REALM.fullmatch(realm))
    for obj, keys in ((source, {"groups"}), (target, {"groups", "users"})):
        require(isinstance(obj, dict) and set(obj) == {"realm", "version", "snapshot"} | keys)
        require(type(obj["version"]) is int and obj["version"] == 1 and obj["realm"] == realm)
        require(type(obj["snapshot"]) is int and 0 <= obj["snapshot"] < 2**63)
    require(source["snapshot"] == target["snapshot"])
    groups = _mapping(target["groups"], realm)
    users = _mapping(target["users"], realm)
    rows = source["groups"]
    require(isinstance(rows, list) and 0 < len(rows) == len(groups))

    children = defaultdict(list)
    planned = {}
    siblings = set()
    memberships = 0
    for row in rows:
        require(isinstance(row, dict) and set(row) == {"id", "name", "parent", "members"})
        key = _identifier(row["id"])
        require(key in groups and key not in planned)
        name = _identifier(row["name"])
        parent = None if row["parent"] is None else _reference(row["parent"], realm)
        require(parent is None or parent in groups)
        sibling = (parent, name.lower())
        require(sibling not in siblings)
        siblings.add(sibling)
        children[parent].append(key)

        require(isinstance(row["members"], list))
        memberships += len(row["members"])
        require(memberships <= 10000)
        members = set()
        for ref in row["members"]:
            user = _reference(ref, realm)
            require(user in users and users[user] not in members)
            members.add(users[user])
        planned[key] = Group(realm, key, groups[key], name, groups.get(parent),
                             tuple(sorted(members)))

    # With one parent per group, any unreachable component contains a cycle.
    queue = deque(sorted(children[None]))
    ordered = []
    while queue:
        key = queue.popleft()
        ordered.append(planned[key])
        queue.extend(sorted(children[key]))
    require(len(ordered) == len(planned))
    return tuple(ordered)


def main(args):
    try:
        realm, source, target = args
        plan = map_groups(realm, load(source), load(target))
    except (ValueError, RecursionError, OSError):
        print('{"status":"blocked"}', file=sys.stderr)
        return 1
    print(json.dumps({"status": "review_required", "groups": len(plan),
                      "nested": sum(g.parent is not None for g in plan),
                      "memberships": sum(len(g.members) for g in plan)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
