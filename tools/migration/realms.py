"""Plan one synthetic Keycloak realm against a trusted allocation and inventory."""
from dataclasses import dataclass
import json
import sys
from uuid import UUID

from .preview import IDENTIFIER, REALM, load, require


@dataclass(frozen=True, repr=False)
class Allocation:
    source: str
    target: UUID
    slug: str
    enabled: bool
    idle: int
    absolute: int
    password_minimum: int


def _uuid(value):
    require(isinstance(value, str))
    try:
        parsed = UUID(value)
    except ValueError:
        raise ValueError("invalid allocation") from None
    require(parsed.int and str(parsed) == value)
    return parsed


def plan(realm, source, target):
    require(isinstance(realm, str) and REALM.fullmatch(realm))
    for obj in (source, target):
        require(isinstance(obj, dict) and type(obj.get("version")) is int and obj["version"] == 1)
        require(type(obj.get("snapshot")) is int and 0 <= obj["snapshot"] < 2**63)
    require(source["snapshot"] == target["snapshot"])
    require(set(source) == {"version", "snapshot", "id", "realm", "enabled",
                            "ssoSessionIdleTimeout", "ssoSessionMaxLifespan"})
    require(set(target) == {"version", "snapshot", "source", "realm", "target",
                            "passwordMinimum", "existing"})
    require(source["realm"] == target["realm"] == realm)
    require(isinstance(source["id"], str) and IDENTIFIER.fullmatch(source["id"]))
    require(target["source"] == source["id"])
    allocated = _uuid(target["target"])
    require(isinstance(target["existing"], list) and len(target["existing"]) <= 10000)
    names, ids = {realm}, {allocated}
    for entry in target["existing"]:
        require(isinstance(entry, dict) and set(entry) == {"id", "realm"})
        uid, slug = _uuid(entry["id"]), entry["realm"]
        require(isinstance(slug, str) and REALM.fullmatch(slug))
        require(slug not in names and uid not in ids)
        names.add(slug)
        ids.add(uid)

    idle, absolute = source["ssoSessionIdleTimeout"], source["ssoSessionMaxLifespan"]
    require(type(source["enabled"]) is bool)
    require(type(idle) is int and type(absolute) is int and 0 < idle <= absolute < 2**31)
    minimum = target["passwordMinimum"]
    require(type(minimum) is int and 15 <= minimum <= 256)
    return Allocation(source["id"], allocated, realm, source["enabled"], idle, absolute, minimum)


def main(args):
    try:
        require(len(args) == 3)
        plan(args[0], load(args[1]), load(args[2]))
    except (ValueError, RecursionError, OSError):
        print('{"error":"realm refused"}', file=sys.stderr)
        return 1
    print(json.dumps({"realms": 1, "status": "review_required"}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
