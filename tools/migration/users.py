"""Plan new scoped accounts from synthetic Keycloak discovery. No writes."""
from dataclasses import dataclass, field
import json
import sys

from .preview import IDENTIFIER, REALM, UnsupportedExport, discover, load, load_object, require, rows


@dataclass(frozen=True, repr=False)
class PendingUser:
    realm: str
    snapshot: int
    source: str
    target: str
    username: str
    enabled: bool = field(default=False, init=False)

    def reference(self):
        """Sensitive input for a same-snapshot group plan. Never log this mapping."""
        return dict(realm=self.realm, source=self.source, target=self.target)


def _identifier(value):
    require(isinstance(value, str) and IDENTIFIER.fullmatch(value))
    return value


def plan(realm, snapshot, export, target):
    """Reject the entire batch if any account would collide or need credentials."""
    require(isinstance(realm, str) and REALM.fullmatch(realm))
    require(type(snapshot) is int and 0 <= snapshot < 2**63)
    require(isinstance(export, dict) and export.get("realm") == realm)
    require(isinstance(target, dict) and
            set(target) == {"version", "snapshot", "realm", "users", "observed"})
    require(type(target["version"]) is int and target["version"] == 1)
    require(type(target["snapshot"]) is int and target["snapshot"] == snapshot)
    require(target["realm"] == realm)
    for key in ("users", "observed"):
        require(isinstance(target[key], list) and len(target[key]) <= 10000)

    # Existing accounts may have no source link. Never merge by username.
    sources, destinations, logins = set(), set(), set()
    for item in target["observed"]:
        require(isinstance(item, dict) and set(item) == {"realm", "source", "target", "username"})
        require(item["realm"] == realm)
        destination = _identifier(item["target"])
        login = _identifier(item["username"]).lower()
        require(destination not in destinations and login not in logins)
        destinations.add(destination)
        logins.add(login)
        if item["source"] is not None:
            old = _identifier(item["source"])
            require(old not in sources)
            sources.add(old)

    bindings = {}
    for item in target["users"]:
        require(isinstance(item, dict) and set(item) == {"realm", "source", "target"})
        require(item["realm"] == realm)
        old, new = _identifier(item["source"]), _identifier(item["target"])
        require(old not in sources and new not in destinations)
        sources.add(old)
        destinations.add(new)
        bindings[old] = new

    # Discovery's exact field allowlist rejects credentials and unknown fields.
    projected = discover(export, snapshot)
    pending = []
    for scope, kind, key, username in rows(projected["rows"]):
        if kind != "user":
            continue
        require(scope == realm and key in bindings and username.lower() not in logins)
        logins.add(username.lower())
        pending.append(PendingUser(realm, snapshot, key, bindings.pop(key), username))
    require(pending and not bindings)
    return tuple(sorted(pending, key=lambda user: user.source))


def main(args):
    try:
        realm, revision, source, target = args
        require(revision.isascii() and revision.isdecimal() and len(revision) <= 19)
        require(str(int(revision)) == revision)
        users = plan(realm, int(revision), load_object(source), load(target))
    except (ValueError, RecursionError, OSError, UnsupportedExport):
        print('{"status":"blocked"}', file=sys.stderr)
        return 1
    print(json.dumps({"status": "review_required", "disabled": len(users)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
