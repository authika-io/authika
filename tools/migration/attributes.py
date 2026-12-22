"""Offline Keycloak attribute mapping into the closed iam-core Profile schema."""
import json
import re
import sys
import unicodedata

from .preview import IDENTIFIER, REALM, load, require

# Source names and transforms are fixed policy, never expressions from the export.
FIELDS = {"displayName": ("display_label", 128), "department": ("department", 64),
          "supportReference": ("support_reference", 32)}


def map_attributes(realm, snapshot, source):
    require(isinstance(realm, str) and REALM.fullmatch(realm))
    require(type(snapshot) is int and 0 <= snapshot < 2**63)
    require(isinstance(source, dict) and set(source) == {"version", "realm", "snapshot", "users"})
    require(type(source["version"]) is int and source["version"] == 1)
    require(source["realm"] == realm and type(source["snapshot"]) is int
            and source["snapshot"] == snapshot)
    users = source["users"]
    require(isinstance(users, list) and 1 <= len(users) <= 10000)
    mapped = {}
    for user in users:
        require(isinstance(user, dict) and set(user) in ({"id"}, {"id", "attributes"}))
        uid = user["id"]
        require(isinstance(uid, str) and IDENTIFIER.fullmatch(uid))
        key = (realm, uid)
        require(key not in mapped)
        attrs = user.get("attributes", {})
        require(isinstance(attrs, dict) and attrs.keys() <= FIELDS.keys())
        profile = {}
        for name, values in attrs.items():
            field, limit = FIELDS[name]
            require(isinstance(values, list) and len(values) == 1)
            raw = values[0]
            require(isinstance(raw, str) and not any(
                unicodedata.category(c) in {"Cc", "Cs"} for c in raw))
            value = raw.strip() if field == "display_label" else raw
            require(value.strip() == value and 0 < len(value.encode()) <= limit)
            if field == "support_reference":
                require(re.fullmatch(r"[a-zA-Z0-9-]+", value))
            profile[field] = value
        mapped[key] = profile
    return mapped


def main(args):
    try:
        require(len(args) == 3 and re.fullmatch("[0-9]{1,19}", args[1]))
        profiles = map_attributes(args[0], int(args[1]), load(args[2]))
    except (ValueError, RecursionError, OSError):
        print('{"error":"mapping refused"}', file=sys.stderr)
        return 1
    print(json.dumps({"users": len(profiles), "fields": sum(map(len, profiles.values()))}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
