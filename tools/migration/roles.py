"""Plan synthetic Keycloak role definitions against a trusted offline allowlist."""
from dataclasses import dataclass
import json
import sys
from uuid import UUID

from .preview import IDENTIFIER, REALM, load, require


@dataclass(frozen=True, repr=False)
class RoleMapping:
    source_realm: str
    source_client: str | None
    source_role: str
    target_realm: UUID
    target_client: UUID | None
    target_role: UUID


def identifier(value):
    require(isinstance(value, str) and IDENTIFIER.fullmatch(value))
    return value


def target_id(value):
    require(isinstance(value, str) and len(value) == 36)
    parsed = UUID(value)
    require(parsed.int and str(parsed) == value)
    return parsed


def records(items):
    require(isinstance(items, list) and len(items) <= 10000)
    require(all(isinstance(row, dict) for row in items))
    return items


def plan(realm, source, target):
    """Only trusted provisioning input may select target UUIDs and permitted names."""
    require(isinstance(realm, str) and REALM.fullmatch(realm))
    common = {"version", "snapshot", "realm", "realmId"}
    for obj, extra in ((source, {"roles"}), (target, {"targetRealm", "clients", "allowed"})):
        require(isinstance(obj, dict) and set(obj) == common | extra)
        require(type(obj["version"]) is int and obj["version"] == 1)
        require(type(obj["snapshot"]) is int and 0 <= obj["snapshot"] < 2**63)
        require(obj["realm"] == realm)
        identifier(obj["realmId"])
    require(source["snapshot"] == target["snapshot"])
    require(source["realmId"] == target["realmId"])
    destination = target_id(target["targetRealm"])

    clients = {}
    seen_clients = set()
    for row in records(target["clients"]):
        require(set(row) == {"source", "target"})
        key = identifier(row["source"])
        value = target_id(row["target"])
        require(key != source["realmId"] and key not in clients and value not in seen_clients)
        clients[key] = value
        seen_clients.add(value)

    allowed = {}
    seen_names, seen_targets = set(), set()
    for row in records(target["allowed"]):
        require(set(row) == {"client", "id", "name", "target"})
        client = row["client"]
        if client is not None:
            require(identifier(client) in clients)
        key = (client, identifier(row["id"]))
        name = identifier(row["name"])
        role = target_id(row["target"])
        require(key not in allowed and (client, name.lower()) not in seen_names)
        require((client, role) not in seen_targets)
        allowed[key] = (name, role)
        seen_names.add((client, name.lower()))
        seen_targets.add((client, role))

    mappings = []
    for row in records(source["roles"]):
        require(set(row) == {"id", "name", "clientRole", "containerId", "composite"})
        require(type(row["clientRole"]) is bool and row["composite"] is False)
        container = identifier(row["containerId"])
        if row["clientRole"]:
            require(container in clients)
            client = container
        else:
            require(container == source["realmId"])
            client = None
        key = (client, identifier(row["id"]))
        # Consuming an entry rejects repeated definitions in this projection.
        require(key in allowed)
        name, role = allowed.pop(key)
        require(identifier(row["name"]) == name)
        mappings.append(RoleMapping(source["realmId"], client, row["id"], destination,
                                    clients.get(client), role))
    require(mappings)
    return tuple(mappings)


def main(args):
    if len(args) != 3:
        print("Usage: python3 -m tools.migration.roles REALM SOURCE TARGET", file=sys.stderr)
        return 2
    try:
        mappings = plan(args[0], load(args[1]), load(args[2]))
    except (ValueError, RecursionError, OSError):
        print('{"status":"blocked"}')
        return 1
    clients = sum(item.target_client is not None for item in mappings)
    print(json.dumps({"status": "review_required", "client_roles": clients,
                      "realm_roles": len(mappings) - clients}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
