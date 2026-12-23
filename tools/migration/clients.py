"""Read-only public OIDC client mapping for synthetic migration projections."""
from dataclasses import dataclass
import json
import sys
from uuid import UUID

from .preview import CALLBACK, IDENTIFIER, REALM, load, require


@dataclass(frozen=True, repr=False)
class ClientMapping:
    snapshot: int
    source_realm: str
    source_id: str
    target_realm: UUID
    target_id: UUID
    client_id: str
    redirect_uri: str
    roles: tuple[UUID, ...]


def _identifier(value):
    require(type(value) is str and IDENTIFIER.fullmatch(value))
    return value


def _uuid(value):
    require(type(value) is str and len(value) == 36)
    parsed = UUID(value)
    require(parsed.int and str(parsed) == value)
    return parsed


def _items(values):
    require(type(values) is list and len(values) <= 10000)
    require(all(type(item) is dict for item in values))
    return values


def _target(target):
    clients, destinations = {}, set()
    for row in _items(target["clients"]):
        require(set(row) == {"source", "target"})
        key, destination = _identifier(row["source"]), _uuid(row["target"])
        require(key != target["realmId"] and key not in clients and destination not in destinations)
        clients[key] = destination
        destinations.add(destination)

    registrations, names = {}, set()
    for row in _items(target["registrations"]):
        require(set(row) == {"source", "clientId", "redirectUri"})
        key, name = _identifier(row["source"]), _identifier(row["clientId"])
        require(key in clients and key not in registrations and name.lower() not in names)
        uri = row["redirectUri"]
        require(type(uri) is str and len(uri) <= 1024 and CALLBACK.fullmatch(uri))
        host = uri[8:].split("/", 1)[0]
        require(len(host) <= 253 and host.endswith(".test"))
        registrations[key] = (name, uri)
        names.add(name.lower())
    require(clients and registrations.keys() == clients.keys())

    # Role identifiers can repeat across clients. Never resolve by bare role ID.
    roles, role_names, role_targets = {}, set(), set()
    for row in _items(target["allowed"]):
        require(set(row) == {"client", "id", "name", "target"})
        client, role = _identifier(row["client"]), _identifier(row["id"])
        name, destination = _identifier(row["name"]), _uuid(row["target"])
        require(client in clients and (client, role) not in roles)
        require((client, name.lower()) not in role_names and (client, destination) not in role_targets)
        roles[client, role] = (name, destination)
        role_names.add((client, name.lower()))
        role_targets.add((client, destination))
    return clients, registrations, roles


def plan(realm, source, target):
    """Use only independently authorized client and role bindings for this realm."""
    require(type(realm) is str and REALM.fullmatch(realm))
    shared = {"version", "snapshot", "realm", "realmId", "clients"}
    for obj, extra in ((source, set()), (target, {"targetRealm", "registrations", "allowed"})):
        require(type(obj) is dict and set(obj) == shared | extra)
        require(type(obj["version"]) is int and obj["version"] == 1)
        require(type(obj["snapshot"]) is int and 0 <= obj["snapshot"] < 2**63)
        require(obj["realm"] == realm)
        _identifier(obj["realmId"])
    require(source["realmId"] == target["realmId"] and source["snapshot"] == target["snapshot"])
    destination = _uuid(target["targetRealm"])
    clients, registrations, roles = _target(target)
    result = []
    for row in _items(source["clients"]):
        require(set(row) == {"id", "clientId", "enabled", "protocol", "publicClient",
                             "redirectUris", "roles"})
        require(row["enabled"] is True and row["publicClient"] is True)
        require(row["protocol"] == "openid-connect")
        key = _identifier(row["id"])
        require(key in registrations)
        name, redirect = registrations.pop(key)
        require(row["clientId"] == name and row["redirectUris"] == [redirect])
        resolved = []
        for ref in _items(row["roles"]):
            require(set(ref) == {"id", "name"})
            binding = roles.pop((key, _identifier(ref["id"])), None)
            require(binding is not None and binding[0] == ref["name"])
            resolved.append(binding[1])
        result.append(ClientMapping(source["snapshot"], source["realmId"], key, destination,
                                    clients[key], name, redirect, tuple(sorted(resolved))))
    require(not registrations and not roles)
    return tuple(sorted(result, key=lambda item: item.source_id))


def main(args):
    if len(args) != 3:
        print("Usage: python3 -m tools.migration.clients REALM SOURCE TARGET", file=sys.stderr)
        return 2
    try:
        clients = plan(args[0], load(args[1]), load(args[2]))
    except (OSError, ValueError, RecursionError):
        print('{"status":"blocked"}')
        return 1
    print(json.dumps({"status": "review_required", "clients": len(clients),
                      "roles": sum(len(client.roles) for client in clients)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
