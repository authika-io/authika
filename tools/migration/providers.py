"""Plan synthetic OIDC provider bindings offline. Never enable a broker."""
from dataclasses import dataclass, field
import json
import sys

from .preview import CALLBACK, IDENTIFIER, REALM, load, require


@dataclass(frozen=True, repr=False)
class PendingProvider:
    realm: str
    snapshot: int
    source_alias: str
    target_alias: str
    issuer: str
    client_id: str
    enabled: bool = field(default=False, init=False)
    requires_secret: bool = field(default=True, init=False)


def _entries(document, realm, key):
    require(type(document) is dict and set(document) == {"version", "snapshot", "realm", key})
    require(type(document["version"]) is int and document["version"] == 1)
    require(type(document["snapshot"]) is int and 0 <= document["snapshot"] < 2**63)
    require(document["realm"] == realm)
    entries = document[key]
    require(type(entries) is list and 1 <= len(entries) <= 256)
    require(all(type(entry) is dict for entry in entries))
    return entries


def _alias(value):
    require(type(value) is str and REALM.fullmatch(value))
    return value


def plan(realm, source, target):
    """Match the entire export against independently reviewed, realm-local bindings."""
    require(type(realm) is str and REALM.fullmatch(realm))
    providers = _entries(source, realm, "identityProviders")
    bindings = _entries(target, realm, "bindings")
    require(source["snapshot"] == target["snapshot"])

    by_source = {}
    aliases = set()
    for binding in bindings:
        require(set(binding) == {"sourceAlias", "targetAlias", "issuer", "clientId"})
        old = _alias(binding["sourceAlias"])
        new = _alias(binding["targetAlias"])
        require(old not in by_source and new not in aliases)
        aliases.add(new)
        issuer, client = binding["issuer"], binding["clientId"]
        require(type(issuer) is str and len(issuer) <= 1024 and CALLBACK.fullmatch(issuer))
        host = issuer[8:].split("/", 1)[0]
        require(len(host) <= 253 and host.endswith(".test"))
        require(type(client) is str and IDENTIFIER.fullmatch(client))
        by_source[old] = PendingProvider(realm, target["snapshot"], old, new, issuer, client)

    pending = []
    for provider in providers:
        require(set(provider) == {"alias", "providerId", "enabled", "config"})
        require(provider["providerId"] == "oidc" and type(provider["enabled"]) is bool)
        entry = by_source.pop(_alias(provider["alias"]), None)
        require(entry is not None)
        # Exact equality also excludes secret fields and unreviewed endpoint overrides.
        require(provider["config"] == {"issuer": entry.issuer, "clientId": entry.client_id})
        pending.append(entry)
    require(not by_source)
    return tuple(sorted(pending, key=lambda entry: entry.target_alias))


def main(args):
    if len(args) != 3:
        print("Usage: python3 -m tools.migration.providers REALM SOURCE TARGET", file=sys.stderr)
        return 2
    try:
        pending = plan(args[0], load(args[1]), load(args[2]))
    except (ValueError, RecursionError, OSError):
        print('{"status":"blocked"}')
        return 1
    print(json.dumps({"status": "provisioning_required", "disabled": len(pending),
                      "secrets_required": len(pending)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
