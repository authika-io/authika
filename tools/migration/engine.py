"""Versioned, offline migration rehearsal. Never writes a target or issues grants."""
import hashlib
import json
import sys

from . import attributes, clients, groups, providers, realms, roles, users
from .preview import UnsupportedExport, load, load_object, require


def dry_run(realm, source, target):
    """Join independently trusted allocations to one complete synthetic export."""
    require(isinstance(source, dict) and isinstance(target, dict))
    common = {"version", "snapshot", "realm", "realmId", "users", "groups", "clients"}
    require(set(source) == common | {"settings", "roles", "attributes", "identityProviders"})
    require(set(target) == common | {"targetRealm", "passwordMinimum", "existing",
                                     "allowed", "registrations", "bindings", "observed"})
    for obj in (source, target):
        require(type(obj["version"]) is int and obj["version"] == 1)
        require(type(obj["snapshot"]) is int and 0 <= obj["snapshot"] < 2**63)
        require(obj["realm"] == realm)
    revision = target["snapshot"]
    require(source["snapshot"] == revision and source["realmId"] == target["realmId"])
    scope = dict(version=1, realm=realm, snapshot=revision)
    settings = source["settings"]
    require(isinstance(settings, dict) and set(settings) == {
        "enabled", "ssoSessionIdleTimeout", "ssoSessionMaxLifespan"})
    allocation = realms.plan(realm, dict(scope, id=source["realmId"], **settings),
                             dict(scope, source=target["realmId"], target=target["targetRealm"],
                                  passwordMinimum=target["passwordMinimum"],
                                  existing=target["existing"]))

    require(allocation.enabled)
    # User discovery accepts only isolated user rows. Preserve the actual source
    # realm ID on the allocation, and use the validated slug for legacy discovery.
    accounts = users.plan(realm, revision,
                          dict(id=realm, realm=realm, enabled=allocation.enabled, users=source["users"], clients=[]),
                          dict(scope, users=target["users"], observed=target["observed"]))
    profiles = attributes.map_attributes(realm, revision, dict(scope, users=source["attributes"]))
    require(profiles.keys() == {(realm, u.source) for u in accounts})
    teams = groups.map_groups(realm, dict(scope, groups=source["groups"]),
                              dict(scope, groups=target["groups"],
                                   users=[u.reference() for u in accounts]))

    origin = dict(scope, realmId=allocation.source)
    destination = dict(origin, targetRealm=str(allocation.target), clients=target["clients"],
                       allowed=target["allowed"])
    definitions = roles.plan(realm, dict(origin, roles=source["roles"]), destination)
    require(len(definitions) == len(target["allowed"]))
    client_roles = [entry for entry in target["allowed"] if entry["client"] is not None]
    apps = clients.plan(realm, dict(origin, clients=source["clients"]),
                        dict(destination, registrations=target["registrations"], allowed=client_roles))
    brokers = providers.plan(realm, dict(scope, identityProviders=source["identityProviders"]),
                             dict(scope, bindings=target["bindings"]))
    payload = json.dumps(["offline-v1", source, target], sort_keys=True, separators=(",", ":"))
    return {"plan_id": hashlib.sha256(payload.encode()).hexdigest(), "snapshot": revision,
            "status": "review_required", "counts": {
                "realms": 1, "disabled_users": len(accounts), "groups": len(teams),
                "memberships": sum(len(team.members) for team in teams),
                "fields": sum(map(len, profiles.values())), "clients": len(apps),
                "roles": len(definitions), "disabled_providers": len(brokers)}}


def main(args):
    try:
        require(len(args) in (3, 4))
        realm, source, target = args[:3]
        report = dry_run(realm, load(source), load(target))
        if len(args) == 4:
            # A checkpoint is a previous dry-run report, never permission to apply.
            # Compare canonical JSON to keep booleans distinct from integer counts.
            prior = load_object(args[3])
            require(json.dumps(prior, sort_keys=True) == json.dumps(report, sort_keys=True))
    except (ValueError, RecursionError, OSError, UnsupportedExport):
        print('{"status":"blocked"}', file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
