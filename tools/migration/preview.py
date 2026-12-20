"""Offline projection checker with optional local audit output."""
from collections import Counter
import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4


def plan(rows, snapshot, current, redirects):
    if snapshot != current:
        return ["stale"], {}
    mapping, logins, errors = {}, set(), set()
    rows = tuple(rows)  # Resolve references after consuming even a one-shot export.
    for realm, kind, source, value in rows:
        key = (realm, kind, source)
        if key in mapping:
            errors.add("duplicate source")
        if kind == "user":
            if not isinstance(value, str) or not value.isascii() or not value.strip():
                errors.add("invalid login")
                continue
            login = realm, value.lower()
            if login in logins:
                errors.add("duplicate login")
            logins.add(login)
        elif kind == "client":
            if not isinstance(value, str) or redirects.get((realm, source)) != value:
                errors.add("unapproved redirect")
        elif kind != "role":
            errors.add("unsupported")
        mapping[key] = value
    for realm, kind, _, client in rows:
        if kind == "role" and (realm, "client", client) not in mapping:
            errors.add("missing client")
    return sorted(errors), {} if errors else mapping


def reconcile(expected, observed):
    """Compare projected contents. Report keys only, never raw values."""
    shared = expected.keys() & observed.keys()
    return {
        "missing": sorted(expected.keys() - observed.keys()),
        "extra": sorted(observed.keys() - expected.keys()),
        "conflicting": sorted(key for key in shared if expected[key] != observed[key]),
    }


@dataclass(frozen=True)
class Record:
    value: str
    revision: int
    created_by: str | None  # Immutable migration run ID, absent for existing rows.


def _validate_key(key):
    require(type(key) is tuple and len(key) == 3 and all(type(k) is str for k in key))
    require(REALM.fullmatch(key[0]) and key[1] in {"user", "client", "role"}
            and IDENTIFIER.fullmatch(key[2]))


def rollback_plan(run, checkpoint, current, external_refs, *, realm):
    """Check a complete creation receipt against a trusted, scoped snapshot."""
    require(type(realm) is str and REALM.fullmatch(realm))
    require(type(run) is str and IDENTIFIER.fullmatch(run))
    require(type(external_refs) in (set, frozenset) and len(external_refs) <= 10000)
    for key in external_refs:
        _validate_key(key)
    for records in (checkpoint, current):
        require(type(records) is dict and 0 < len(records) <= 10000)
        for key, record in records.items():
            _validate_key(key)
            require(type(record) is Record and type(record.revision) is int
                    and 0 < record.revision < 2**63)
            require(record.created_by is None or
                    (type(record.created_by) is str and IDENTIFIER.fullmatch(record.created_by)))
            pattern = CALLBACK if key[1] == "client" else IDENTIFIER
            require(type(record.value) is str and len(record.value) <= 1024
                    and pattern.fullmatch(record.value))
    owned = {key for key, row in current.items() if key[0] == realm and row.created_by == run}
    if owned != checkpoint.keys():
        raise ValueError("incomplete or foreign receipt")
    for key, record in checkpoint.items():
        if record.created_by != run:
            raise ValueError("unowned record")
        if current.get(key) != record:
            raise ValueError("missing or changed record")
        if key in external_refs:
            raise ValueError("external reference")
    # Roles created outside this checkpoint can still depend on its clients.
    for key, record in current.items():
        realm, kind, _ = key
        if (kind == "role" and key not in checkpoint
                and (realm, "client", record.value) in checkpoint):
            raise ValueError("dependent role")
    return sorted(checkpoint, key=lambda key: (key[1] != "role", key))


def simulate_rollback(run, checkpoint, current, external_refs, *, realm):
    """Build a replacement synthetic snapshot without mutating caller data."""
    require(type(current) is dict and len(current) <= 10000)
    after = current.copy()
    order = rollback_plan(run, checkpoint, after, external_refs, realm=realm)
    for key in order:
        del after[key]
    return after


LIMIT = 1_048_576
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,127}")
REALM = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
# Deliberately narrow callback profile. No ports, escapes, query or fragments.
CALLBACK = re.compile(
    r"https://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}"
    r"(?:/[A-Za-z0-9_-]+)*/?"
)


def require(condition):
    if not condition:
        raise ValueError("invalid projection")


def unique_object(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result))
    return result


def load_object(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    require(len(raw) <= LIMIT)
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    require(isinstance(obj, dict))
    return obj


def load(path):
    obj = load_object(path)
    require(type(obj.get("version")) is int and obj["version"] == 1)
    require(type(obj.get("snapshot")) is int and 0 <= obj["snapshot"] < 2**63)
    return obj


def rows(items):
    require(isinstance(items, list) and len(items) <= 10000)
    for item in items:
        require(isinstance(item, dict) and set(item) == {"realm", "kind", "id", "value"})
        require(all(isinstance(field, str) for field in item.values()))
        realm, kind, source, value = (item[k] for k in ("realm", "kind", "id", "value"))
        require(REALM.fullmatch(realm) and IDENTIFIER.fullmatch(source))
        require(kind in ("user", "client", "role"))
        if kind == "client":
            require(len(value) <= 1024 and CALLBACK.fullmatch(value))
            require(len(value[8:].split("/", 1)[0]) <= 253)
        else:
            require(IDENTIFIER.fullmatch(value))
        yield realm, kind, source, value


def reconciliation_counts(mapping, observed, differences):
    """Fixed schema for one validated scope. Never expose identifiers."""
    groups = {"expected": mapping, "observed": observed, **differences}
    counts = {name: Counter(kind for _, kind, _ in keys) for name, keys in groups.items()}
    report = {kind: {name: totals[kind] for name, totals in counts.items()}
              for kind in ("user", "client", "role")}
    report["role"]["unresolved_clients"] = sum(
        (realm, "client", client) not in observed
        for (realm, kind, _), client in observed.items() if kind == "role"
    )
    return report


def preview(source, target, *, reconcile_realm=None):
    require(set(source) == {"version", "snapshot", "rows"})
    require(set(target) in ({"version", "snapshot", "clients"},
                            {"version", "snapshot", "clients", "observed"}))
    redirects = {}
    for realm, kind, client, url in rows(target["clients"]):
        require(kind == "client" and (realm, client) not in redirects)
        redirects[realm, client] = url
    projected = list(rows(source["rows"]))
    require(projected)
    observed = {}
    for realm, kind, key, value in rows(target.get("observed", [])):
        require((realm, kind, key) not in observed)
        observed[realm, kind, key] = value
    if reconcile_realm is not None:
        require("observed" in target and REALM.fullmatch(reconcile_realm))
        for group in (projected, redirects, observed):
            require(all(scope == reconcile_realm for scope, *_ in group))
    errors, mapping = plan(projected, source["snapshot"], target["snapshot"], redirects)
    report = {"records": len(projected), "errors": errors}
    if not errors and "observed" in target:
        differences = reconcile(mapping, observed)
        report["differences"] = {key: len(values) for key, values in differences.items()}
        if reconcile_realm is not None:
            report["by_kind"] = reconciliation_counts(mapping, observed, differences)
        if any(differences.values()):
            errors.append("reconciliation mismatch")
    return report


class UnsupportedExport(Exception):
    """Fixed diagnostic only. Never include a field name or value."""


def supported(condition):
    if not condition:
        raise UnsupportedExport


def discover(export, snapshot):
    """Project one synthetic Keycloak realm into the version 1 input schema."""
    supported(set(export) == {"id", "realm", "enabled", "users", "clients"})
    realm = export["realm"]
    require(isinstance(realm, str) and REALM.fullmatch(realm))
    supported(export["enabled"] is True and export["id"] == realm)
    users, clients = export["users"], export["clients"]
    require(isinstance(users, list) and isinstance(clients, list))
    require(0 < len(users) + len(clients) <= 10000)
    projected = []
    for user in users:
        require(isinstance(user, dict))
        supported(set(user) == {"id", "username", "enabled"} and user["enabled"] is True)
        projected.append(dict(realm=realm, kind="user", id=user["id"], value=user["username"]))

    client_names = set()
    for client in clients:
        require(isinstance(client, dict))
        supported(set(client) == {"id", "clientId", "enabled", "protocol",
                                  "publicClient", "redirectUris"})
        supported(client["enabled"] is True and client["publicClient"] is True
                  and client["protocol"] == "openid-connect")
        name, callbacks = client["clientId"], client["redirectUris"]
        require(isinstance(name, str) and IDENTIFIER.fullmatch(name))
        supported(name not in client_names)
        client_names.add(name)
        supported(isinstance(callbacks, list) and len(callbacks) == 1)
        projected.append(dict(realm=realm, kind="client", id=client["id"], value=callbacks[0]))
    return {"version": 1, "snapshot": snapshot, "rows": projected}


def evaluate(args, *, reconcile_realm=None):
    """Return CLI status, public report and validated source-side scope counts."""
    try:
        if len(args) == 4:
            require(re.fullmatch(r"0|[1-9][0-9]{0,18}", args[1]))
            snapshot = int(args[1])
            require(snapshot < 2**63)
            source = discover(load_object(args[2]), snapshot)
        else:
            source = load(args[0])
        report = preview(source, load(args[-1]), reconcile_realm=reconcile_realm)
    except UnsupportedExport:
        return 1, {"errors": ["unsupported Keycloak export"]}, []
    except (ValueError, OSError, RecursionError):
        return 2, {"errors": ["invalid or unreadable projection"]}, []
    # Ordinals are local to one event, assigned by first appearance in the export.
    counts = {}
    for row in source["rows"]:
        realm = row["realm"]
        counts[realm] = counts.get(realm, 0) + 1
    return int(bool(report["errors"])), report, list(counts.values())


def record_audit(filename, keycloak, status, counts):
    """Create one private event. No raw fields or diagnostic strings cross this boundary."""
    event = {
        "version": 1,
        "event_id": str(uuid4()),
        "time": datetime.now(timezone.utc).isoformat(),
        "action": "keycloak_preview" if keycloak else "projection_preview",
        "approval": "not_requested",
        "outcome": ("passed", "blocked", "invalid_input")[status],
        "realm_scopes": [{"ordinal": n, "records": count}
                         for n, count in enumerate(counts, start=1)],
    }
    # Restrict output to a new regular file in the caller's trusted working directory.
    if os.name != "posix" or not re.fullmatch(r"[a-zA-Z0-9_-]{1,80}\.jsonl", filename):
        raise ValueError("invalid journal destination")
    payload = (json.dumps(event, sort_keys=True) + "\n").encode()
    with tempfile.NamedTemporaryFile(dir=".", prefix=".audit-") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
        # Atomic publication without replacing a prior file or following a symlink.
        os.link(stream.name, filename)


def main(args):
    journal = None
    if args[:1] == ["--audit"] and len(args) >= 2:
        journal, args = args[1], args[2:]
    realm = None
    if args[:1] == ["--reconcile"] and len(args) >= 2:
        realm, args = args[1], args[2:]
    keycloak = args[:1] == ["--keycloak"]
    if len(args) != (4 if keycloak else 2) or "--audit" in args or "--reconcile" in args:
        print("Usage: python3 tools/migration/preview.py [--audit FILE.jsonl] "
              "[--reconcile REALM] [--keycloak SNAPSHOT] SOURCE.json TARGET.json", file=sys.stderr)
        return 2
    status, report, counts = evaluate(args, reconcile_realm=realm)
    if journal is not None:
        try:
            require(all(Path(arg).name != journal for arg in args[-2:]))
            record_audit(journal, keycloak, status, counts)
        except (OSError, ValueError):
            print('{"errors":["audit journal unavailable"]}')
            return 2
    print(json.dumps(report, sort_keys=True))
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
