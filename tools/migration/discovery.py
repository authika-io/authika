"""Offline v1 user discovery through a caller-owned, read-only transport."""
from dataclasses import dataclass
import json
import sys
import time

from .preview import IDENTIFIER, REALM, load, require

PERMISSION = {"keycloak": "view-users", "legacy": "users:read"}
PAGE_SIZE = 100
MAX_ACCOUNTS = 10000


@dataclass(frozen=True, repr=False)
class Scope:
    source: str
    issuer: str
    realm: str
    snapshot: int


@dataclass(frozen=True, repr=False)
class Grant:
    scope: Scope
    permission: str
    expires_at: int


@dataclass(frozen=True, repr=False)
class Account:
    scope: Scope
    source_id: str
    username: str

    def reference(self):
        return self.scope.issuer, self.scope.realm, "user", self.source_id


def _authorize(scope, grant, clock):
    require(type(scope) is Scope and type(scope.source) is str and scope.source in PERMISSION)
    require(type(scope.realm) is str and REALM.fullmatch(scope.realm))
    require(scope.issuer == f"https://{scope.source}.example.test")
    require(type(scope.snapshot) is int and 0 <= scope.snapshot < 2**63)
    require(type(grant) is Grant and type(grant.scope) is Scope and grant.scope == scope
            and type(grant.scope.snapshot) is int and grant.permission == PERMISSION[scope.source])
    now = clock()
    require(type(grant.expires_at) is int and type(now) in (float, int)
            and 0 <= now < grant.expires_at)


def _request(scope, offset):
    if scope.source == "keycloak":
        return f"/admin/realms/{scope.realm}/users", {
            "first": offset, "max": PAGE_SIZE, "briefRepresentation": "true"}
    return f"/v1/realms/{scope.realm}/users", {"offset": offset, "limit": PAGE_SIZE}


def _account(scope, row):
    require(type(row) is dict)
    if scope.source == "keycloak":
        require(set(row) == {"id", "username", "enabled"} and row["enabled"] is True)
        uid, name = row["id"], row["username"]
    else:
        require(set(row) == {"externalId", "login", "active"} and row["active"] is True)
        uid, name = row["externalId"], row["login"]
    require(all(type(s) is str and IDENTIFIER.fullmatch(s) for s in (uid, name)))
    return Account(scope, uid, name)


def _read(scope, grant, get, clock):
    accounts, seen, logins = [], set(), set()
    total = None
    while total is None or len(accounts) < total:
        offset = len(accounts)
        _authorize(scope, grant, clock)
        try:
            page = get(grant, *_request(scope, offset))
        except Exception:
            # Third-party transports can put headers and URLs in exception text.
            raise ValueError("transport unavailable") from None
        _authorize(scope, grant, clock)
        require(type(page) is dict and type(page.get("status")) is int and page["status"] == 200)
        require(set(page) == {"version", "source", "issuer", "realm", "snapshot", "status",
                              "offset", "total", "items"})
        require(type(page["version"]) is int and page["version"] == 1)
        require(type(page["snapshot"]) is int and page["snapshot"] == scope.snapshot)
        require(page["source"] == scope.source and page["issuer"] == scope.issuer
                and page["realm"] == scope.realm)
        require(type(page["offset"]) is int and page["offset"] == offset)
        require(type(page["total"]) is int and 1 <= page["total"] <= MAX_ACCOUNTS)
        require(total is None or page["total"] == total)
        total = page["total"]
        items = page["items"]
        require(type(items) is list and len(items) == min(PAGE_SIZE, total - offset))
        for row in items:
            account = _account(scope, row)
            require(account.reference() not in seen and account.username.lower() not in logins)
            seen.add(account.reference())
            logins.add(account.username.lower())
            accounts.append(account)
    _authorize(scope, grant, clock)
    return tuple(sorted(accounts, key=lambda a: a.source_id))


def read(scope, grant, get, clock=time.time):
    """The trusted GET adapter supplies a validated transport envelope, never a URL."""
    try:
        return _read(scope, grant, get, clock)
    except (OSError, ValueError, RecursionError):
        raise ValueError("discovery refused") from None


def main(args):
    try:
        source, realm, revision, path = args
        require(source in PERMISSION and revision.isascii() and revision.isdecimal()
                and len(revision) <= 19)
        scope = Scope(source, f"https://{source}.example.test", realm, int(revision))
        fixture = load(path)
        require(set(fixture) == {"version", "snapshot", "pages"}
                and fixture["snapshot"] == scope.snapshot)
        require(type(fixture["pages"]) is list and 1 <= len(fixture["pages"]) <= 100)
        pages = iter(fixture["pages"])
        # The command accepts no credentials. A fixed synthetic clock models a local grant.
        grant = Grant(scope, PERMISSION[source], 1)
        accounts = read(scope, grant, lambda *_: next(pages), clock=lambda: 0)
        require(not list(pages))
    except (OSError, ValueError, RecursionError):
        print('{"status":"blocked"}', file=sys.stderr)
        return 1
    print(json.dumps({"status": "review_required", "users": len(accounts)}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
