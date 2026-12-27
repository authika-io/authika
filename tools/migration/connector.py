"""Read-only HTTP transport for the v1 user discovery contracts. GET only, no retries."""
from dataclasses import dataclass, field
import http.client
import json
import re
import socket
import ssl
import threading
import time
from urllib.parse import urlencode, urlsplit

from . import discovery
from .preview import require, unique_object

BODY_LIMIT = 1_048_576
TOKEN = re.compile(r"[A-Za-z0-9._~+/-]{1,8192}=*")
BASE_PATH = re.compile(r"(?:/[A-Za-z0-9_-]+)*")
# Profile fields a brief Keycloak listing can carry. They are dropped unread.
# Anything else, including federation links and second factors, blocks the batch.
DROPPED = {"access", "createdTimestamp", "email", "emailVerified", "firstName", "lastName"}
STATUS = {401: "expired", 403: "denied", 429: "throttled"}


class Refused(ValueError):
    """Fixed reasons only. No URL, header, body or source value."""

    def __init__(self, reason, retry_after=None):
        super().__init__(reason)
        self.reason = reason
        self.retry_after = retry_after


class Credential:
    """A bearer value bound to one expiring grant. Never acquired or refreshed here."""
    __slots__ = ("grant", "_token")

    def __init__(self, grant, token):
        require(type(token) is str and TOKEN.fullmatch(token) and len(token) <= 8192)
        self.grant = grant
        self._token = token

    def __repr__(self):
        return "Credential(redacted)"


@dataclass(frozen=True, repr=False)
class Endpoint:
    """Operator-pinned address. Plain HTTP is limited to a literal loopback address."""
    issuer: str
    base: str
    deadline: float = 10
    host: str = field(init=False)
    port: int = field(init=False)
    path: str = field(init=False)

    def __post_init__(self):
        require(type(self.issuer) is str and type(self.base) is str)
        require(self.base.isascii() and self.base.isprintable() and " " not in self.base)
        require(type(self.deadline) in (int, float) and 0 < self.deadline <= 30)
        url = urlsplit(self.base)
        if url.scheme == "https":
            # Only the reviewed issuer's own origin, on the default port.
            require(f"https://{url.netloc}" == self.issuer)
            host, port = url.netloc, 443
        else:
            require(url.scheme == "http" and re.fullmatch(r"127\.0\.0\.1:[1-9][0-9]{0,4}", url.netloc))
            host, port = "127.0.0.1", url.port
        # Keep parsing and transport selection in agreement, including scheme case.
        require(BASE_PATH.fullmatch(url.path)
                and self.base == f"{url.scheme}://{url.netloc}{url.path}")
        for name, value in (("host", host), ("port", port), ("path", url.path)):
            object.__setattr__(self, name, value)


def _retry_after(value):
    if value is None or not re.fullmatch(r"[0-9]{1,9}", value):
        return None
    return min(int(value), 3600)


def _reject_constant(_):
    raise ValueError("invalid number")


def _get(endpoint, credential, path, query, accept, authorize):
    """One request under one wall-clock deadline. Redirects are ordinary refusals."""
    authorize()
    if endpoint.base.startswith("https:"):
        connection = http.client.HTTPSConnection(endpoint.host, endpoint.port,
                                                 timeout=endpoint.deadline,
                                                 context=ssl.create_default_context())
    else:
        connection = http.client.HTTPConnection(endpoint.host, endpoint.port,
                                                timeout=endpoint.deadline)
    started = time.monotonic()
    expired = threading.Event()

    def cancel(sock):
        expired.set()
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    timer = None
    try:
        connection.connect()
        # Socket timeouts restart on every byte, so a slow reply needs a total limit.
        authorize()
        remaining = endpoint.deadline - (time.monotonic() - started)
        if remaining <= 0:
            raise Refused("unavailable")
        timer = threading.Timer(remaining, cancel, (connection.sock,))
        timer.daemon = True
        timer.start()
        connection.request("GET", endpoint.path + path + ("?" + urlencode(query) if query else ""),
                           headers={"Authorization": f"Bearer {credential._token}",
                                    "Accept": accept})
        response = connection.getresponse()
        if response.status != 200:
            reason = STATUS.get(response.status,
                                "unavailable" if response.status >= 500 else "malformed")
            delay = _retry_after(response.headers.get("Retry-After")) if reason == "throttled" else None
            raise Refused(reason, delay)
        if response.headers.get_content_type() != "application/json":
            raise Refused("malformed")
        body = response.read(BODY_LIMIT + 1)
        # A sized read can return early without raising when the peer disconnects.
        if (expired.is_set() or time.monotonic() - started >= endpoint.deadline
                or (len(body) <= BODY_LIMIT and response.length)):
            raise Refused("unavailable")
    except (OSError, http.client.HTTPException):
        raise Refused("unavailable") from None
    finally:
        if timer is not None:
            timer.cancel()
        connection.close()
    try:
        require(len(body) <= BODY_LIMIT)
        return json.loads(body.decode("utf-8"), object_pairs_hook=unique_object,
                          parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise Refused("malformed") from None


def _keycloak(scope, fetch):
    """Wrap native arrays in the discovery envelope, using the count as the total."""
    users = f"/admin/realms/{scope.realm}/users"
    total = None

    def get(_, path, query):
        nonlocal total
        if total is None:
            total = fetch(users + "/count", {}, "application/json")
            require(type(total) is int and 1 <= total <= discovery.MAX_ACCOUNTS)
        rows = fetch(path, query, "application/json")
        require(type(rows) is list)
        items = []
        for row in rows:
            require(type(row) is dict)
            items.append({key: value for key, value in row.items() if key not in DROPPED})
        # The realm and snapshot are the operator's binding. Keycloak attests neither.
        return dict(version=1, source=scope.source, issuer=scope.issuer, realm=scope.realm,
                    snapshot=scope.snapshot, status=200, offset=query["first"], total=total,
                    items=items)
    return get


def _legacy_v1(scope, fetch):
    """The source states its own version, issuer, realm and snapshot on every page."""
    def get(_, path, query):
        page = fetch(path, query, "application/json;version=1")
        require(type(page) is dict and set(page) == {
            "version", "issuer", "realm", "snapshot", "offset", "total", "items"})
        return page | {"source": scope.source, "status": 200}
    return get


# A new source version needs its own reviewed entry. There is no negotiation.
CONTRACTS = {("keycloak", 1): _keycloak, ("legacy", 1): _legacy_v1}


def _pass(contract, scope, endpoint, credential, clock):
    failure = None

    def authorize():
        try:
            discovery._authorize(scope, credential.grant, clock)
        except ValueError:
            raise Refused("denied") from None

    def fetch(path, query, accept):
        return _get(endpoint, credential, path, query, accept, authorize)

    transport = contract(scope, fetch)

    def get(*request):
        nonlocal failure
        try:
            return transport(*request)
        except Refused as error:
            failure = error
            raise

    authorize()
    try:
        return discovery.read(scope, credential.grant, get, clock)
    except ValueError:
        pass
    if failure is not None:
        raise failure from None
    authorize()
    raise Refused("malformed")


def collect(scope, endpoint, credential, *, version=1, clock=time.time):
    """Return accounts only when two complete passes agree. Restart from zero otherwise."""
    if (type(scope) is not discovery.Scope or type(scope.source) is not str
            or type(version) is not int or type(endpoint) is not Endpoint):
        raise Refused("malformed")
    contract = CONTRACTS.get((scope.source, version))
    if contract is None:
        raise Refused("malformed")
    if type(credential) is not Credential or endpoint.issuer != scope.issuer:
        raise Refused("denied")
    first = _pass(contract, scope, endpoint, credential, clock)
    # Offset pages are not a snapshot. A change that keeps the count is only visible
    # by reading again.
    if _pass(contract, scope, endpoint, credential, clock) != first:
        raise Refused("unstable")
    return first
