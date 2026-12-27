"""Check both live demos against their published specifications.

Run from the repository root after cargo build --locked --example admin --example oidc.
Requires PyJWT[crypto] and free loopback ports 8081 and 8082.
"""
from contextlib import contextmanager
from http.client import HTTPConnection
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from oidc import exchange, grant
from sdk_live import local_issuer
from tools.api import contract

TYPES = {"string": str, "integer": int, "boolean": bool, "null": type(None), "array": list, "object": dict}


def conforms(spec, schema, value):
    """Validate the subset of JSON Schema that the contract tool accepts."""
    if "$ref" in schema:
        schema = spec["components"]["schemas"][schema["$ref"].rsplit("/", 1)[1]]
    if schema.keys() - contract.KNOWN:
        return False
    if "oneOf" in schema:
        return sum(conforms(spec, option, value) for option in schema["oneOf"]) == 1
    kinds = schema.get("type", list(TYPES))
    if type(value) not in [TYPES[k] for k in ([kinds] if isinstance(kinds, str) else kinds)]:
        return False
    if "enum" in schema and value not in schema["enum"]:
        return False
    if isinstance(value, str):
        return (len(value) >= schema.get("minLength", 0)
                and re.search(schema.get("pattern", ""), value) is not None)
    if isinstance(value, list):
        return (len(value) <= schema.get("maxItems", len(value))
                and all(conforms(spec, schema["items"], item) for item in value))
    if isinstance(value, dict):
        # Unspecified fields are a drift in this repository, although clients ignore them.
        return (set(schema.get("required", [])) <= value.keys() <= schema["properties"].keys()
                and all(conforms(spec, schema["properties"][k], v) for k, v in value.items()))
    return True


def latest(name):
    return json.loads(contract.published(contract.API)[name][-1].read_text())


@contextmanager
def local_admin(binary="target/debug/examples/admin"):
    """Start the administration example and yield its credentials by name."""
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp, "credentials")
        with subprocess.Popen([binary, path]) as process:
            try:
                for _ in range(100):
                    if process.poll() is not None:
                        raise RuntimeError("Administration example exited before startup")
                    try:
                        connection = HTTPConnection("127.0.0.1", 8082, timeout=5)
                        connection.request("GET", "/")
                        connection.getresponse().read()
                        break
                    except ConnectionRefusedError:
                        time.sleep(0.1)
                else:
                    raise TimeoutError("Administration example unavailable")
                lines = path.read_text().splitlines()
                yield {line.split(":")[0]: line for line in lines}
            finally:
                process.terminate()


def call(credential, status, **fields):
    connection = HTTPConnection("127.0.0.1", 8082, timeout=5)
    connection.request("POST", "/api", urlencode({"credential": credential} | fields),
                       {"Content-Type": "application/x-www-form-urlencoded"})
    response = connection.getresponse()
    body = response.read()
    connection.close()
    assert response.status == status, (fields, response.status)
    assert credential.encode() not in body
    spec = latest("admin-demo")
    declared = spec["paths"]["/api"]["post"]["responses"][str(status)]
    if status != 200:
        return None
    value = json.loads(body)
    assert conforms(spec, declared["content"]["application/json"]["schema"], value), fields
    return value


def administration():
    spec = latest("admin-demo")
    with local_admin() as users:
        admin, viewer, west = users["east-admin"], users["east-view"], users["west-admin"]
        user = dict(realm="east", kind="user")
        versions = {name: call(admin, 200, operation="create", id=name, label=name, **user)["version"]
                    for name in ("alice", "bob", "carol")}
        cursor, seen = {}, []
        while True:
            page = call(viewer, 200, operation="list", limit=2, **user, **cursor)
            seen += [item["id"] for item in page["items"]]
            if page["next"] is None:
                break
            cursor = {"cursor": page["next"]}
        assert seen == ["alice", "bob", "carol"]
        values = {"id": "alice", "label": "alice", "version": versions["alice"]}
        for operation, details in spec["paths"]["/api"]["post"]["x-authika-operations"].items():
            needed = {name: values[name] for name in details["requires"]}
            call(west, 403, operation=operation, **user, **needed)
            call("east-admin:invalid", 401, operation=operation, **user, **needed)
            if not details["idempotent"]:
                call(viewer, 403, operation=operation, **user, **needed)
        for operation in ("update", "disable", "enable", "delete"):
            call(admin, 409, operation=operation, **user, **values | {"version": versions["bob"]})
            result = call(admin, 200, operation=operation, **user, **values)
            values["version"] = result and result["version"]
        call(admin, 404, operation="read", id="alice", **user)
        call(admin, 400, operation="list", limit=101, **user)


def issuer():
    spec = latest("oidc-demo")

    def check(path, method, response, realm="east"):
        reply, body = response
        declared = spec["paths"]["/{realm}" + path][method]["responses"][str(reply.status)]
        content = declared.get("content")
        if content:
            assert conforms(spec, content["application/json"]["schema"], json.loads(body)), path
            return json.loads(body)
        return None

    with local_issuer():
        for path in ("/.well-known/openid-configuration", "/keys"):
            assert check(path, "get", exchange("/east" + path, None, None))
        form, _ = grant()
        tokens = check("/token", "post", exchange("/east/token", form, None))
        assert "error" in check("/token", "post", exchange("/east/token", form, None))
        form, _ = grant()
        tokens = check("/token", "post", exchange("/east/token", form, None))
        bearer = tokens["access_token"]
        assert check("/userinfo", "get", exchange("/east/userinfo", None, bearer))
        assert "error" in check("/authorize", "get", exchange("/east/authorize", None, None))
        for expected in (204, 401):
            reply = exchange("/east/logout", {}, bearer)
            assert reply[0].status == expected
            check("/logout", "post", reply)
        check("/userinfo", "get", exchange("/east/userinfo", None, bearer))
        for value in ({}, {"client_id": "east-web", "token": "unknown"}):
            check("/revoke", "post", exchange("/east/revoke", value, None))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without Python optimization")
    administration()
    issuer()
    print("Live administration and issuer responses match their specifications")
