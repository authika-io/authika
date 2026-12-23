"""Loopback-only confidential clients and introspection tests."""
import base64
import json
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import urlencode

from oidc import authorization, grant, request
from sdk_live import local_issuer


def exercise(file):
    secrets = dict(line.split(":") for line in file.read_text().splitlines())
    assert file.stat().st_mode & 0o777 == 0o600
    file.unlink()
    assert set(secrets) == {f"{r}-{c}" for r in ("east", "west")
                            for c in ("service", "inspector")}

    def post(path, form, client=None, status=200):
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if client:
            pair = f"{client}:{secrets.get(client, 'wrong')}"
            headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
        conn = HTTPConnection("127.0.0.1", 8081, timeout=5)
        try:
            conn.request("POST", path, urlencode(form), headers)
            response = conn.getresponse()
            raw = response.read()
            assert response.status == status
            assert response.getheader("Cache-Control") == "no-store"
            if status == 401:
                assert response.getheader("WWW-Authenticate").startswith("Basic ")
            for secret in secrets.values():
                assert secret.encode() not in raw
            return json.loads(raw) if raw else None
        finally:
            conn.close()

    service, inspector = "east-service", "east-inspector"
    meta = request("/east/.well-known/openid-configuration")
    assert meta["introspection_endpoint"] == meta["issuer"] + "/introspect"
    assert "client_credentials" in meta["grant_types_supported"]
    form = dict(grant_type="client_credentials", scope="demo.read")
    for caller in (None, "east-web", "west-service", inspector):
        post("/east/token", form, caller, 401)
    for extra in (dict(client_id=service), dict(scope="openid"), dict(refresh_token="x")):
        post("/east/token", form | extra, service, 400)
    secrets[service], secrets[inspector] = secrets[inspector], secrets[service]
    post("/east/token", form, service, 401)
    post("/east/introspect", dict(token="unknown"), inspector, 401)
    secrets[service], secrets[inspector] = secrets[inspector], secrets[service]
    params, _ = authorization("east")
    request("/east/authorize?" + urlencode(params | dict(client_secret="invalid")), status=400)
    public = grant()[0]
    post("/east/token", public | dict(client_secret=secrets[service]), None, 400)
    post("/east/token", public, service, 401)
    user = post("/east/token", public)
    inactive = dict(active=False)

    def inspect(token):
        return post("/east/introspect", dict(token=token), inspector)

    assert inspect(user["refresh_token"]) == inactive
    assert inspect(user["access_token"]) == dict(active=True, client_id="east-web", scope="openid")
    post("/east/revoke", dict(token=user["access_token"]), service)
    assert inspect(user["access_token"])["active"]
    post("/east/revoke", dict(token=user["access_token"], client_id="east-web"))
    assert inspect(user["access_token"]) == inactive
    assert inspect("unknown") == inactive
    post("/east/introspect", [("token", "a"), ("token", "b")], inspector, 400)
    post("/east/introspect", dict(token=""), inspector, 400)

    def issue(_):
        result = post("/east/token", form, service)
        token = result.pop("access_token")
        assert result == dict(expires_in=120, scope="demo.read", token_type="Bearer")
        return token

    with ThreadPoolExecutor(4) as pool:
        tokens = list(pool.map(issue, range(4)))
        assert len(set(tokens)) == 4
        target = dict(token=tokens[0])
        for caller in (None, service, "west-inspector"):
            post("/east/introspect", target, caller, 401)
        assert post("/west/introspect", target, "west-inspector") == inactive
        request("/east/userinfo", bearer=tokens[0], status=401)
        post("/east/revoke", target | dict(client_id="east-web"))
        post("/west/revoke", target, "west-service")
        assert inspect(tokens[0]) == dict(active=True, client_id=service, scope="demo.read")
        list(pool.map(lambda _: post("/east/revoke", target, service), range(4)))
        assert inspect(tokens[0]) == inactive
        assert all(r["active"] for r in pool.map(inspect, tokens[1:]))
        list(pool.map(issue, range(125)))
        post("/east/token", form, service, 503)
        post("/east/revoke", dict(token=tokens[1]), service)
        issue(None)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without Python optimization")
    binary = sys.argv[1]
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "credentials"
        with local_issuer(binary, "--service-file", path):
            exercise(path)
        path.write_text("existing")
        attempt = subprocess.run([binary, "--service-file", path], timeout=10, capture_output=True)
        assert attempt.returncode != 0 and path.read_text() == "existing"
    print("Confidential client and introspection checks passed")
