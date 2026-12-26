"""Verify the synthetic issuer on an OS-assigned port, independent of Host."""
import json
import re
import select
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt
from oidc import CALLBACK, authorization

DISCOVERY = "/.well-known/openid-configuration"


def exercise(proc):
    def notice():
        if not select.select([proc.stderr], [], [], 20)[0]:
            raise TimeoutError("Issuer did not respond")
        return proc.stderr.readline().strip()

    bound = re.fullmatch(rb"Listening on http://127\.0\.0\.1:(\d+)", notice())
    assert bound
    port = int(bound[1])
    assert 0 < port <= 65535 and port != 9000
    origin = f"http://127.0.0.1:{port}"

    def request(path, status=200, form=None):
        headers = {"Host": "untrusted.invalid", "X-Forwarded-Host": "untrusted.invalid",
                   "X-Forwarded-Proto": "https", "Forwarded": "host=untrusted.invalid;proto=https"}
        if form is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET" if form is None else "POST", path,
                         None if form is None else urlencode(form), headers)
            response = conn.getresponse()
            body = response.read()
            assert response.status == status
            if status == 404:
                assert not body and not response.getheader("Location")
                return None
            assert response.getheader("Cache-Control") == "no-store"
            if status == 303:
                return urlsplit(response.getheader("Location"))
            assert b"untrusted" not in body
            return json.loads(body)
        finally:
            conn.close()

    def check(realm):
        path = "/" + realm
        issuer = origin + path
        metadata = request(path + DISCOVERY)
        assert metadata["issuer"] == issuer
        for key, route in [("authorization_endpoint", "authorize"), ("token_endpoint", "token"),
                           ("revocation_endpoint", "revoke"), ("userinfo_endpoint", "userinfo"),
                           ("jwks_uri", "keys")]:
            assert metadata[key] == issuer + "/" + route
        assert metadata["code_challenge_methods_supported"] == ["S256"]
        assert metadata["grant_types_supported"] == ["authorization_code", "refresh_token"]
        assert metadata["scopes_supported"] == ["openid"]
        assert "introspection_endpoint" not in metadata
        params, verifier = authorization(realm)
        redirect = request(path + "/authorize?" + urlencode(params), 303)
        assert redirect._replace(query="").geturl() == CALLBACK
        fields = parse_qs(redirect.query)
        assert fields["iss"] == [issuer] and fields["state"] == [params["state"]]
        tokens = request(path + "/token", form=dict(
            client_id=params["client_id"], grant_type="authorization_code",
            redirect_uri=CALLBACK, code_verifier=verifier, code=fields["code"][0]))
        key = jwt.PyJWK.from_dict(request(path + "/keys")["keys"][0]).key
        claims = jwt.decode(tokens["id_token"], key, issuer=issuer, audience=params["client_id"],
                            algorithms=["RS256"], options={"require": ["exp", "nonce", "sub"]})
        assert claims["nonce"] == params["nonce"] and claims["sub"] == realm + "-alice"

    with ThreadPoolExecutor(2) as pool:
        list(pool.map(check, ("east", "west")))
    for path in ("/unknown", "/East", "/east/", "/east%2Fwest"):
        request(path + DISCOVERY, 404)
    for operation in ("disable", "enable"):
        proc.stdin.write(f"{operation} east realm\n".encode())
        proc.stdin.flush()
        assert notice() == b"Applied"
        if operation == "disable":
            request("/east" + DISCOVERY, 404)
            request("/east/keys", 404)
            check("west")
        else:
            check("east")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without Python optimization")
    with subprocess.Popen([sys.argv[1], "--port", "0", "--console"],
                          stdin=subprocess.PIPE, stderr=subprocess.PIPE) as issuer:
        try:
            exercise(issuer)
        finally:
            issuer.terminate()
    print("Listener-bound discovery, redirect and signed issuer checks passed")
