"""Downgrade, enumeration, forgery and flooding checks. Own loopback issuer only."""
import base64
import hashlib
import hmac
import json
import socket
import sys
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from urllib.parse import urlencode

import jwt
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from oidc import ISSUER, authorization, exchange, grant, request
from sdk_live import local_issuer


def raw(method, path, headers=(), body=None):
    conn = HTTPConnection("127.0.0.1", 8081, timeout=5)
    try:
        conn.putrequest(method, path)
        for name, value in headers:
            conn.putheader(name, value)
        if body is not None:
            conn.putheader("Content-Type", "application/x-www-form-urlencoded")
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        response = conn.getresponse()
        return response.status, response.read(), response
    finally:
        conn.close()


def downgrade():
    params, _ = authorization("east")
    for change in [dict(response_type="token"), dict(response_type="id_token"),
                   dict(response_type="code id_token"), dict(response_type="none"),
                   dict(response_mode="fragment"), dict(request_uri="https://other.test/r")]:
        request("/east/authorize?" + urlencode(params | change), status=400, error="invalid_request")
    for method, path in (("POST", "/east/authorize"), ("GET", "/east/token"), ("GET", "/east/revoke")):
        assert raw(method, path, body=b"" if method == "POST" else None)[0] == 405
    for grant_type in ("password", "implicit", "urn:ietf:params:oauth:grant-type:device_code"):
        request("/east/token", dict(client_id="east-web", grant_type=grant_type),
                status=400, error="unsupported_grant_type")
    tokens = request("/east/token", grant()[0])
    access = tokens["access_token"]
    # Tokens in a URL or body leak through logs and history. Only the header counts.
    for method, path, body in [("GET", "/east/userinfo?access_token=" + access, None),
                               ("POST", "/east/userinfo", urlencode(dict(access_token=access)).encode())]:
        status, content, response = raw(method, path, body=body)
        assert status == 401 and not content and response.getheader("WWW-Authenticate") == "Bearer"
    bearer = ("Authorization", "Bearer " + access)
    assert raw("GET", "/east/userinfo", [bearer, bearer])[0] == 401
    assert raw("GET", "/east/userinfo", [bearer])[0] == 200
    assert raw("POST", "/east/userinfo", [bearer], b"")[0] == 200


def forgery():
    form, _ = grant()
    token = request("/east/token", form)["id_token"]
    header, claims, _ = token.split(".")
    keys = {name: jwt.PyJWK.from_dict(request(f"/{name}/keys")["keys"][0]).key for name in ("east", "west")}

    def encode(value):
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode()

    def accepted(candidate, key="east"):
        try:
            jwt.decode(candidate, keys[key], algorithms=["RS256"], issuer=ISSUER, audience="east-web")
            return True
        except jwt.InvalidTokenError:
            return False

    assert accepted(token) and not accepted(token, "west")
    fields = json.loads(base64.urlsafe_b64decode(header + "=="))
    unsigned = encode(json.dumps(fields | {"alg": "none"}).encode()) + "." + claims + "."
    # Classic confusion: the public key used as a shared HMAC secret.
    signed = encode(json.dumps(fields | {"alg": "HS256"}).encode()) + "." + claims
    pem = keys["east"].public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    confused = signed + "." + encode(hmac.digest(pem, signed.encode(), hashlib.sha256))
    altered = json.loads(base64.urlsafe_b64decode(claims + "==")) | {"sub": "east-admin"}
    swapped = header + "." + encode(json.dumps(altered).encode()) + "." + token.split(".")[2]
    for candidate in (unsigned, confused, swapped):
        assert not accepted(candidate)
        request("/east/userinfo", bearer=candidate, status=401)


def enumeration():
    """Existing, foreign and invented identifiers must be indistinguishable."""
    params, _ = authorization("east")
    answers = {exchange("/east/authorize?" + urlencode(params | {"client_id": client}), None, None)[1]
               for client in ("west-web", "invented", "east-WEB")}
    assert len(answers) == 1
    spent, _ = grant()
    request("/east/token", spent)
    foreign, _ = grant("west")
    codes = [spent["code"], foreign["code"], "A" * 43]
    answers = {exchange("/east/token", spent | {"code": code}, None)[1] for code in codes}
    assert answers == {b'{"error":"invalid_grant"}'}
    request("/west/token", foreign)  # The probe must not consume another realm's code.
    live = request("/east/token", grant()[0])
    answers = [exchange("/west/userinfo", None, token) for token in (live["access_token"], "A" * 43)]
    assert {(r.status, body, r.getheader("WWW-Authenticate")) for r, body in answers} == {(401, b"", "Bearer")}
    request("/east/userinfo", bearer=live["access_token"])


def healthy(realm):
    """A complete sign-in still works."""
    tokens = request(f"/{realm}/token", grant(realm)[0])
    assert request(f"/{realm}/userinfo", bearer=tokens["access_token"]) == {"sub": realm + "-alice"}


def resources():
    status, body, _ = raw("POST", "/east/token", body=b"code=" + b"a" * (3 << 20))
    assert status in (400, 413) and b"aaaa" not in body
    # Incomplete requests must not hold up other callers.
    stalled = [socket.create_connection(("127.0.0.1", 8081), 5) for _ in range(64)]
    try:
        for conn in stalled:
            conn.sendall(b"POST /east/token HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\ncode=")
        healthy("west")
    finally:
        for conn in stalled:
            conn.close()


def pending_codes():
    params, _ = authorization("east")
    path = "/east/authorize?" + urlencode(params)
    with ThreadPoolExecutor(8) as pool:
        statuses = list(pool.map(lambda _: request(path, status=None), range(300)))
    assert statuses.count(303) == 256 and statuses.count(400) == 44
    request(path, status=400, error="temporarily_unavailable")
    healthy("west")


def stuffing():
    form = dict(client_id="east-web", grant_type="authorization_code", code="A" * 43,
                redirect_uri="http://127.0.0.1:9000/callback", code_verifier="A" * 43)
    with ThreadPoolExecutor(8) as pool:
        statuses = list(pool.map(lambda _: request("/east/token", form, status=None), range(160)))
    assert statuses.count(400) == 96 and statuses.count(429) == 64
    status, body, _ = raw("POST", "/east/token", [("X-Forwarded-For", "192.0.2.1")], urlencode(form).encode())
    assert status == 429 and not body
    healthy("west")
    request("/east/.well-known/openid-configuration")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without Python optimization")
    # Each flood needs fresh counters.
    for checks in ((downgrade, forgery, enumeration, resources), (pending_codes,), (stuffing,)):
        with local_issuer(sys.argv[1]):
            for check in checks:
                check()
                print(check.__name__, "passed")
