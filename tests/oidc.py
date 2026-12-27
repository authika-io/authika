"""Run against cargo run --locked --example oidc with PyJWT[crypto]."""
import base64
import hashlib
import json
import secrets
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from threading import Barrier
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt

CALLBACK = "http://127.0.0.1:9000/callback"
NATIVE_CALLBACK = "io.authika.demo:/callback"
ISSUER = "http://127.0.0.1:8081/east"


def exchange(path, form, bearer):
    conn = HTTPConnection("127.0.0.1", 8081, timeout=5)
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    conn.request("GET" if form is None else "POST", path,
                 None if form is None else urlencode(form), headers)
    response = conn.getresponse()
    body = response.read()
    conn.close()
    return response, body


def request(path, form=None, bearer=None, status=200, error=None):
    response, body = exchange(path, form, bearer)
    if status is None:
        return response.status
    assert response.status == status, (path.split("?")[0], response.status)
    if error is not None:
        assert response.getheader("Location") is None
        assert response.getheader("Cache-Control") == "no-store"
        assert json.loads(body) == {"error": error}
        return
    if path.endswith("/revoke"):
        assert response.getheader("Cache-Control") == "no-store"
        if status == 200:
            assert body == b""
        else:
            assert json.loads(body) in ({"error": "invalid_request"}, {"error": "invalid_client"})
        return
    if status == 303:
        return urlsplit(response.getheader("Location"))
    if status == 200:
        return json.loads(body)


def authorization(realm):
    assert realm in ("east", "west")
    client = realm + "-web"
    verifier = secrets.token_urlsafe(32)
    digest = hashlib.sha256(verifier.encode()).digest()
    params = dict(client_id=client, redirect_uri=CALLBACK, scope="openid",
                  response_type="code", state=secrets.token_urlsafe(), nonce=secrets.token_urlsafe(),
                  code_challenge_method="S256",
                  code_challenge=base64.urlsafe_b64encode(digest).decode().rstrip("="))
    return params, verifier


def grant(realm="east"):
    params, verifier = authorization(realm)
    foreign = "west-web" if realm == "east" else "east-web"
    for override in [dict(code_challenge_method="plain"),
                     dict(client_id=foreign)]:
        request(f"/{realm}/authorize?" + urlencode(params | override), status=400)
    location = request(f"/{realm}/authorize?" + urlencode(params), status=303)
    assert location._replace(query="").geturl() == CALLBACK
    query = parse_qs(location.query)
    assert query["state"] == [params["state"]] and query["iss"] == [f"http://127.0.0.1:8081/{realm}"]
    return dict(client_id=params["client_id"], code=query["code"][0], grant_type="authorization_code",
                code_verifier=verifier, redirect_uri=CALLBACK), params["nonce"]


def refresh(tokens):
    return dict(client_id="east-web", grant_type="refresh_token",
                refresh_token=tokens["refresh_token"])


def test_callbacks(realm):
    params, _ = authorization(realm)
    params.pop("redirect_uri")
    endpoint = f"/{realm}/authorize?"
    invalid = (
        "", "*", CALLBACK + "/", CALLBACK + "#fragment", CALLBACK + "?next=https://other.test",
        CALLBACK + "/../callback", CALLBACK.replace("callback", "%63allback"),
        CALLBACK.replace("9000", "9001"), CALLBACK.replace("127.0.0.1", "localhost"),
        CALLBACK.replace("127.0.0.1", "127.0.0.1@other.test"), "example.app:/callback",
        "//other.test/callback",
    )
    request(endpoint + urlencode(params), status=400, error="invalid_request")
    for uri in invalid:
        request(endpoint + urlencode(params | dict(redirect_uri=uri)),
                status=400, error="invalid_request")
    for first, second in [(CALLBACK, invalid[-1]), (invalid[-1], CALLBACK), (CALLBACK, CALLBACK)]:
        fields = list(params.items()) + [("redirect_uri", first), ("redirect_uri", second)]
        request(endpoint + urlencode(fields), status=400, error="invalid_request")

    token = f"/{realm}/token"
    form, _ = grant(realm)
    duplicate = list(form.items()) + [("redirect_uri", invalid[-1])]
    request(token, duplicate, status=400, error="invalid_request")
    # Parser rejection precedes code lookup. A parsed mismatch consumes the code.
    request(token, form)
    for replacement in ({}, dict(redirect_uri=CALLBACK + "#fragment")):
        grant_form, _ = grant(realm)
        bad = grant_form.copy()
        bad.pop("redirect_uri")
        request(token, bad | replacement, status=400, error="invalid_grant")
        request(token, grant_form, status=400, error="invalid_grant")


def test_pkce(realm):
    endpoint = f"/{realm}/authorize?"
    token = f"/{realm}/token"
    params, _ = authorization(realm)
    for field in ("code_challenge", "code_challenge_method"):
        missing = params.copy()
        del missing[field]
        duplicate = list(params.items()) + [(field, params[field])]
        for fields in (missing, duplicate):
            request(endpoint + urlencode(fields), status=400, error="invalid_request")
    for challenge in ("", "a" * 42, "a" * 44, params["code_challenge"] + "="):
        request(endpoint + urlencode(params | {"code_challenge": challenge}),
                status=400, error="invalid_request")
    for method in ("plain", "s256", ""):
        request(endpoint + urlencode(params | {"code_challenge_method": method}),
                status=400, error="invalid_request")

    # Each parsed bad exchange consumes its own fresh code, even when a
    # correct verifier is subsequently presented. Never log the input.
    for bad in (None, "", "a" * 42, "a" * 129, "!" * 43, secrets.token_urlsafe(32)):
        form, _ = grant(realm)
        invalid = form.copy()
        if bad is None:
            del invalid["code_verifier"]
        else:
            invalid["code_verifier"] = bad
        request(token, invalid, status=400, error="invalid_grant")
        request(token, form, status=400, error="invalid_grant")

    form, _ = grant(realm)
    duplicate = list(form.items()) + [("code_verifier", form["code_verifier"])]
    request(token, duplicate, status=400, error="invalid_request")
    # Parser rejection precedes code consumption. A successful exchange
    # is single-use, and replay revokes its associated session.
    issued = request(token, form)
    request(token, form, status=400, error="invalid_grant")
    request(f"/{realm}/userinfo", bearer=issued["access_token"], status=401)


def test_rotation_race(realm):
    path = "/" + realm
    endpoint = path + "/token"
    form, _ = grant(realm)
    original = request(endpoint, form)
    other = request(endpoint, grant(realm)[0])
    payload = refresh(original) | {"client_id": form["client_id"]}
    ready = Barrier(2, timeout=5)

    def rotate():
        ready.wait()
        response, body = exchange(endpoint, payload, None)
        if response.status == 400:
            assert response.getheader("Cache-Control") == "no-store"
            assert json.loads(body) == {"error": "invalid_grant"}
            return None
        assert response.status == 200
        return json.loads(body)

    with ThreadPoolExecutor(2) as pool:
        attempts = [pool.submit(rotate) for _ in range(2)]
        winners = [result for job in attempts if (result := job.result()) is not None]
    assert len(winners) == 1
    winner = winners[0]
    for key in ("access_token", "refresh_token"):
        assert winner[key] and winner[key] != original[key]
    # The losing replay revokes even the newly issued successor.
    for tokens in (original, winner):
        request(path + "/userinfo", bearer=tokens["access_token"], status=401)
        request(endpoint, payload | {"refresh_token": tokens["refresh_token"]},
                status=400, error="invalid_grant")
    request(path + "/userinfo", bearer=other["access_token"])
    request(path + "/logout", {}, other["access_token"], 204)


def test_session_binding(realm):
    path = "/" + realm
    other = "west" if realm == "east" else "east"
    tokens = request(path + "/token", grant(realm)[0])
    access = tokens["access_token"]
    logout = path + "/logout"
    form = dict(client_id=realm + "-web", post_logout_redirect_uri=CALLBACK)
    for invalid in [dict(client_id=other + "-web"), dict(post_logout_redirect_uri=CALLBACK + "/"),
                    dict(post_logout_redirect_uri=CALLBACK + "?next=untrusted"),
                    dict(post_logout_redirect_uri="https://untrusted.invalid/")]:
        response, body = exchange(logout, form | invalid, access)
        assert response.status == 400 and not body and not response.getheader("Location")
    request(logout + "?client_id=bad", {}, access, 400)
    request("/" + other + "/logout", form | dict(client_id=other + "-web"), access, 401)
    for credential in (None, tokens["refresh_token"], tokens["id_token"], "invalid"):
        request(path + "/userinfo", bearer=credential, status=401)
        request(logout, form, credential, 401)
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda _: request(path + "/userinfo", bearer=access), range(4)))
        assert results == [{"sub": realm + "-alice"}] * 4
        attempts = list(pool.map(lambda _: exchange(logout, form, access), range(4)))
    assert sorted(r.status for r, _ in attempts) == [303, 401, 401, 401]
    for response, body in attempts:
        assert not body and response.getheader("Cache-Control") == "no-store"
        assert response.getheader("Location") == (CALLBACK if response.status == 303 else None)
    request(path + "/userinfo", bearer=access, status=401)
    request(path + "/token", refresh(tokens) | dict(client_id=form["client_id"]), status=400)


def test_refresh_against_revocation(realm):
    path = "/" + realm
    client = realm + "-web"
    tokens = request(path + "/token", grant(realm)[0])
    ready = Barrier(2, timeout=5)

    def revoke():
        ready.wait()
        request(path + "/revoke", dict(client_id=client, token=tokens["refresh_token"]))

    with ThreadPoolExecutor(2) as pool:
        task = pool.submit(revoke)
        ready.wait()
        response, body = exchange(path + "/token", refresh(tokens) | dict(client_id=client), None)
        task.result()
    assert response.status in (200, 400)
    request(path + "/userinfo", bearer=tokens["access_token"], status=401)
    if response.status == 200:
        successor = json.loads(body)
        request(path + "/userinfo", bearer=successor["access_token"], status=401)
        request(path + "/token", refresh(successor) | dict(client_id=client),
                status=400, error="invalid_grant")
    else:
        assert json.loads(body) == {"error": "invalid_grant"}


def test_native_client(realm):
    params, verifier = authorization(realm)
    params |= dict(client_id=realm + "-native", redirect_uri=NATIVE_CALLBACK)
    endpoint = f"/{realm}/authorize?"
    other = "west" if realm == "east" else "east"
    for override in (dict(redirect_uri=CALLBACK), dict(client_id=realm + "-web"),
                     dict(client_id=other + "-native"),
                     dict(redirect_uri="io.authika.demo://callback"),
                     dict(redirect_uri="IO.authika.demo:/callback"),
                     dict(redirect_uri=NATIVE_CALLBACK + "?next=1")):
        request(endpoint + urlencode(params | override), status=400, error="invalid_request")

    def sign_in():
        location = request(endpoint + urlencode(params), status=303)
        assert location._replace(query="").geturl() == NATIVE_CALLBACK
        return dict(client_id=params["client_id"], code=parse_qs(location.query)["code"][0],
                    grant_type="authorization_code", code_verifier=verifier,
                    redirect_uri=NATIVE_CALLBACK)

    token, revoke = f"/{realm}/token", f"/{realm}/revoke"
    web = dict(client_id=realm + "-web", redirect_uri=CALLBACK)
    form = sign_in()
    request(token, form | web, status=400, error="invalid_grant")
    request(token, form, status=400, error="invalid_grant")
    tokens = request(token, sign_in())
    claims = jwt.decode(tokens["id_token"], options={"verify_signature": False})
    assert claims["aud"] == params["client_id"]
    renewal = dict(client_id=params["client_id"], grant_type="refresh_token",
                   refresh_token=tokens["refresh_token"])
    request(token, renewal | dict(client_id=realm + "-web"), status=400, error="invalid_grant")
    request(revoke, dict(client_id=realm + "-web", token=tokens["refresh_token"]))
    tokens = request(token, renewal)
    request(f"/{realm}/userinfo", bearer=tokens["access_token"])
    request(revoke, dict(client_id=params["client_id"], token=tokens["refresh_token"]))
    request(f"/{realm}/userinfo", bearer=tokens["access_token"], status=401)


def test_flow():
    for realm in ("east", "west"):
        test_pkce(realm)
        test_rotation_race(realm)
        test_session_binding(realm)
        test_refresh_against_revocation(realm)
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(test_callbacks, ("east", "west")))
        list(pool.map(test_native_client, ("east", "west")))
    metadata = request("/east/.well-known/openid-configuration")
    assert metadata["issuer"] == ISSUER and metadata["jwks_uri"] == ISSUER + "/keys"
    bad, _ = grant()
    request("/east/token", bad | dict(code_verifier="x" * 43), status=400)
    request("/east/token", bad, status=400)
    race, _ = grant()
    with ThreadPoolExecutor(2) as pool:
        results = pool.map(lambda _: request("/east/token", race, status=None), range(2))
        assert sorted(results) == [200, 400]
    replay, _ = grant()
    original = request("/east/token", replay)
    successor = request("/east/token", refresh(original))
    request("/east/token", replay, status=400)
    request("/east/userinfo", bearer=successor["access_token"], status=401)
    request("/east/token", refresh(successor), status=400)
    form, nonce = grant()
    request("/west/token", form | dict(client_id="west-web"), status=400)
    tokens = request("/east/token", form)
    assert jwt.get_unverified_header(tokens["id_token"])["kid"] == request("/east/keys")["keys"][0]["kid"]
    keys = [jwt.PyJWK.from_dict(request("/" + name + "/keys")["keys"][0]).key
            for name in ("east", "west")]

    def verify(key, issuer, audience):
        return jwt.decode(tokens["id_token"], key, algorithms=["RS256"], issuer=issuer,
                          audience=audience, options={"require": ["exp", "iat", "sub"]})

    claims = verify(keys[0], ISSUER, "east-web")
    assert claims["nonce"] == nonce and claims["sub"] == "east-alice"
    for args in [(keys[1], ISSUER, "east-web"), (keys[0], ISSUER, "west-web"),
                 (keys[0], ISSUER + "x", "east-web")]:
        try:
            verify(*args)
        except jwt.InvalidTokenError:
            continue
        raise AssertionError("invalid token accepted")
    access = tokens["access_token"]
    assert request("/east/userinfo", bearer=access)["sub"] == claims["sub"]
    request("/west/userinfo", bearer=access, status=401)
    request("/west/token", refresh(tokens) | dict(client_id="west-web"), status=400)
    rotated = request("/east/token", refresh(tokens))
    request("/east/userinfo", bearer=access, status=401)
    request("/east/token", refresh(tokens), status=400)
    request("/east/userinfo", bearer=rotated["access_token"], status=401)
    fresh = request("/east/token", grant()[0])
    request("/east/logout", {}, fresh["access_token"], 204)
    request("/east/token", refresh(fresh), status=400)
    request("/east/userinfo", bearer=fresh["access_token"], status=401)


def test_revocation():
    metadata = request("/east/.well-known/openid-configuration")
    assert metadata["revocation_endpoint"] == ISSUER + "/revoke"
    assert metadata["revocation_endpoint_auth_methods_supported"] == ["none"]
    for kind in ("access_token", "refresh_token"):
        tokens = request("/east/token", grant()[0])
        form = dict(client_id="east-web", token=tokens[kind])
        request("/east/revoke", dict(client_id="east-web"), status=400)
        request("/east/revoke", form | dict(token=""), status=400)
        request("/east/revoke", list(form.items()) + [("token", "extra")], status=400)
        request("/east/revoke", form | dict(client_id="west-web"), status=400)
        request("/east/revoke", form | dict(client_secret="fixture"), status=400)
        request("/east/revoke", form, bearer="fixture", status=400)
        request("/west/revoke", form | dict(client_id="west-web"))
        request("/east/revoke", form | dict(token="unknown"))
        request("/east/userinfo", bearer=tokens["access_token"])
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(lambda _: request("/east/revoke", form | dict(token_type_hint="other")),
                          range(2)))
        request("/east/revoke", form)
        request("/east/userinfo", bearer=tokens["access_token"], status=401)
        request("/east/token", refresh(tokens), status=400)
    old = request("/east/token", grant()[0])
    new = request("/east/token", refresh(old))
    request("/east/revoke", dict(client_id="east-web", token=old["refresh_token"]))
    request("/east/userinfo", bearer=new["access_token"], status=401)
    request("/east/token", refresh(new), status=400)


if __name__ == "__main__":
    test_flow()
    test_revocation()
    print("OIDC demo checks passed")
