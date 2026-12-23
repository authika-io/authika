"""Public key rollover and issuer controls for the local fixture only."""
import json
import select
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode

import jwt
from oidc import ISSUER, authorization, exchange, grant, request
from sdk_live import local_issuer


def keys(realm):
    response, body = exchange(f"/{realm}/keys", None, None)
    assert response.status == 200 and response.getheader("Cache-Control") == "no-store"
    result = {}
    for key in json.loads(body)["keys"]:
        assert set(key) <= {"kty", "alg", "kid", "use", "n", "e", "key_ops"}
        assert key["kty"] == "RSA" and key["alg"] == "RS256"
        assert key["kid"] and key["kid"] not in result
        result[key["kid"]] = jwt.PyJWK.from_dict(key).key
    return result


def verify(tokens, nonce, public):
    token = tokens["id_token"]
    kid = jwt.get_unverified_header(token)["kid"]
    claims = jwt.decode(token, public[kid], algorithms=["RS256"], issuer=ISSUER,
                        audience="east-web", options={"require": ["exp", "iat", "sub", "nonce"]})
    assert set(claims) == {"iss", "aud", "sub", "iat", "exp", "nonce"}
    assert claims["nonce"] == nonce and claims["sub"] == "east-alice"
    assert claims["exp"] - claims["iat"] == 120
    return kid


def run(binary):
    with local_issuer(binary, "--console", stdin=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        def command(line, success=True):
            proc.stdin.write((line + "\n").encode())
            proc.stdin.flush()
            assert select.select([proc.stderr], [], [], 10)[0]
            assert proc.stderr.readline().strip() == (b"Applied" if success else b"Rejected control command")

        west = keys("west")
        initial = keys("east")
        assert len(west) == len(initial) == 1 and not west.keys() & initial.keys()
        command("rotate unknown keys", False)
        command("revoke east keys extra", False)
        request("/east/keys", {"rotate": "yes"}, status=405)
        form, nonce = grant()
        for extra, error in [({"scope": "admin"}, "invalid_scope"),
                             ({"refresh_token": "mixed"}, "invalid_request"),
                             ({"grant_type": "password"}, "unsupported_grant_type")]:
            request("/east/token", form | extra, status=400, error=error)
        original = request("/east/token", form)
        old = verify(original, nonce, initial)
        with ThreadPoolExecutor(2) as pool:
            rotation = pool.submit(command, "rotate east keys")
            concurrent, state = grant()
            raced = request("/east/token", concurrent)
            rotation.result()
        overlap = keys("east")
        assert len(overlap) == 2 and old in overlap
        verify(original, nonce, overlap)
        verify(raced, state, overlap)
        form, nonce = grant()
        current = request("/east/token", form)
        assert verify(current, nonce, overlap) != old
        command("rotate east keys", False)
        assert keys("east").keys() == overlap.keys()
        pending, _ = grant()
        command("revoke east keys")
        assert not keys("east")
        request("/east/userinfo", bearer=current["access_token"], status=401)
        request("/east/token", pending, status=400, error="invalid_grant")
        params, _ = authorization("east")
        request("/east/authorize?" + urlencode(params), status=400, error="temporarily_unavailable")
        command("rotate east keys")
        recovered = keys("east")
        assert len(recovered) == 1 and not recovered.keys() & overlap.keys()
        form, nonce = grant()
        verify(request("/east/token", form), nonce, recovered)
        assert keys("west").keys() == west.keys()
        command("disable east realm")
        request("/east/.well-known/openid-configuration", status=404)
        request("/east/keys", status=404)
        request("/west/.well-known/openid-configuration")
        command("enable east realm")
        assert request("/east/.well-known/openid-configuration")["issuer"] == ISSUER


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without Python optimization")
    run(sys.argv[1])
    print("Signing, overlap, emergency revocation and recovery checks passed")
