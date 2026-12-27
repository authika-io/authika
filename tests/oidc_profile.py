"""Compare the synthetic issuer with selected Basic OP and OAuth requirements.

This is a local pre-check. It is not the OpenID Foundation conformance suite and
supports no certification claim. The published table must match what is observed.
"""
import base64
import json
from pathlib import Path
import re
import sys
from urllib.parse import parse_qs, urlencode, urlsplit

from oidc import CALLBACK, ISSUER, authorization, exchange, grant, request
from sdk_live import local_issuer

GUIDE = Path(__file__).resolve().parents[1] / "docs/oidc-conformance.md"


def published():
    rows = re.findall(r"^\| `([a-z-]+)` \|.*\| (pass|gap) \|", GUIDE.read_text(encoding="utf-8"), re.M)
    assert len(rows) == len(dict(rows))
    return dict(rows)


def redirects(change=None, drop=()):
    """Return the callback query, or None when the issuer answers without one."""
    params, _ = authorization("east")
    params = {k: v for k, v in (params | (change or {})).items() if k not in drop}
    response, _ = exchange("/east/authorize?" + urlencode(params), None, None)
    if response.status not in (302, 303):
        return None
    target = urlsplit(response.getheader("Location"))
    assert target._replace(query="").geturl() == CALLBACK
    return parse_qs(target.query)


def observe():
    metadata = request("/east/.well-known/openid-configuration")
    form, nonce = grant()
    response, body = exchange("/east/token", form, None)
    tokens = json.loads(body)
    header, claims = (json.loads(base64.urlsafe_b64decode(part + "=="))
                      for part in tokens["id_token"].split(".")[:2])
    keys = {key["kid"]: key for key in request("/east/keys")["keys"]}
    bearer = tokens["access_token"]
    unauthorized, _ = exchange("/east/userinfo", None, None)
    posted, info = exchange("/east/userinfo", {}, bearer)
    invalid, _ = exchange("/east/token", form | {"client_id": "unknown"}, None)
    results = {
        "discovery-members": {"issuer", "authorization_endpoint", "token_endpoint", "jwks_uri",
                              "response_types_supported", "subject_types_supported",
                              "id_token_signing_alg_values_supported"} <= metadata.keys(),
        "issuer-exact": metadata["issuer"] == ISSUER == claims["iss"],
        "issuer-https": metadata["issuer"].startswith("https://"),
        "signing-key": header["alg"] == "RS256" and keys[header["kid"]]["kty"] == "RSA",
        "id-token-claims": {"iss", "sub", "aud", "exp", "iat"} <= claims.keys()
                           and claims["aud"] == "east-web" and 0 < len(claims["sub"]) <= 255,
        "nonce-returned": claims["nonce"] == nonce,
        "token-no-store": tokens["token_type"] == "Bearer"
                          and response.getheader("Cache-Control") == "no-store",
        "userinfo-post": posted.status == 200 and json.loads(info)["sub"] == claims["sub"],
        "bearer-challenge": unauthorized.status == 401
                            and (unauthorized.getheader("WWW-Authenticate") or "").startswith("Bearer"),
        "code-single-use": exchange("/east/token", form, None)[0].status == 400
                           and exchange("/east/userinfo", None, bearer)[0].status == 401,
        "redirect-exact": redirects(dict(redirect_uri=CALLBACK + "/")) is None,
        "error-redirect": "error" in (redirects(dict(response_type="token")) or {}),
        "nonce-optional": "code" in (redirects(drop=("nonce",)) or {}),
        "state-optional": "code" in (redirects(drop=("state",)) or {}),
        "unknown-parameter-ignored": "code" in (redirects(dict(extra="1")) or {}),
        "unknown-scope-ignored": "code" in (redirects(dict(scope="openid unknown")) or {}),
        "prompt-none": redirects(dict(prompt="none")) is not None,
        "invalid-client-code": invalid.status in (400, 401),
        "confidential-client": "client_secret_basic" in metadata["token_endpoint_auth_methods_supported"],
    }
    return {name: "pass" if value else "gap" for name, value in results.items()}


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without Python optimization")
    with local_issuer(sys.argv[1]):
        seen = observe()
    expected = published()
    for name in sorted(seen.keys() | expected.keys()):
        if seen.get(name) != expected.get(name):
            sys.exit(f"{name}: observed {seen.get(name)}, published {expected.get(name)}")
    print(f"Published pre-check matches: {list(seen.values()).count('pass')} pass, "
          f"{list(seen.values()).count('gap')} gaps. Not a certification result.")
