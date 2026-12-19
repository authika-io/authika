"""Loopback-only Python client for the synthetic Authika issuer."""
import asyncio
from http.client import HTTPConnection, HTTPException
import json
import math
import re
from threading import Lock

import jwt


class VerificationError(Exception):
    """The transaction or credentials were rejected."""


class Unavailable(Exception):
    """The scoped UserInfo call could not complete."""


def _text(value):
    return isinstance(value, str) and 0 < len(value) <= 256


class Login:
    """One trusted pending login, shared by competing callback handlers."""

    def __init__(self, issuer, audience, jwks, nonce, *, timeout=3.0):
        if issuer not in ("http://127.0.0.1:8081/east", "http://127.0.0.1:8081/west"):
            raise ValueError("unsupported issuer")
        realm = issuer.rsplit("/", 1)[1]
        if audience != realm + "-web" or not _text(nonce):
            raise ValueError("invalid transaction")
        if type(timeout) not in (int, float) or not 0 < timeout <= 10 or not math.isfinite(timeout):
            raise ValueError("invalid timeout")
        try:
            # The synthetic issuer publishes exactly one realm-specific key.
            key, = jwks["keys"]
            if (not _text(key["kid"]) or key["kty"] != "RSA"
                    or key.get("alg", "RS256") != "RS256"
                    or key.get("use", "sig") != "sig"
                    or key.get("key_ops", ["verify"]) != ["verify"]
                    or "d" in key):
                raise ValueError
            public = jwt.PyJWK.from_dict(key, algorithm="RS256").key
            if public.key_size < 2048:
                raise ValueError
        except (jwt.PyJWTError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
            raise ValueError("invalid signing key") from None
        self._kid = key["kid"]
        self._key = public
        self._issuer = issuer
        self._path = f"/{realm}/userinfo"
        self._audience = audience
        self._timeout = timeout
        self._nonce = nonce
        self._lock = Lock()

    def verify(self, id_token, access_token):
        """Consume this login and return only the corroborated subject."""
        with self._lock:
            nonce, self._nonce = self._nonce, None
        if not nonce:
            raise VerificationError("login rejected")
        try:
            if (not isinstance(id_token, str) or len(id_token) > 8192
                    or not isinstance(access_token, str)
                    or not re.fullmatch(r"[a-zA-Z0-9_-]{1,256}", access_token)):
                raise ValueError
            header = jwt.get_unverified_header(id_token)
            if header != {"kid": self._kid, "alg": "RS256", "typ": "JWT"}:
                raise ValueError
            claims = jwt.decode(
                id_token, self._key, algorithms=["RS256"],
                issuer=self._issuer, audience=self._audience,
                options={"strict_aud": True, "require": ["iss", "aud", "sub", "nonce", "iat", "exp"]},
            )
            if (claims["nonce"] != nonce or not _text(claims["sub"])
                    or type(claims["iat"]) is not int or type(claims["exp"]) is not int
                    or not 0 < claims["exp"] - claims["iat"] <= 120):
                raise ValueError
        except (jwt.PyJWTError, ValueError, TypeError, OverflowError, RecursionError):
            raise VerificationError("login rejected") from None
        self._check_userinfo(access_token, claims["sub"])
        return claims["sub"]

    async def verify_async(self, id_token, access_token):
        """Run blocking crypto and network I/O off the event loop."""
        return await asyncio.to_thread(self.verify, id_token, access_token)

    def _check_userinfo(self, bearer, subject):
        connection = HTTPConnection("127.0.0.1", 8081, timeout=self._timeout)
        try:
            connection.request("GET", self._path, headers={"Authorization": "Bearer " + bearer})
            response = connection.getresponse()
            if response.status in (401, 403):
                raise VerificationError("login rejected")
            if response.status != 200:
                raise Unavailable("userinfo unavailable")
            body = response.read(4097)
            if len(body) > 4096 or json.loads(body) != {"sub": subject}:
                raise VerificationError("login rejected")
        except (OSError, HTTPException, ValueError, RecursionError):
            raise Unavailable("userinfo unavailable") from None
        finally:
            connection.close()
