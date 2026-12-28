"""Give every backend SDK the same sign-ins and require the same answers.

Run from the repository root with the directory that tests/build-sdks.sh
prepared, and optionally the names of the SDKs to check. Each case has its own
issuer path on one fake loopback server. See docs/sdk-contract.md.
"""
import base64
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import subprocess
import sys
import threading
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

CASES = json.loads(Path(__file__).with_name("sdk_cases.json").read_text())
SUBJECT = "0193d5a0-0000-7000-8000-000000000001"
AUDIENCE = "web"
# Longer than the five seconds between two key lookups.
PAUSE = 5.3
OVERSIZED = '{"keys":[]' + " " * 20000 + "}"


def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def segment(value):
    return encode(json.dumps(value).encode())


def merged(base, change):
    """A null in a case removes the field."""
    return {k: v for k, v in (base | change).items() if v is not None}


class Keys:
    def __init__(self):
        self.private, self.lock = {}, threading.Lock()

    def get(self, name="main", bits=2048):
        with self.lock:
            if (name, bits) not in self.private:
                self.private[name, bits] = rsa.generate_private_key(65537, bits)
            return self.private[name, bits]

    def public(self, name="main", bits=2048, change=None):
        n = self.get(name, bits).public_key().public_numbers().n
        jwk = dict(kty="RSA", use="sig", alg="RS256", kid=name, e="AQAB", n=encode(n.to_bytes(bits // 8, "big")))
        return merged(jwk, change or {})


KEYS = Keys()


class Issuer:
    """The answers of one case for one SDK."""

    def __init__(self, url, group, case):
        self.url, self.group, self.case = url, group, case
        self.lookups, self.early, self.bearer = 0, False, None

    def answer(self, path, bearer):
        case = self.case
        if path == "/.well-known/openid-configuration":
            body = dict(issuer=self.url, jwks_uri=self.url + "/keys", userinfo_endpoint=self.url + "/userinfo")
            if self.group == "discovery":
                body |= {name: self.url + value for name, value in case.get("suffix", {}).items()}
                return self.reply(body)
            return 200, json.dumps(body)
        if path == "/keys":
            self.lookups += 1
            if self.group == "cache" and self.lookups > 1:
                raw = OVERSIZED if "raw_size" in case else case.get("raw", "")
                return case.get("status", 200), raw
            keys = [KEYS.public(bits=case.get("bits", 2048), change=case.get("jwk"))]
            keys += [KEYS.public(name) for name in case.get("extra_keys", [])]
            return 200, json.dumps({"keys": keys})
        if path == "/userinfo":
            self.bearer = bearer
            return self.reply({"sub": SUBJECT}) if self.group == "userinfo" else (200, json.dumps({"sub": SUBJECT}))
        return 404, ""

    def reply(self, body):
        return self.case.get("status", 200), self.case.get("raw") or json.dumps(merged(body, self.case.get("body", {})))


ISSUERS = {}


class Server(ThreadingHTTPServer):
    request_queue_size = 128


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parts = self.path.split("/", 3)
        issuer = ISSUERS.get("/".join(parts[:3]))
        status, body = issuer.answer("/" + parts[3], self.headers["Authorization"]) if issuer else (404, "")
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/realms/elsewhere/userinfo")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *args):
        pass


def login(issuer, case, kid="main"):
    now, nonce = int(time.time()), secrets.token_urlsafe(8)
    times = dict(iat=0, exp=120) | case.get("times", {})
    claims = merged(dict(iss=issuer, aud=AUDIENCE, sub=SUBJECT, nonce=nonce,
                         **{name: now + offset for name, offset in times.items()}), case.get("claims", {}))
    header = merged(dict(alg="RS256", typ="JWT", kid=kid), case.get("header", {}))
    data = segment(header) + "." + segment(claims)
    signer = case.get("signer", kid)
    key = KEYS.get(signer, case.get("bits", 2048) if signer == "main" else 2048)
    signature = b"" if signer == "none" else key.sign(data.encode(), padding.PKCS1v15(), hashes.SHA256())
    return dict(nonce=nonce, id_token=data + "." + encode(signature), access_token=secrets.token_urlsafe(32))


def exercise(origin, sdk, command, group, case, number):
    path = f"/realms/{sdk}-{group}-{number}"
    issuer = ISSUERS[path] = Issuer(origin + path, group, case)
    # Only the key and token groups change what the issuer signs.
    change = case if group in ("keys", "tokens") else {}
    logins, expected = [login(issuer.url, change)], [case.get("expect")]
    if group == "cache":
        logins += [login(issuer.url, {}, "unknown"), login(issuer.url, {})]
        expected = ["ok", case["second"], case["third"]]
    data = dict(issuer=issuer.url, audience=AUDIENCE, pause=PAUSE if group == "cache" else 0, logins=logins)
    # Tokens travel on stdin. Suppress diagnostics that could repeat them.
    result = subprocess.run(command, input=json.dumps(data), capture_output=True, text=True, timeout=60)
    try:
        actual = json.loads(result.stdout)
    except ValueError:
        actual = f"exit status {result.returncode}"
    name = f"{sdk}: {group}: {case['name']}"
    if actual != expected:
        return f"{name}: expected {expected}, got {actual}"
    if expected[0] == "ok" and issuer.bearer != "Bearer " + logins[0]["access_token"] and group != "cache":
        return f"{name}: the session was not checked"
    if expected[0] != "ok" and group in ("keys", "tokens") and issuer.bearer:
        return f"{name}: the access token was sent for a rejected ID token"
    return None


def run(commands):
    """Return the differences between the SDKs and the shared cases."""
    groups = [(group, number, case) for group in ("cache", "keys", "tokens", "userinfo", "discovery")
              for number, case in enumerate(CASES[group])]
    with Server(("127.0.0.1", 0), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        origin = f"http://127.0.0.1:{server.server_port}"
        with ThreadPoolExecutor(12) as pool:
            checks = [pool.submit(exercise, origin, sdk, command, group, case, number)
                      for group, number, case in groups for sdk, command in commands.items()]
            found = [check.result() for check in checks]
        server.shutdown()
    print(f"{len(groups)} shared cases for {', '.join(commands)}")
    return [problem for problem in found if problem]


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without Python optimization")
    from sdk_contract_live import case_commands
    available = case_commands(Path(sys.argv[1]).resolve())
    problems = run({name: available[name] for name in sys.argv[2:] or available})
    if problems:
        raise SystemExit("\n".join(problems))
