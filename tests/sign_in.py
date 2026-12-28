"""Real sign-in against the server process and a disposable TLS PostgreSQL.

Needs PostgreSQL server programs, OpenSSL and the pinned Python packages. Build
the server first. Everything is synthetic and ends with the process.
"""
import base64
from concurrent.futures import ThreadPoolExecutor
import contextlib
import hashlib
from http.client import HTTPConnection
from http.cookies import SimpleCookie
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from html import unescape
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.rehearsal import free_port, postgres_bin, wait

SERVER = ROOT / "target/debug/authika-server"
CALLBACK = "http://127.0.0.1:9000/callback"
OTHER_CALLBACK = "https://other.example.test/return"
GOODBYE = "http://127.0.0.1:9000/bye"
PASSWORD = "synthetic credential alpha"
CHANGED = "synthetic credential beta"


def run(*args, **options):
    result = subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=60, **options)
    if result.returncode:
        raise RuntimeError(f"{args[0]} failed: {result.stderr}")
    return result.stdout


class Stack:
    """PostgreSQL with verified TLS, the application role and one server."""

    def __init__(self):
        self.work = Path(tempfile.mkdtemp(prefix="authika-sign-in-"))
        self.child, self.extra = None, {}
        self.port, self.database = free_port(), free_port()
        self.origin = f"http://127.0.0.1:{self.port}"
        self.programs = postgres_bin()
        try:
            self._certificates()
            self._postgres()
            for realm in ("east", "west"):
                self.key(realm)
            self.secret = secrets.token_hex(16)
            self.sql(f"CREATE ROLE authika_app LOGIN PASSWORD '{self.secret}'")
            self.psql("-v", "app=authika_app", "-f", ROOT / "deploy/postgres/app-role.sql")
            for realm in ("east", "west"):
                self.provision("realm", realm)
                self.provision("client", realm, "web", CALLBACK)
                self.provision("client", realm, "other", OTHER_CALLBACK)
                self.provision("client", realm, "backend", OTHER_CALLBACK)
                self.provision("logout", realm, "web", GOODBYE)
                self.provision("password", realm, "alice", password=PASSWORD)
            self.start()
        except BaseException:
            self.close()
            raise

    def _certificates(self):
        work = self.work
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=synthetic-ca",
            "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", work / "ca.key", "-out", work / "ca.crt")
        run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=127.0.0.1",
            "-keyout", work / "server.key", "-out", work / "server.csr")
        (work / "ext").write_text("subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n")
        run("openssl", "x509", "-req", "-in", work / "server.csr", "-CA", work / "ca.crt", "-CAkey", work / "ca.key",
            "-CAcreateserial", "-days", "1", "-extfile", work / "ext", "-out", work / "server.crt")

    def _as_owner(self, *args):
        # PostgreSQL refuses to run as root.
        user = dict(user="postgres", group="postgres") if os.geteuid() == 0 else {}
        return run(*args, cwd="/", **user)

    def _postgres(self):
        data = self.work / "data"
        data.mkdir()
        for name in ("server.key", "server.crt"):
            shutil.copy(self.work / name, data.with_name("pg-" + name))
        if os.geteuid() == 0:
            self.work.chmod(0o755)
            for path in (data, self.work / "pg-server.key", self.work / "pg-server.crt"):
                shutil.chown(path, "postgres", "postgres")
        (self.work / "pg-server.key").chmod(0o600)
        self._as_owner(self.programs / "initdb", "-D", data, "-U", "postgres", "-A", "trust", "--no-sync")
        options = (f"-p {self.database} -c listen_addresses=127.0.0.1 -c unix_socket_directories= -c fsync=off "
                   f"-c ssl=on -c ssl_cert_file={self.work}/pg-server.crt -c ssl_key_file={self.work}/pg-server.key")
        self._as_owner(self.programs / "pg_ctl", "-D", data, "-o", options, "-l", data / "log", "-w", "start")
        self.environment = os.environ | dict(PGHOST="127.0.0.1", PGPORT=str(self.database), PGUSER="postgres",
                                             PGDATABASE="authika")
        run("psql", "-X", "-d", "postgres", "-c", "CREATE DATABASE authika", env=self.environment)
        run("sh", ROOT / "tools/migrate.sh", env=self.environment)

    def psql(self, *args):
        return run("psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", *args, env=self.environment).strip()

    def sql(self, statement):
        return self.psql("-c", statement)

    def key(self, realm, name="active"):
        directory = self.work / "keys" / realm
        directory.mkdir(parents=True, exist_ok=True)
        run("openssl", "genpkey", "-quiet", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
            "-out", directory / f"{name}.pem")

    def settings(self):
        url = f"postgres://authika_app:{self.secret}@127.0.0.1:{self.database}/authika?sslmode=verify-full"
        return {"AUTHIKA_DATABASE_URL": url, "SSL_CERT_FILE": str(self.work / "ca.crt")}

    def provision(self, *args, password=""):
        return run(SERVER, "provision", *args, input=password + "\n", env=self.settings())

    def start(self):
        self.log = open(self.work / "server.log", "ab")
        self.child = subprocess.Popen([SERVER], stdin=subprocess.DEVNULL, stderr=self.log, env=self.settings() | {
            "AUTHIKA_BIND": f"127.0.0.1:{self.port}", "AUTHIKA_PUBLIC_URL": self.origin,
            "AUTHIKA_SIGNING_KEYS": str(self.work / "keys"), "AUTHIKA_DRAIN_SECONDS": "0"} | self.extra)
        wait(lambda: self.alive(), 10, "server")

    def alive(self):
        if self.child.poll() is not None:
            raise RuntimeError(f"server exited with {self.child.returncode}")
        with contextlib.suppress(OSError):
            return Browser(self).request("GET", "/health/ready").status == 200
        return False

    def stop(self):
        if self.child:
            self.child.terminate()
            self.child.wait(timeout=15)
            self.child = None
            self.log.close()

    def close(self):
        self.stop()
        if (self.work / "data/postmaster.pid").exists():
            self._as_owner(self.programs / "pg_ctl", "-D", self.work / "data", "-m", "immediate", "stop")
        shutil.rmtree(self.work, ignore_errors=True)


class Reply:
    def __init__(self, response):
        self.status, self.headers = response.status, response.headers
        self.body = response.read().decode()

    def json(self):
        return json.loads(self.body)

    def location(self):
        return self.headers["Location"]

    def query(self):
        return {k: v[0] for k, v in parse_qs(urlsplit(self.location()).query).items()}


class Browser:
    """Keeps cookies and never follows a redirect."""

    def __init__(self, stack):
        self.stack, self.cookies = stack, {}

    def request(self, method, path, form=None, headers=None):
        headers = dict(headers or {})
        if self.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        body = None
        if form is not None:
            body = urlencode(form)
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        connection = HTTPConnection("127.0.0.1", self.stack.port, timeout=15)
        try:
            connection.request(method, path, body, headers)
            reply = Reply(connection.getresponse())
        finally:
            connection.close()
        for line in reply.headers.get_all("Set-Cookie") or []:
            for name, morsel in SimpleCookie(line).items():
                if morsel["max-age"] == "0":
                    self.cookies.pop(name, None)
                else:
                    self.cookies[name] = morsel.value
        return reply

    def authorize(self, realm="east", drop=(), method="GET", **change):
        self.verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(self.verifier.encode()).digest()).rstrip(b"=").decode()
        fields = dict(client_id="web", redirect_uri=CALLBACK, response_type="code", scope="openid",
                      state=secrets.token_urlsafe(8), nonce=secrets.token_urlsafe(8),
                      code_challenge=challenge, code_challenge_method="S256") | change
        self.fields = {k: v for k, v in fields.items() if k not in drop}
        path = f"/realms/{realm}/authorize"
        if method == "POST":
            reply = self.request("POST", path, self.fields)
            assert reply.status == 303 and reply.location().startswith(path + "?"), reply.status
            return self.request("GET", reply.location())
        return self.request("GET", path + "?" + urlencode(self.fields))

    def submit(self, page, login="alice", password=PASSWORD, headers=None, **change):
        action = unescape(re.search(r'action="([^"]+)"', page.body)[1])
        proof = re.search(r'name="proof" value="([^"]+)"', page.body)[1]
        return self.request("POST", action, dict(proof=proof, login=login, password=password) | change, headers)

    def code(self, realm="east", **change):
        reply = self.authorize(realm, **change)
        if reply.status == 200:
            reply = self.submit(reply)
        assert reply.status == 303, (reply.status, reply.body)
        return reply.query()["code"]

    def token(self, realm="east", headers=None, **form):
        form = {k: v for k, v in (dict(client_id="web") | form).items() if v is not None}
        return Browser(self.stack).request("POST", f"/realms/{realm}/token", form, headers)

    def redeem(self, code, realm="east", /, **change):
        return self.token(realm, **dict(grant_type="authorization_code", code=code, redirect_uri=CALLBACK,
                                        code_verifier=self.verifier) | change)

    def tokens(self, realm="east", **change):
        reply = self.redeem(self.code(realm, **change), realm)
        assert reply.status == 200, reply.body
        return reply.json()

    def userinfo(self, access, realm="east", method="GET"):
        return Browser(self.stack).request(method, f"/realms/{realm}/userinfo",
                                           headers={"Authorization": "Bearer " + access})


class SignIn(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stack = Stack()
        cls.addClassCleanup(cls.stack.close)

    def setUp(self):
        self.stack.sql("DELETE FROM sign_in_budgets")
        self.browser = Browser(self.stack)

    def assertError(self, reply, code, status=400):
        self.assertEqual((reply.status, reply.json()), (status, {"error": code}))

    def verify(self, token, realm="east", client="web"):
        issuer = f"{self.stack.origin}/realms/{realm}"
        keys = jwt.PyJWKSet.from_dict(self.browser.request("GET", f"/realms/{realm}/keys").json())
        key = keys[jwt.get_unverified_header(token)["kid"]]
        return jwt.decode(token, key.key, algorithms=["RS256"], audience=client, issuer=issuer,
                          options={"require": ["iss", "sub", "aud", "exp", "iat", "auth_time"]})

    def test_complete_flow(self):
        browser, origin = self.browser, self.stack.origin
        metadata = browser.request("GET", "/realms/east/.well-known/openid-configuration").json()
        self.assertEqual(metadata["issuer"], origin + "/realms/east")
        page = browser.authorize(scope="openid profile")
        self.assertEqual(page.status, 200)
        policy = page.headers["Content-Security-Policy"]
        self.assertIn("form-action 'self' http://127.0.0.1:9000;", policy)
        self.assertIn("frame-ancestors 'none'", policy)
        self.assertEqual(page.headers["Cache-Control"], "no-store")
        self.assertNotIn("<script", page.body)
        reply = browser.submit(page, headers={"Origin": origin})
        self.assertEqual(reply.status, 303)
        self.assertTrue(reply.location().startswith(CALLBACK + "?"))
        answer = reply.query()
        self.assertEqual((answer["state"], answer["iss"]), (browser.fields["state"], metadata["issuer"]))
        cookie = [c for c in reply.headers.get_all("Set-Cookie") if "session" in c]
        self.assertRegex(cookie[0], "HttpOnly; SameSite=Lax$")
        reply = browser.redeem(answer["code"])
        self.assertEqual((reply.status, reply.headers["Cache-Control"]), (200, "no-store"))
        tokens = reply.json()
        self.assertEqual((tokens["token_type"], tokens["expires_in"]), ("Bearer", 300))
        claims = self.verify(tokens["id_token"])
        self.assertEqual(claims["nonce"], browser.fields["nonce"])
        for method in ("GET", "POST"):
            info = browser.userinfo(tokens["access_token"], method=method)
            self.assertEqual(info.json(), {"sub": claims["sub"], "preferred_username": "alice"})
        # The second application needs no password and the same person has the same subject.
        reply = browser.authorize(client_id="other", redirect_uri=OTHER_CALLBACK, drop=("nonce", "state"))
        self.assertEqual(reply.status, 303)
        self.assertNotIn("state", reply.query())
        second = browser.redeem(reply.query()["code"], client_id="other", redirect_uri=OTHER_CALLBACK).json()
        other = self.verify(second["id_token"], client="other")
        self.assertEqual((other["sub"], other["auth_time"]), (claims["sub"], claims["auth_time"]))
        self.assertNotIn("nonce", other)
        self.assertEqual(browser.userinfo(second["access_token"]).json(), {"sub": claims["sub"]})
        # Rotation, then sign-out of the browser ends both applications.
        renewed = browser.token(grant_type="refresh_token", refresh_token=tokens["refresh_token"]).json()
        self.assertEqual(browser.userinfo(tokens["access_token"]).status, 401)
        self.assertEqual(browser.userinfo(renewed["access_token"]).status, 200)
        page = browser.request("GET", "/realms/east/logout")
        self.assertEqual(browser.userinfo(renewed["access_token"]).status, 200)
        self.assertEqual(browser.submit(page).status, 200)
        self.assertEqual(browser.cookies, {})
        for access in (renewed["access_token"], second["access_token"]):
            self.assertEqual(browser.userinfo(access).status, 401)
        self.assertError(browser.token(grant_type="refresh_token", refresh_token=renewed["refresh_token"]),
                         "invalid_grant")

    def test_unregistered_requests_never_redirect(self):
        for change in [dict(client_id="unknown"), dict(client_id="WEB"), dict(redirect_uri=CALLBACK + "/"),
                       dict(redirect_uri=OTHER_CALLBACK), dict(redirect_uri="javascript:alert(1)"),
                       dict(redirect_uri=CALLBACK + "\0")]:
            reply = self.browser.authorize(**change)
            self.assertEqual((reply.status, reply.location()), (400, None), change)
        for name in ("client_id", "redirect_uri"):
            self.assertEqual(self.browser.authorize(drop=(name,)).status, 400)
        query = urlencode(self.browser.fields | dict(redirect_uri=CALLBACK)) + "&client_id=web&client_id=web"
        reply = self.browser.request("GET", "/realms/east/authorize?" + query)
        self.assertEqual((reply.status, reply.location()), (400, None))
        marker = '"><script>alert(1)</script>'
        page = self.browser.authorize(state=marker, extra=marker)
        self.assertEqual(page.status, 200)
        self.assertNotIn("<script", page.body)
        self.assertEqual(self.browser.submit(page).query()["state"], marker)

    def test_errors_return_to_the_application(self):
        for change, code in [
                (dict(response_type="token"), "unsupported_response_type"), (dict(scope="profile"), "invalid_scope"),
                (dict(code_challenge_method="plain"), "invalid_request"), (dict(code_challenge="x"), "invalid_request"),
                (dict(prompt="none"), "login_required"), (dict(prompt="none login"), "invalid_request"),
                (dict(request="x"), "request_not_supported")]:
            reply = self.browser.authorize(**change)
            answer = reply.query()
            self.assertEqual((reply.status, answer["error"], answer["state"]),
                             (303, code, self.browser.fields["state"]), change)
        for name in ("code_challenge", "code_challenge_method", "response_type"):
            self.assertEqual(self.browser.authorize(drop=(name,)).query()["error"], "invalid_request")

    def test_prompt_and_age(self):
        browser = self.browser
        browser.code()
        self.assertIn("code", browser.authorize(prompt="none").query())
        reply = browser.authorize(max_age="3600", method="POST")
        self.assertEqual(reply.query()["state"], browser.fields["state"])
        self.assertIn("code", reply.query())
        self.assertEqual(browser.authorize(prompt="none", max_age="0").query()["error"], "login_required")
        kept = browser.tokens()
        for change in (dict(prompt="login"), dict(max_age="0")):
            page = browser.authorize(**change)
            self.assertEqual(page.status, 200, change)
            tokens = browser.redeem(browser.submit(page).query()["code"]).json()
            self.assertLess(time.time() - self.verify(tokens["id_token"])["auth_time"], 5)
        # Signing in again keeps earlier applications of the same person.
        self.assertEqual(browser.userinfo(kept["access_token"]).status, 200)

    def test_foreign_and_stale_forms_are_refused(self):
        page = self.browser.authorize()
        for headers, change in [({"Origin": "https://evil.example.test"}, {}), ({"Origin": "null"}, {}),
                                ({}, dict(proof="x")), ({}, dict(proof=""))]:
            reply = self.browser.submit(page, headers=headers, **change)
            self.assertEqual((reply.status, reply.location()), (403, None))
        # A form without the cookie of the browser that loaded it.
        self.assertEqual(Browser(self.stack).submit(page).status, 403)
        self.assertEqual(self.browser.submit(page).status, 303)
        tokens = self.browser.tokens()
        page = self.browser.request("GET", "/realms/east/logout")
        self.assertEqual(self.browser.submit(page, proof="x").status, 403)
        self.assertEqual(self.browser.userinfo(tokens["access_token"]).status, 200)
        # A planted second cookie makes the browser anonymous.
        self.browser.cookies["x"] = "1; authika-session-east=" + "A" * 43
        self.assertEqual(self.browser.authorize(prompt="none").query()["error"], "login_required")

    def test_failed_passwords_look_alike(self):
        self.stack.provision("password", "east", "carol", password=PASSWORD)
        self.stack.sql("UPDATE users SET state='disabled' WHERE login='carol'")
        page = self.browser.authorize()

        def attempt(login, password):
            start = time.monotonic()
            reply = self.browser.submit(page, login=login, password=password)
            return time.monotonic() - start, reply
        attempt("alice", CHANGED)
        cases = {"known": "alice", "unknown": "nobody", "disabled": "carol", "impossible": "Alice\0"}
        seen = {name: [] for name in cases}
        # Interleaved, so that a busy moment on the machine affects every case.
        for _ in range(5):
            for name, login in cases.items():
                seen[name].append(attempt(login, CHANGED))
        bodies = {reply.body for group in seen.values() for _, reply in group}
        self.assertEqual({reply.status for group in seen.values() for _, reply in group}, {400})
        self.assertEqual(len(bodies), 1)
        self.assertNotIn("alice", bodies.pop())
        median = {name: sorted(t for t, _ in group)[2] for name, group in seen.items()}
        self.assertLess(max(median.values()) / min(median.values()), 1.5, median)
        self.stack.sql("UPDATE sign_in_budgets SET attempts=10")
        took, reply = attempt("alice", PASSWORD)
        self.assertEqual((reply.status, reply.location()), (400, None))
        # A spent budget still costs a full check.
        self.assertGreater(took, median["known"] / 2)

    def test_token_endpoint_rules(self):
        browser = self.browser
        code = browser.code()
        for change, error, status in [
                (dict(client_id=""), "invalid_client", 401), (dict(client_id="WEB"), "invalid_client", 401),
                (dict(client_secret="x"), "invalid_client", 401), (dict(grant_type=""), "invalid_request", 400),
                (dict(grant_type="password"), "unsupported_grant_type", 400), (dict(code="x"), "invalid_grant", 400)]:
            self.assertError(browser.redeem(code, **change), error, status)
        # None of those reached the code, and the first real use consumes it.
        tokens = browser.redeem(code).json()
        self.assertError(browser.redeem(code), "invalid_grant")
        self.assertEqual(browser.userinfo(tokens["access_token"]).status, 401)
        for change in (dict(client_id="other"), dict(redirect_uri=OTHER_CALLBACK), dict(code_verifier=""),
                       dict(code_verifier="a" * 43)):
            code = browser.code()
            self.assertError(browser.redeem(code, **change), "invalid_grant")
            self.assertError(browser.redeem(code), "invalid_grant")
        code = browser.code()
        with ThreadPoolExecutor(4) as pool:
            replies = list(pool.map(lambda _: browser.redeem(code).status, range(4)))
        self.assertEqual(sorted(replies), [200, 400, 400, 400])
        tokens = browser.tokens()
        reply = browser.token(grant_type="refresh_token", refresh_token=tokens["refresh_token"], scope="openid admin")
        self.assertError(reply, "invalid_scope")
        # An access token can cover less than the grant, never more.
        for granted, allowed in (("openid", {}), ("openid profile", {"preferred_username": "alice"})):
            tokens = browser.tokens(scope=granted)
            subject = browser.userinfo(tokens["access_token"]).json()
            self.assertEqual(subject, {"sub": subject["sub"]} | allowed)
            renew = dict(grant_type="refresh_token", refresh_token=tokens["refresh_token"])
            for wrong in ("profile", "openid admin") + (() if allowed else ("openid profile",)):
                self.assertError(browser.token(scope=wrong, **renew), "invalid_scope")
            for scope, claims in (("openid", {}), (None, allowed)):
                tokens = browser.token(scope=scope, **renew).json()
                self.assertEqual(tokens["scope"], scope or granted)
                info = browser.userinfo(tokens["access_token"]).json()
                self.assertEqual(info, {"sub": subject["sub"]} | claims)
                renew["refresh_token"] = tokens["refresh_token"]
        path = "/realms/east/revoke"
        for token in ("unknown", tokens["refresh_token"], tokens["refresh_token"]):
            self.assertEqual(browser.request("POST", path, dict(client_id="web", token=token)).status, 200)
        self.assertEqual(browser.userinfo(tokens["access_token"]).status, 401)
        plain = browser.request("GET", "/realms/east/userinfo")
        self.assertEqual((plain.status, plain.headers["WWW-Authenticate"]), (401, "Bearer"))
        self.assertIn("invalid_token", browser.userinfo("x").headers["WWW-Authenticate"])

    def test_clients_with_a_secret(self):
        stack, browser = self.stack, self.browser
        secret = stack.provision("secret", "east", "backend").strip()
        self.assertEqual(len(secret), 43)

        def basic(secret, name="backend"):
            return {"Authorization": "Basic " + base64.b64encode(f"{name}:{secret}".encode()).decode()}
        application = dict(client_id="backend", redirect_uri=OTHER_CALLBACK)
        code = browser.code(**application)
        refused = [({}, None), ({"client_secret": "x"}, None), ({"client_secret": "A" * 43}, None),
                   ({}, basic("A" * 43)), ({}, basic(secret, "other")), ({}, basic("")),
                   ({}, {"Authorization": "Basic x"}), ({}, {"Authorization": "Bearer " + secret}),
                   (dict(client_id="web"), basic(secret)), (dict(client_id="web", client_secret=secret), None)]
        for change, headers in refused:
            reply = browser.redeem(code, headers=headers, **application | change)
            self.assertError(reply, "invalid_client", 401)
            self.assertTrue(reply.headers["WWW-Authenticate"].startswith("Basic"))
        self.assertError(browser.redeem(code, headers=basic(secret), client_secret=secret, **application),
                         "invalid_request")
        # None of those reached the code.
        tokens = browser.redeem(code, headers=basic(secret), **application | dict(client_id=None)).json()
        self.verify(tokens["id_token"], client="backend")
        renew = dict(grant_type="refresh_token", refresh_token=tokens["refresh_token"], client_id="backend")
        self.assertError(browser.token(**renew), "invalid_client", 401)
        reply = browser.token(client_secret=secret, **renew)
        self.assertEqual(reply.status, 200)
        # The replaced secret still works for a moment, the one before does not.
        first, secret = secret, stack.provision("secret", "east", "backend").strip()
        renew["refresh_token"] = reply.json()["refresh_token"]
        renew["refresh_token"] = browser.token(client_secret=first, **renew).json()["refresh_token"]
        stack.provision("secret", "east", "backend")
        self.assertError(browser.token(client_secret=first, **renew), "invalid_client", 401)
        path = "/realms/east/revoke"
        form = dict(token=renew["refresh_token"], client_id="backend")
        self.assertEqual(browser.request("POST", path, form).status, 401)
        reply = browser.request("POST", path, form | dict(client_secret=secret))
        self.assertEqual(reply.status, 200)
        # The same name in the other realm is still a public client.
        self.assertError(browser.token("west", client_id="backend", grant_type="refresh_token",
                                       refresh_token="A" * 43), "invalid_grant")

    def test_sign_out_started_by_an_application(self):
        browser, path = self.browser, "/realms/east/logout"

        def leave(method="GET", **fields):
            reply = browser.request(method, path + ("?" + urlencode(fields) if method == "GET" else ""),
                                    fields if method == "POST" else None)
            if method == "POST":
                self.assertEqual(reply.status, 303)
                reply = browser.request("GET", reply.location())
            return reply
        tokens = browser.tokens()
        hint = dict(id_token_hint=tokens["id_token"])
        head, body, signature = tokens["id_token"].split(".")
        west = Browser(self.stack).tokens("west")
        for fields in [dict(post_logout_redirect_uri=GOODBYE), dict(client_id="other", post_logout_redirect_uri=GOODBYE),
                       hint | dict(post_logout_redirect_uri=GOODBYE + "/"), hint | dict(post_logout_redirect_uri=CALLBACK),
                       hint | dict(client_id="other"), dict(id_token_hint=f"{head}.{body}.{signature[::-1]}"),
                       dict(id_token_hint=west["id_token"]), dict(id_token_hint="x"), hint | dict(state="x" * 2049)]:
            reply = leave(**fields)
            self.assertEqual((reply.status, reply.location()), (400, None), fields)
        # Without a hint the person decides, and the application gets its answer.
        marker = '"><script>'
        page = leave(client_id="web", post_logout_redirect_uri=GOODBYE, state=marker)
        self.assertEqual((page.status, page.location()), (200, None))
        self.assertIn("form-action 'self' http://127.0.0.1:9000;", page.headers["Content-Security-Policy"])
        self.assertNotIn("<script", page.body)
        self.assertEqual(browser.submit(page, proof="x").status, 403)
        self.assertEqual(browser.userinfo(tokens["access_token"]).status, 200)
        reply = browser.submit(page)
        self.assertEqual((reply.status, reply.location().split("?")[0], reply.query()), (303, GOODBYE, dict(state=marker)))
        self.assertEqual(browser.userinfo(tokens["access_token"]).status, 401)
        # The token of someone else only leads to the question.
        self.stack.provision("password", "east", "dave", password=PASSWORD)
        page = browser.authorize()
        dave = browser.redeem(browser.submit(page, login="dave").query()["code"]).json()
        self.assertEqual(leave(**hint).status, 200)
        self.assertEqual(browser.userinfo(dave["access_token"]).status, 200)
        # A genuine hint needs no question, with either method.
        for method in ("GET", "POST"):
            tokens = browser.tokens(prompt="login")
            reply = leave(method, id_token_hint=tokens["id_token"], post_logout_redirect_uri=GOODBYE)
            self.assertEqual((reply.status, reply.location()), (303, GOODBYE))
            self.assertEqual(browser.userinfo(tokens["access_token"]).status, 401)
            self.assertEqual(browser.authorize(prompt="none").query()["error"], "login_required")

    def test_password_flood_leaves_other_requests_alone(self):
        tokens, page = self.browser.tokens(), self.browser.authorize(prompt="login")

        def attempt(number):
            reply = self.browser.submit(page, login=f"flood-{number}", password=CHANGED)
            return reply.status, reply.headers["Retry-After"]
        with ThreadPoolExecutor(24) as pool:
            flood = [pool.submit(attempt, number) for number in range(24)]
            time.sleep(0.5)
            start = time.monotonic()
            for _ in range(5):
                self.assertEqual(self.browser.userinfo(tokens["access_token"]).status, 200)
                self.assertEqual(self.browser.request("GET", "/health/live").status, 200)
            self.assertLess(time.monotonic() - start, 3)
            answers = {future.result() for future in flood}
        # The surplus is refused at once instead of queueing without end.
        self.assertEqual(answers, {(400, None), (503, "5")})
        self.assertEqual(self.browser.submit(page).status, 303)

    def test_realms_are_separate(self):
        browser = self.browser
        east = browser.tokens()
        self.assertEqual(browser.userinfo(east["access_token"], "west").status, 401)
        self.assertError(browser.token("west", grant_type="refresh_token", refresh_token=east["refresh_token"]),
                         "invalid_grant")
        self.assertEqual(browser.authorize("west").status, 200)
        # The east cookie under the west name is worth nothing.
        browser.cookies["authika-session-west"] = browser.cookies["authika-session-east"]
        self.assertEqual(browser.authorize("west", prompt="none").query()["error"], "login_required")
        kids = [{k["kid"] for k in browser.request("GET", f"/realms/{r}/keys").json()["keys"]} for r in ("east", "west")]
        self.assertFalse(kids[0] & kids[1])
        for realm in ("north", "East", "east%2F", "..%2Feast"):
            self.assertEqual(browser.request("GET", f"/realms/{realm}/keys").status, 404)
        self.stack.sql("UPDATE realms SET state='disabled' WHERE slug='west'")
        self.addCleanup(self.stack.sql, "UPDATE realms SET state='active' WHERE slug='west'")
        self.assertEqual(browser.request("GET", "/realms/west/.well-known/openid-configuration").status, 404)
        self.assertEqual(browser.userinfo(east["access_token"]).status, 200)

    def test_other_origins_may_call_only_the_api(self):
        preflight = {"Origin": "https://spa.example.test", "Access-Control-Request-Method": "POST"}
        for path in ("token", "userinfo", "revoke", "keys", ".well-known/openid-configuration"):
            reply = self.browser.request("OPTIONS", "/realms/east/" + path, headers=preflight)
            self.assertEqual((reply.status, reply.headers["Access-Control-Allow-Origin"]), (204, "*"), path)
        for path in ("authorize", "sign-in", "logout"):
            reply = self.browser.request("OPTIONS", "/realms/east/" + path, headers=preflight)
            self.assertIsNone(reply.headers["Access-Control-Allow-Origin"], path)
        self.assertEqual(self.browser.request("POST", "/realms/east/token", {}).headers["Access-Control-Allow-Origin"], "*")

    def test_slow_large_and_foreign_bodies(self):
        path = "/realms/east/token"
        self.assertEqual(self.browser.request("POST", path, dict(x="y" * 20000)).status, 413)
        reply = self.browser.request("POST", path, {}, {"Content-Type": "application/json"})
        self.assertEqual(reply.status, 415)
        with socket.create_connection(("127.0.0.1", self.stack.port), timeout=15) as slow:
            slow.sendall(f"POST {path} HTTP/1.1\r\nHost: a\r\nContent-Length: 100\r\n"
                         "Content-Type: application/x-www-form-urlencoded\r\n\r\n".encode())
            start = time.monotonic()
            answer = b""
            while chunk := slow.recv(4096):
                answer += chunk
        self.assertIn(b"408", answer.split(b"\r\n")[0])
        self.assertLess(time.monotonic() - start, 8)

    def test_password_change_and_provisioning(self):
        stack, browser = self.stack, self.browser
        stack.provision("password", "east", "bob", password=PASSWORD)
        page = browser.authorize()
        tokens = browser.redeem(browser.submit(page, login="bob").query()["code"]).json()
        for bad in ("short", "a" * 20, "bob synthetic credential", PASSWORD, ""):
            with self.assertRaises(RuntimeError) as caught:
                stack.provision("password", "east", "bob", password=bad)
            self.assertNotIn(bad or "panicked", str(caught.exception))
        self.assertEqual(browser.userinfo(tokens["access_token"]).status, 200)
        stack.provision("password", "east", "bob", password=CHANGED)
        self.assertEqual(browser.userinfo(tokens["access_token"]).status, 401)
        self.assertEqual(browser.authorize(prompt="none").query()["error"], "login_required")
        page = browser.authorize()
        self.assertEqual(browser.submit(page, login="bob").status, 400)
        self.assertEqual(browser.submit(page, login="bob", password=CHANGED).status, 303)
        for args in (("realm", "east"), ("realm", "East"), ("client", "east", "web", CALLBACK), ("client", "none", "a", CALLBACK),
                     ("client", "east", "new", "https://*.example.test/"), ("unknown",), ()):
            with self.assertRaises(RuntimeError):
                stack.provision(*args)

    def test_zz_restart_rotation_outage_and_logs(self):
        """Last by name, because it restarts the shared server."""
        stack, browser = self.stack, self.browser
        old = browser.tokens()
        stack.stop()
        keys = stack.work / "keys/east"
        (keys / "active.pem").rename(keys / "previous.pem")
        stack.key("east")
        stack.start()
        # Sessions survive, the old signature still verifies and a new key signs.
        self.assertEqual(browser.userinfo(old["access_token"]).status, 200)
        new = browser.tokens()
        kids = {jwt.get_unverified_header(t["id_token"])["kid"] for t in (old, new)}
        self.assertEqual(len(kids), 2)
        for tokens in (old, new):
            self.verify(tokens["id_token"])
        stack._as_owner(stack.programs / "pg_ctl", "-D", stack.work / "data", "-m", "immediate", "stop")
        for reply in (browser.userinfo(new["access_token"]), browser.authorize()):
            self.assertEqual((reply.status, reply.json()), (503, {"error": "service_unavailable"}))
        self.assertEqual(browser.request("GET", "/health/live").status, 200)
        stack.stop()
        log = (stack.work / "server.log").read_text()
        for private in (PASSWORD, CHANGED, "alice", stack.secret, *browser.cookies.values(),
                        *(t[k] for t in (old, new) for k in ("access_token", "refresh_token", "id_token"))):
            self.assertNotIn(private, log)
        self.assertNotIn("panicked", log)
        shutil.copy(keys / "active.pem", stack.work / "keys/west/active.pem")
        with self.assertRaisesRegex(RuntimeError, "server exited"):
            stack.start()


if __name__ == "__main__":
    unittest.main()
