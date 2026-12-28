"""Accounts that move from an old Keycloak at their first sign-in.

A small TLS server stands in for Keycloak. Needs the same programs and packages
as sign_in.py. Everything is synthetic.
"""
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import ssl
import subprocess
import sys
import threading
import time
import unittest
from urllib.parse import parse_qs

sys.dont_write_bytecode = True
from sign_in import CHANGED, PASSWORD, SERVER, Browser, Stack, run
from tools.rehearsal import free_port, wait

SECRET = "synthetic-client-secret&x=1"
WEAK = "old+pass & 1%"


class Old(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port, certificate, key):
        self.issuer = f"https://localhost:{port}/realms/old"
        self.host, self.port = f"localhost:{port}", port
        self.people, self.calls, self.mode, self.claims = {}, [], "answer", {}
        super().__init__(("127.0.0.1", port), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        self.socket = context.wrap_socket(self.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def handle_error(self, request, client_address):
        pass

    def asked(self, call="token"):
        return [form for name, form in self.calls if name == call]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self, status, body, **headers):
        body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        old = self.server
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        form = {k: v[0] for k, v in parse_qs(body, strict_parsing=True).items()}
        call = self.path.removeprefix("/realms/old/protocol/openid-connect/")
        old.calls.append((call, form | {"host": self.headers["Host"]}))
        if (form.pop("client_id"), form.pop("client_secret")) != ("mover", SECRET):
            return self.answer(401, {"error": "unauthorized_client"})
        if call == "logout":
            return self.answer(204, b"")
        if old.mode == "stall":
            time.sleep(6)
        if old.mode == "redirect":
            return self.answer(302, b"", Location="https://evil.example.test/")
        if old.mode == "broken":
            return self.answer(200, b"<html>")
        if old.mode == "error":
            return self.answer(500, {"error": "invalid_grant"})
        assert form["grant_type"] == "password", form
        if old.people.get(form["username"]) != form["password"]:
            return self.answer(401, {"error": "invalid_grant", "error_description": "Invalid user credentials"})
        claims = dict(iss=old.issuer, aud="mover", sub="id-" + form["username"], exp=int(time.time()) + 60,
                      preferred_username=form["username"]) | old.claims
        token = ".".join(base64.urlsafe_b64encode(json.dumps(part).encode()).rstrip(b"=").decode()
                         for part in ({"alg": "RS256"}, claims, "x"))
        self.answer(200, {"access_token": "unused", "refresh_token": "session-1", "id_token": token})


class FirstLogin(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stack = stack = Stack()
        cls.addClassCleanup(stack.close)
        work = stack.work
        (work / "old-ext").write_text("subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n")
        run("openssl", "x509", "-req", "-in", work / "server.csr", "-CA", work / "ca.crt", "-CAkey", work / "ca.key",
            "-CAcreateserial", "-days", "1", "-extfile", work / "old-ext", "-out", work / "old.crt")
        cls.old = Old(free_port(), work / "old.crt", work / "server.key")
        cls.addClassCleanup(cls.old.server_close)
        cls.addClassCleanup(cls.old.shutdown)
        cls.file = work / "legacy.json"
        cls.options = {"issuer": cls.old.issuer, "client": "mover", "client_secret": SECRET,
                       "ca_file": str(work / "ca.crt")}
        cls.file.write_text(json.dumps({"east": cls.options}))
        stack.stop()
        stack.extra = {"AUTHIKA_LEGACY_FILE": str(cls.file)}
        stack.start()

    def setUp(self):
        self.old.mode, self.old.claims = "answer", {}
        self.old.people = {"bob": PASSWORD, "carol": WEAK}
        self.old.calls.clear()
        self.stack.sql("DELETE FROM sign_in_budgets; TRUNCATE auth_sessions CASCADE; "
                       "DELETE FROM users WHERE login<>'alice'")
        self.stack.provision("source", "east", self.old.issuer, "mover")
        self.browser = Browser(self.stack)

    def enter(self, login, password, realm="east", browser=None):
        browser = browser or Browser(self.stack)
        return browser.submit(browser.authorize(realm), login=login, password=password)

    def moved(self):
        return self.stack.sql("SELECT u.login,l.subject FROM legacy_links l JOIN users u ON u.id=l.user_id "
                              "ORDER BY 1").splitlines()

    def test_complete_flow(self):
        browser = self.browser
        self.assertEqual(self.enter("bob", CHANGED).status, 400)
        self.assertEqual(self.moved(), [])
        reply = self.enter("bob", PASSWORD, browser=browser)
        self.assertEqual(reply.status, 303, reply.body)
        tokens = browser.redeem(reply.query()["code"]).json()
        info = browser.userinfo(tokens["access_token"]).json()
        # The new subject is ours. The old one is only the link.
        self.assertNotEqual(info["sub"], "id-bob")
        self.assertEqual(self.moved(), ["bob|id-bob"])
        form = self.old.asked()[-1]
        self.assertEqual((form["username"], form["password"], form["scope"], form["host"]),
                         ("bob", PASSWORD, "openid", self.old.host))
        # The session that the check opened in the old system is closed.
        wait(lambda: self.old.asked("logout"), 5, "logout")
        self.assertEqual(self.old.asked("logout")[0]["refresh_token"], "session-1")
        # From now on the old system is not needed.
        self.old.people.clear()
        calls = len(self.old.asked())
        self.assertEqual(self.enter("bob", PASSWORD).status, 303)
        self.assertEqual(self.enter("bob", CHANGED).status, 400)
        # Local accounts and other realms never reach it.
        self.assertEqual(self.enter("alice", CHANGED).status, 400)
        self.assertEqual(self.enter("bob", PASSWORD, "west").status, 400)
        self.assertEqual(len(self.old.asked()), calls)
        log = (self.stack.work / "server.log").read_text()
        for private in ("bob", PASSWORD, SECRET, "id-bob", "session-1"):
            self.assertNotIn(private, log)

    def test_weak_password_is_replaced(self):
        browser = self.browser
        page = self.enter("carol", WEAK, browser=browser)
        self.assertEqual((page.status, "too weak" in page.body), (200, True))
        self.assertNotIn(WEAK, page.body)
        self.assertEqual(self.old.asked()[-1]["password"], WEAK)
        self.assertFalse([name for name in browser.cookies if "session" in name])
        token = re.search(r'name="token" value="([^"]+)"', page.body)[1]

        def choose(password):
            return browser.submit(page, password=password, again=password, token=token)
        self.assertEqual(choose("short").status, 400)
        self.assertEqual(choose(CHANGED).status, 200)
        used = choose(PASSWORD)
        # This realm sends no email, so the page does not offer a link.
        self.assertEqual((used.status, "/forgot" in used.body), (400, False))
        self.assertEqual(self.enter("carol", CHANGED).status, 303)
        self.assertEqual(self.enter("carol", WEAK).status, 400)

    def test_failures_create_nothing(self):
        refused = self.enter("nobody", PASSWORD)
        self.assertEqual(refused.status, 400)
        for mode in ("redirect", "broken", "error", "stall"):
            self.old.mode = mode
            start = time.monotonic()
            self.assertEqual(self.enter("bob", PASSWORD).status, 503, mode)
            self.assertLess(time.monotonic() - start, 5.5)
        self.old.mode = "answer"
        for claims in (dict(iss="https://localhost/realms/old"), dict(aud="web"), dict(exp=1),
                       dict(sub=None), dict(preferred_username="alice")):
            self.old.claims = claims
            self.assertNotEqual(self.enter("bob", PASSWORD).status, 303, claims)
        self.assertEqual(self.moved(), [])
        self.assertEqual(self.stack.sql("SELECT count(*) FROM users WHERE login<>'alice'"), "0")

    def test_switch(self):
        self.stack.provision("source", "east", "off")
        self.assertEqual(self.enter("bob", PASSWORD).status, 400)
        self.assertEqual(self.old.calls, [])
        self.stack.provision("source", "east", self.old.issuer, "mover")
        self.assertEqual(self.enter("bob", PASSWORD).status, 303)
        self.stack.provision("source", "east", "off")
        self.assertEqual(self.enter("bob", PASSWORD).status, 303)

    def test_budget_protects_the_old_system(self):
        for _ in range(30):
            self.enter("bob", CHANGED)
        asked = len(self.old.asked())
        self.assertLess(asked, 30)
        self.assertNotEqual(self.enter("bob", PASSWORD).status, 303)
        self.assertEqual(len(self.old.asked()), asked)

    def test_settings(self):
        for change in (dict(issuer="http://localhost/realms/old"), dict(client_secret=""), dict(typo="private-x"),
                       dict(ca_file="/private-x")):
            broken = self.stack.work / "broken.json"
            broken.write_text(json.dumps({"east": self.options | change}))
            result = subprocess.run([SERVER], capture_output=True, text=True, timeout=10, env=self.stack.settings() | {
                "AUTHIKA_BIND": f"127.0.0.1:{free_port()}", "AUTHIKA_PUBLIC_URL": self.stack.origin,
                "AUTHIKA_SIGNING_KEYS": str(self.stack.work / "keys"), "AUTHIKA_LEGACY_FILE": str(broken)})
            self.assertNotEqual(result.returncode, 0, change)
            self.assertIn("AUTHIKA_LEGACY_FILE", result.stderr)
            self.assertNotIn("private-x", result.stderr + result.stdout)


if __name__ == "__main__":
    unittest.main()
