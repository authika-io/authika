"""Real email worker, sign-in server and TLS PostgreSQL with a local mail catcher.

Needs the same programs and packages as sign_in.py. Everything is synthetic.
"""
import base64
from email import message_from_bytes
from email.header import decode_header, make_header
import json
import queue
import re
import secrets
import socketserver
import ssl
import subprocess
import sys
import threading
import time
import unittest
from html import unescape
from urllib.parse import urlsplit

sys.dont_write_bytecode = True
from sign_in import CHANGED, PASSWORD, ROOT, SERVER, Browser, Stack, run
from tools.rehearsal import free_port, wait

ADDRESS = "alice.private@example.test"
SECRET = "synthetic-mail-password"


class Catcher(socketserver.ThreadingTCPServer):
    """SMTP over TLS with a login. `mode` decides what happens to a message."""

    daemon_threads = True

    def __init__(self, port, certificate, key):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(certificate, key)
        self.mode, self.arrived, self.release = "accept", queue.Queue(), threading.Event()
        super().__init__(("127.0.0.1", port), Session)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def handle_error(self, request, client_address):
        pass

    def mail(self, timeout=15):
        return self.arrived.get(timeout=timeout)


class Session(socketserver.BaseRequestHandler):
    def handle(self):
        server = self.server
        with server.context.wrap_socket(self.request, server_side=True) as wire:
            reader = wire.makefile("rb")

            def say(line):
                wire.sendall(line.encode() + b"\r\n")
            say("220 localhost")
            envelope, allowed = {}, False
            for line in reader:
                line = line.decode().strip()
                verb = line.split(" ")[0].upper()
                if verb == "EHLO":
                    say("250-localhost")
                    say("250 AUTH PLAIN")
                elif verb == "AUTH":
                    allowed = base64.b64decode(line.split(" ")[2]) == f"\0relay\0{SECRET}".encode()
                    say("235 ok" if allowed else "535 no")
                elif verb == "MAIL":
                    envelope["from"] = line[10:].strip("<>")
                    say("250 ok" if allowed else "530 login first")
                elif verb == "RCPT":
                    envelope["to"] = line[8:].strip("<>")
                    say("451 later" if server.mode == "defer" else "250 ok")
                    if server.mode == "defer":
                        server.arrived.put(None)
                elif verb == "DATA":
                    say("354 go")
                    body = b""
                    while not body.endswith(b"\r\n.\r\n"):
                        body += reader.readline()
                    server.arrived.put(Mail(envelope, body[:-3]))
                    if server.mode == "drop":
                        return
                    if server.mode == "stall":
                        server.release.wait(15)
                        return
                    say("250 ok")
                else:
                    say("221 bye")
                    return


class Mail:
    def __init__(self, envelope, raw):
        message = message_from_bytes(raw)
        self.sender, self.to = envelope["from"], envelope["to"]
        self.subject = str(make_header(decode_header(message["Subject"])))
        self.html = message.get_payload(decode=True).decode()

    def link(self):
        return unescape(re.search(r'<a href="([^"]+)"', self.html)[1])


class EmailDelivery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stack = stack = Stack()
        cls.addClassCleanup(stack.close)
        work = stack.work
        (work / "mail-ext").write_text("subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n")
        run("openssl", "x509", "-req", "-in", work / "server.csr", "-CA", work / "ca.crt", "-CAkey", work / "ca.key",
            "-CAcreateserial", "-days", "1", "-extfile", work / "mail-ext", "-out", work / "mail.crt")
        cls.catcher = Catcher(free_port(), work / "mail.crt", work / "server.key")
        cls.addClassCleanup(cls.catcher.server_close)
        cls.addClassCleanup(cls.catcher.shutdown)
        cls.secret = secrets.token_hex(16)
        stack.sql(f"CREATE ROLE authika_email LOGIN PASSWORD '{cls.secret}'")
        stack.psql("-v", "email=authika_email", "-f", ROOT / "deploy/postgres/email-role.sql")
        (work / "email.json").write_text(json.dumps({
            "provider": "smtp", "host": "localhost", "port": cls.catcher.server_address[1], "security": "tls",
            "username": "relay", "password": SECRET, "ca_file": str(work / "ca.crt")}))
        stack.provision("sender", "east", "no-reply@example.test", "East & Co")
        stack.provision("address", "east", "alice", ADDRESS, "en")
        cls.worker = None
        cls.addClassCleanup(cls.stop)

    @classmethod
    def start(cls):
        stack = cls.stack
        url = f"postgres://authika_email:{cls.secret}@127.0.0.1:{stack.database}/authika?sslmode=verify-full"
        cls.log = open(stack.work / "worker.log", "ab")
        cls.worker = subprocess.Popen(
            [SERVER, "email"], stdin=subprocess.DEVNULL, stdout=cls.log, stderr=cls.log,
            env=stack.settings() | {"AUTHIKA_DATABASE_URL": url, "AUTHIKA_PUBLIC_URL": stack.origin,
                                    "AUTHIKA_EMAIL_FILE": str(stack.work / "email.json")})

    @classmethod
    def stop(cls):
        code = None
        if cls.worker:
            cls.worker.terminate()
            code = cls.worker.wait(timeout=25)
            cls.worker = None
            cls.log.close()
        return code

    def setUp(self):
        self.stop()
        self.catcher.mode = "accept"
        self.stack.sql("DELETE FROM email_messages; DELETE FROM email_budgets; DELETE FROM sign_in_budgets")
        # Every test starts with the same password and no history.
        self.stack.sql("DELETE FROM user_passwords")
        for realm in ("east", "west"):
            self.stack.provision("password", realm, "alice", password=PASSWORD)
        while not self.catcher.arrived.empty():
            self.catcher.arrived.get()
        self.browser = Browser(self.stack)

    def ask(self, login="alice", browser=None):
        browser = browser or self.browser
        page = browser.request("GET", "/realms/east/forgot")
        self.assertEqual(page.status, 200)
        return browser.submit(page, login=login)

    def states(self):
        rows = self.stack.sql("SELECT template,state,attempts FROM email_messages ORDER BY created_at")
        return [tuple(row.split("|")) for row in rows.splitlines()]

    def open(self, link):
        parts = urlsplit(link)
        self.assertEqual(f"{parts.scheme}://{parts.netloc}", self.stack.origin)
        return self.browser.request("GET", f"{parts.path}?{parts.query}")

    def test_reset_by_email(self):
        self.start()
        browser = self.browser
        page = browser.authorize()
        self.assertIn('href="/realms/east/forgot"', page.body)
        tokens = browser.tokens()
        notice = self.catcher.mail()
        self.assertEqual((notice.subject, notice.to, notice.sender),
                         ("New sign-in", ADDRESS, "no-reply@example.test"))
        self.assertIn("East &amp; Co", notice.html)
        self.assertEqual(self.ask().status, 200)
        mail = self.catcher.mail()
        self.assertEqual((mail.subject, mail.to), ("Reset your password", ADDRESS))
        link = mail.link()
        # A scanner that opens the link does not use it up.
        for _ in range(2):
            page = self.open(link)
            self.assertEqual((page.status, page.headers["Cache-Control"]), (200, "no-store"))
        self.assertIn("form-action 'self';", page.headers["Content-Security-Policy"])
        token = re.search(r'name="token" value="([^"]+)"', page.body)[1]
        self.assertTrue(link.endswith("?token=" + token))

        def change(password, again, **more):
            return browser.submit(page, password=password, again=again, token=token, **more)
        evil = {"Origin": "https://evil.example.test"}
        for password, again, more, status, text in [
                (CHANGED, PASSWORD, {}, 400, "not the same"), (CHANGED, "", {}, 400, "not the same"),
                ("short", "short", {}, 400, "Choose another"), (PASSWORD, PASSWORD, {}, 400, "Choose another"),
                ("alice " + CHANGED, "alice " + CHANGED, {}, 400, "Choose another"),
                (CHANGED, CHANGED, dict(proof="x"), 403, "out of date"),
                (CHANGED, CHANGED, dict(headers=evil), 403, "out of date")]:
            reply = change(password, again, **more)
            self.assertEqual((reply.status, text in reply.body), (status, True), text)
        self.assertEqual(browser.userinfo(tokens["access_token"]).status, 200)
        done = change(CHANGED, CHANGED)
        self.assertEqual((done.status, "Password changed" in done.body), (200, True))
        self.assertEqual(self.catcher.mail().subject, "Your password was changed")
        self.assertEqual(browser.userinfo(tokens["access_token"]).status, 401)
        for reply in (self.open(link), change(PASSWORD + "x", PASSWORD + "x")):
            self.assertEqual((reply.status, "no longer works" in reply.body), (400, True))
        fresh = Browser(self.stack)
        page = fresh.authorize()
        self.assertEqual(fresh.submit(page).status, 400)
        self.assertEqual(fresh.submit(page, password=CHANGED).status, 303)
        # Nothing private reaches the logs.
        self.assertEqual(self.stop(), 0)
        for name in ("worker.log", "server.log"):
            log = (self.stack.work / name).read_text()
            for private in (token, ADDRESS, "alice", CHANGED, SECRET, self.secret, "East"):
                self.assertNotIn(private, log)
        self.assertIn('"template":"password_reset","attempt":1,"result":"accepted"',
                      (self.stack.work / "worker.log").read_text())

    def test_requests_look_alike(self):
        for login in ("carol", "bare"):
            self.stack.provision("password", "east", login, password=PASSWORD)
        self.stack.provision("address", "east", "carol", "carol@example.test", "fr")
        self.stack.sql("UPDATE users SET state='disabled' WHERE login='carol'")
        page = self.browser.request("GET", "/realms/east/forgot")
        seen, bodies = {}, set()
        for _ in range(15):
            self.stack.sql("DELETE FROM email_budgets")
            for login in ("alice", "nobody", "carol", "bare", "Alice\0"):
                start = time.monotonic()
                reply = self.browser.submit(page, login=login)
                seen.setdefault(login, []).append(time.monotonic() - start)
                bodies.add((reply.status, reply.body))
        self.assertEqual(len(bodies), 1)
        self.assertEqual(len(self.states()), 15)
        median = {login: sorted(times)[7] for login, times in seen.items()}
        self.assertLess(max(median.values()) - min(median.values()), 0.01, median)
        # Three messages in an hour, and the answer does not change.
        self.stack.sql("DELETE FROM email_messages; DELETE FROM email_budgets")
        for _ in range(5):
            self.assertIn(("Check your email"), self.ask().body)
        self.assertEqual(len(self.states()), 3)

    def test_failures_never_send_twice(self):
        self.start()
        self.catcher.mode = "defer"
        self.ask()
        self.assertIsNone(self.catcher.mail())
        wait(lambda: self.states() == [("password_reset", "queued", "1")], 10, "retry")
        self.catcher.mode = "accept"
        self.stack.sql("UPDATE email_messages SET due_at=now()")
        self.assertEqual(self.open(self.catcher.mail().link()).status, 200)
        wait(lambda: self.states()[0][1:] == ("accepted", "2"), 10, "acceptance")
        # The connection breaks after the message, so nobody knows the result.
        self.catcher.mode = "drop"
        self.ask()
        link = self.catcher.mail().link()
        wait(lambda: '"result":"unknown"' in (self.stack.work / "worker.log").read_text(), 10, "result")
        self.assertEqual(self.states()[1][1:], ("unknown", "1"))
        self.assertEqual(self.open(link).status, 200)
        # The worker dies while the provider holds the message.
        self.catcher.mode = "stall"
        self.ask()
        self.assertIsNotNone(self.catcher.mail())
        self.worker.kill()
        self.worker.wait()
        self.log.close()
        self.catcher.release.set()
        self.catcher.mode = "accept"
        self.stack.sql("UPDATE email_messages SET due_at=now()-interval '1 hour'")
        self.start()
        with self.assertRaises(queue.Empty):
            self.catcher.mail(timeout=5)
        self.assertEqual([state for _, state, _ in self.states()], ["accepted", "unknown", "unknown"])

    def test_off_by_default(self):
        self.start()
        browser = self.browser
        self.assertNotIn("/forgot", browser.authorize("west").body)
        self.assertEqual(browser.request("GET", "/realms/west/forgot").status, 404)
        reply = browser.request("GET", "/realms/west/reset?token=" + "A" * 43)
        self.assertEqual((reply.status, "/forgot" in reply.body), (400, False))
        browser.code("west")
        self.assertEqual(self.states(), [])
        for query in ("", "?token=x", "?token=" + "A" * 43):
            self.assertEqual(browser.request("GET", "/realms/east/reset" + query).status, 400)
        self.ask()
        link = self.catcher.mail().link()
        # A link is bound to its realm.
        self.stack.provision("sender", "west", "no-reply@example.test", "West")
        path = link.replace("/east/", "/west/")
        self.assertEqual(self.open(path).status, 400)
        self.stack.provision("sender", "west", "off")
        self.stack.provision("sender", "east", "off")
        try:
            self.assertEqual(self.open(link).status, 400)
        finally:
            self.stack.provision("sender", "east", "no-reply@example.test", "East & Co")
        self.assertEqual(self.open(link).status, 200)

    def test_roles_and_settings(self):
        def allowed(role, statement):
            command = f"SET ROLE {role}; {statement}"
            try:
                self.stack.sql(command)
            except RuntimeError as error:
                self.assertIn("permission denied", str(error))
                return False
            return True
        for statement in ("SELECT hashes FROM user_passwords", "SELECT login FROM users", "SELECT 1 FROM auth_sessions",
                          "DELETE FROM email_messages", "UPDATE user_contacts SET address='x@example.test'",
                          "INSERT INTO email_messages SELECT * FROM email_messages"):
            self.assertFalse(allowed("authika_email", statement), statement)
        self.assertFalse(allowed("authika_app", "UPDATE email_messages SET state='queued'"))
        self.assertTrue(allowed("authika_email", "SELECT address FROM user_contacts"))
        broken = self.stack.work / "broken.json"
        broken.write_text(json.dumps({"provider": "brevo", "key": "synthetic private"}))
        result = subprocess.run([SERVER, "email"], capture_output=True, text=True, timeout=10, env=self.stack.settings() | {
            "AUTHIKA_PUBLIC_URL": self.stack.origin, "AUTHIKA_EMAIL_FILE": str(broken)})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("AUTHIKA_EMAIL_FILE: key", result.stderr)
        self.assertNotIn("private", result.stderr + result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
