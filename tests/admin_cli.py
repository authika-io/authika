"""Black-box checks for the administration command against synthetic servers."""
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from urllib.parse import parse_qs

ROOT = Path(__file__).resolve().parents[1]
SECRET = "c3ludGhldGljLW9ubHk"
VERSION = "11111111-1111-4111-8111-111111111111"


class Server(ThreadingHTTPServer):
    """Replies with a fixed status, or enforces one version when none is set."""
    status, reply, version, lock = None, None, VERSION, threading.Lock()


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        size = int(self.headers["content-length"])
        query = {k: v[0] for k, v in parse_qs(self.rfile.read(size).decode()).items()}
        with self.server.lock:
            self.server.seen.append((self.path, query))
            status, body = self.server.status, self.server.reply
            if status is None:
                status, body = 200, b"null"
                if query["operation"] != "delete":
                    body = json.dumps({"label": "demo", "enabled": True,
                                       "version": self.server.version}).encode()
                if query.get("version", self.server.version) != self.server.version:
                    status, body = 409, b""
                elif "version" in query:
                    self.server.version = "changed"
        if status == 0:
            return  # Close without answering.
        self.send_response(status)
        if status == 307:
            self.send_header("location", "http://127.0.0.1:9/")
        self.send_header("content-length", str(len(body or b"")))
        self.end_headers()
        self.wfile.write(body or b"")

    def log_message(self, *args):
        pass


class AdminCLI(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = Path(tmp.name) / "credentials"
        self.file.write_text(f"platform:other\neast-admin:{SECRET}\n")
        self.file.chmod(0o600)
        self.server = Server(("127.0.0.1", 0), Handler)
        self.server.seen = []
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def call(self, *args, code=0, port=None, name="east-admin"):
        # The port is fixed in the command, so tests replace it in process.
        script = ("import sys; from tools import admin_cli as c; "
                  "c.PORT = int(sys.argv.pop(1)); sys.exit(c.main(sys.argv[1:]))")
        result = subprocess.run(
            [sys.executable, "-B", "-c", script, str(port or self.server.server_port),
             "--credential-file", self.file, "--as", name, *args],
            cwd=ROOT, text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertNotIn(SECRET, result.stdout + result.stderr)
        self.assertEqual(result.stderr if code == 0 else result.stdout, "")
        return json.loads(result.stdout or result.stderr)

    def test_structured_output_and_single_scoped_credential(self):
        self.assertEqual(self.call("read", "east", "user", "alice"),
                         {"result": {"enabled": True, "label": "demo", "version": VERSION}})
        self.call("create", "east", "user", "bob", "--label", "demo")
        path, query = self.server.seen[0]
        self.assertEqual((path, query["credential"]), ("/api", f"east-admin:{SECRET}"))
        self.assertEqual(query["realm"], "east")

    def test_destructive_commands_need_the_exact_target(self):
        target = ("east", "user", "alice", "--version", VERSION)
        for operation in ("disable", "delete"):
            for confirm in ((), ("--confirm", "yes"), ("--confirm", "west/user/alice")):
                error = self.call(operation, *target, *confirm, code=8)
                self.assertEqual(error["error"], "confirmation_required")
                self.assertIn("east/user/alice", error["message"])
        self.assertEqual(self.server.seen, [])
        self.assertEqual(self.call("delete", *target, "--confirm", "east/user/alice"),
                         {"result": None})

    def test_each_failure_has_its_own_exit(self):
        for status, code, error in ((401, 3, "unauthorized"), (403, 4, "forbidden"),
                                    (404, 5, "not_found"), (409, 6, "conflict"),
                                    (400, 2, "invalid"), (503, 7, "unavailable"),
                                    (307, 1, "unexpected_response"),
                                    (418, 1, "unexpected_response")):
            self.server.status, self.server.reply = status, SECRET.encode()
            self.assertEqual(self.call("read", "east", "user", "alice", code=code)["error"],
                             error)
        self.assertEqual(len(self.server.seen), 8)

    def test_malformed_or_oversized_replies_are_not_printed(self):
        for reply in (b"{", b"[]", b'{"label":"x"}', b'{"credential":"' + SECRET.encode() + b'"}',
                      b" " * 5000 + b"null", b"null"):
            self.server.status, self.server.reply = 200, reply
            self.assertEqual(self.call("read", "east", "user", "alice", code=1)["error"],
                             "unexpected_response")

    def test_outage_reports_whether_a_change_may_have_happened(self):
        self.server.status = 0
        update = ("update", "east", "user", "alice", "--label", "demo", "--version", VERSION)
        self.assertEqual(self.call(*update, code=9)["error"], "outcome_unknown")
        self.assertEqual(len(self.server.seen), 1)  # Never retried.
        self.assertEqual(self.call("read", "east", "user", "alice", code=7)["error"],
                         "unavailable")
        self.server.shutdown()
        self.server.server_close()
        self.assertEqual(self.call(*update, code=7)["error"], "unavailable")

    def test_rejects_bad_arguments_and_unsafe_credential_files(self):
        for args in (("read", "East", "user", "alice"), ("read", "east", "user", "a/b"),
                     ("read", "east", "realm", "west"), ("read", "east", "secret", "x"),
                     ("update", "east", "user", "alice", "--label", "demo"),
                     ("update", "east", "user", "alice", "--label", "demo", "--version", "x"),
                     ("create", "east", "user", "alice"), (), ("rea", "east", "user", "a")):
            self.assertEqual(self.call(*args, code=2)["error"], "invalid")
        read = ("read", "east", "user", "alice")
        self.assertEqual(self.call(*read, code=3, name="absent")["error"], "unauthorized")
        self.file.chmod(0o640)
        self.assertEqual(self.call(*read, code=3)["error"], "unauthorized")
        self.file.chmod(0o600)
        real = self.file.rename(self.file.with_name("real"))
        self.file.symlink_to(real)
        self.assertEqual(self.call(*read, code=3)["error"], "unauthorized")
        self.file.unlink()
        os.mkfifo(self.file, 0o600)
        self.assertEqual(self.call(*read, code=3)["error"], "unauthorized")
        self.assertEqual(self.server.seen, [])

    def test_concurrent_updates_have_one_winner(self):
        def update(_):
            try:
                return self.call("update", "east", "user", "alice", "--label", "demo",
                                 "--version", VERSION)
            except AssertionError:
                return self.call("update", "east", "user", "alice", "--label", "demo",
                                 "--version", VERSION, code=6)
        with ThreadPoolExecutor(3) as pool:
            results = list(pool.map(update, range(3)))
        self.assertEqual(sum("result" in r for r in results), 1)


if __name__ == "__main__":
    unittest.main()
