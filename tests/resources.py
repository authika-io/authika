"""Resource benchmark tests with isolated synthetic child processes."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import resources


CHILD = """
import os
from http.server import HTTPServer, BaseHTTPRequestHandler
assert 'private-marker' not in os.environ.get('AUTHIKA_DATABASE_URL', '')
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/health/ready':
            assert os.environ['AUTHIKA_DATABASE_URL'].startswith('postgres://127.0.0.1:')
            self.send_response(503)
            self.end_headers()
            return
        self.send_response(200 if self.path == '/health/live' else 404)
        self.end_headers()
        self.wfile.write(b'ok')
host, port = os.environ['AUTHIKA_BIND'].split(':')
assert host == '127.0.0.1'
HTTPServer((host, int(port)), Handler).serve_forever()
"""


class Resources(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        mock = patch.object(resources, "ROOT", root)
        mock.start()
        self.addCleanup(mock.stop)
        self.child = root / "target" / "release" / "authika-server"
        self.child.parent.mkdir(parents=True)
        self.install(CHILD)

    def install(self, program):
        self.child.write_text(f"#!{sys.executable}\n" + program)
        self.child.chmod(0o700)

    def invoke(self, *args, failure=True):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = resources.main(list(args))
        self.assertEqual(code, int(failure))
        if failure:
            self.assertEqual(out.getvalue(), "")
            self.assertEqual(err.getvalue(), '{"status":"unavailable"}\n')
        else:
            self.assertEqual(err.getvalue(), "")
            return json.loads(out.getvalue())

    def test_bounds_and_unknown_options_before_spawn(self):
        with patch.object(resources.subprocess, "Popen") as spawn:
            for args in (("--profile", "../private"), ("--url", "private"),
                         ("--workers", "0"), ("--workers", "9"),
                         ("--samples", "1"), ("--samples", "1001"), ("--samples", "private")):
                self.invoke(*args)
            spawn.assert_not_called()

    def test_child_outage_then_concurrent_recovery(self):
        self.install("raise SystemExit('private-marker')")
        self.invoke()
        self.install(CHILD)
        with patch.dict(os.environ, AUTHIKA_DATABASE_URL="private-marker"):
            report = self.invoke("--samples", "9", "--workers", "4", failure=False)
        self.assertNotIn("private", json.dumps(report))
        server = report["server"]
        self.assertEqual((server["samples"], server["workers"]), (9, 4))
        for key in ("startup_ms", "load_ms", "peak_rss_kib", "lifetime_cpu_ms"):
            self.assertGreater(server[key], 0)
        db = report["sqlite_migration"]
        self.assertEqual((db["batches"], db["users"]), (10, 1000))
        self.assertGreater(db["ledger_bytes"], 0)

    def test_debug_profile_and_readiness_outage(self):
        debug = self.child.parent.parent / "debug"
        debug.mkdir()
        self.child.rename(debug / self.child.name)
        report = self.invoke("--debug", "--outage", "--samples", "4", failure=False)
        self.assertEqual(report["server"]["profile"], "debug")
        self.assertGreater(report["server"]["readiness_503_ms"], 0)

    def test_do_not_treat_denial_as_expected_outage(self):
        self.install(CHILD.replace("send_response(503)", "send_response(401)"))
        self.invoke("--outage", "--samples", "4")

    def test_refuse_unowned_listener(self):
        with patch.object(resources, "owns_listener", side_effect=[True, False]), \
             patch.object(resources, "probe", return_value=None) as request:
            self.invoke()
            request.assert_called_once()

    def test_database_outage_discards_partial_metrics(self):
        with patch.object(resources, "server", return_value={"private": True}), \
             patch.object(resources.checkpoints, "resume", side_effect=OSError("private")):
            self.invoke()


if __name__ == "__main__":
    unittest.main()
