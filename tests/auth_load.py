"""Loopback-only checks for the synthetic PKCE session benchmark."""
import base64
import hashlib
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True
from tools import auth_load


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, status, data=None, location=None):
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        if location:
            self.send_header("Location", location)
        self.end_headers()
        if data:
            self.wfile.write(json.dumps(data).encode())

    def do_GET(self):
        url = urlsplit(self.path)
        _, realm, action = url.path.split("/")
        if action == "authorize":
            query = parse_qs(url.query)
            self.server.barrier.wait(timeout=4)
            self.server.challenges[realm] = query["code_challenge"][0]
            callback = auth_load.CALLBACK
            if self.server.mode == "redirect":
                callback = "https://private.invalid"
            params = dict(state=query["state"][0], code=realm[0] * 43,
                          iss="http://127.0.0.1:8081/" + realm)
            self.send(303, location=callback + "?" + urlencode(params))
            return
        token = self.headers["Authorization"]
        if self.server.mode == "leak" or self.server.active.get(token) == realm:
            self.send(200, {"sub": realm + "-alice"})
        else:
            self.send(401)

    def do_POST(self):
        _, realm, action = self.path.split("/")
        if action == "logout":
            self.server.active.pop(self.headers["Authorization"])
            self.send(204)
            return
        form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        digest = hashlib.sha256(form["code_verifier"][0].encode()).digest()
        actual = base64.urlsafe_b64encode(digest).decode().rstrip("=")
        if actual != self.server.challenges[realm] or form["code"] != [realm[0] * 43]:
            self.send(400)
            return
        token = realm[0] * 43
        self.server.active["Bearer " + token] = realm
        self.send(200, dict(access_token=token, token_type="Bearer", refresh_token="private"))


class AuthLoad(unittest.TestCase):
    def test_synthetic_sessions(self):
        with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
            server.barrier = threading.Barrier(2)
            server.active = {}
            server.challenges = {}

            def connect(host, port, timeout):
                self.assertEqual((host, port, timeout), ("127.0.0.1", 8081, 2))
                return HTTPConnection(host, server.server_port, timeout=timeout)

            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                with patch.object(auth_load, "HTTPConnection", connect):
                    for mode, error in (("redirect", "authorize"), ("leak", "isolation"),
                                        ("normal", None)):
                        server.mode = mode
                        report = auth_load.measure(2, 2)
                        self.assertEqual(report["failures"], {error: 2} if error else {})
                        self.assertEqual(server.active, {})
                        self.assertNotIn("private", json.dumps(report))
                        self.assertNotIn("e" * 43, json.dumps(report))
                        if error:
                            self.assertIsNone(report["latency_us"])
                            self.assertEqual(report["sessions_per_second"], 0)
                    self.assertEqual(report["successes"], 2)
                    self.assertEqual(set(report["latency_us"]), {"p50", "p95", "p99"})
                    self.assertAlmostEqual(report["sessions_per_second"] * report["elapsed_ms"],
                                           2000)
                    self.assertGreater(report["client_peak_rss_kib"], 0)
            finally:
                server.shutdown()
                thread.join()

    def test_refusals_must_be_refused(self):
        form = dict(code="spent", code_verifier="valid")
        with patch.object(auth_load, "_authorize", return_value=form):
            with patch.object(auth_load, "_request") as send:
                report = auth_load.refusals(2, 1)
            self.assertEqual(report["failures"], {})
            self.assertEqual([call.args[1] for call in send.call_args_list], [400, 400, 401] * 2)
            self.assertNotEqual(send.call_args_list[0].args[2]["code_verifier"], "valid")
            # A server that accepts a spent code must fail the run.
            with patch.object(auth_load, "_request", side_effect=[None, auth_load.Refused] * 2):
                self.assertEqual(auth_load.refusals(2, 1)["failures"], {"spent_code": 2})

    def test_outage_and_partial_recovery(self):
        with patch.object(auth_load, "_authorize",
                          side_effect=[TimeoutError("private"), OSError("private")]):
            report = auth_load.measure(2, 1)
        self.assertEqual(report["failures"], {"timeout": 1, "transport": 1})
        self.assertNotIn("private", json.dumps(report))
        with patch.object(auth_load, "_session", side_effect=[("transport", None), (None, 2000)]):
            report = auth_load.measure(2, 1)
        self.assertEqual(report["successes"], 1)
        self.assertEqual(report["latency_us"], dict(p50=2, p95=2, p99=2))

    def test_invalid_load_and_external_arguments(self):
        with patch.object(auth_load, "HTTPConnection") as connect:
            for samples in (0, 1, 41, True):
                with self.assertRaises(ValueError):
                    auth_load.refusals(samples, 1)
            for args in [(1, 1), (101, 2), (2, 3), (10, 9), (2, 0), (2, True)]:
                with self.assertRaises(ValueError):
                    auth_load.measure(*args)
            connect.assert_not_called()
        for arg in ("--host", "--port", "--token", "--samples"):
            result = subprocess.run([sys.executable, "-B", "-m", "tools.auth_load", arg, "private"],
                                    capture_output=True, text=True, timeout=5, cwd=ROOT)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertNotIn("private", result.stderr)


if __name__ == "__main__":
    unittest.main()
