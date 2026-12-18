"""Deterministic metrics and local transport tests for the liveness benchmark."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import sys
import threading
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import benchmark


class BenchmarkTests(unittest.TestCase):
    def test_nearest_rank(self):
        self.assertIsNone(benchmark.quantiles([]))
        self.assertEqual(benchmark.quantiles([i * 1000 for i in range(100, 0, -1)]),
                         {"p50": 50, "p95": 95, "p99": 99})

    def test_bounds_before_network(self):
        with patch.object(benchmark, "probe") as probe:
            for args in [(0, 0, 1), (65536, 0, 1), (80, -1, 1), (80, 101, 1),
                         (80, 0, 0), (80, 0, 1001)]:
                with self.assertRaises(ValueError):
                    benchmark.measure(*args)
            probe.assert_not_called()

    def test_warmup_and_failures_excluded(self):
        with patch.object(benchmark, "probe", side_effect=["timeout", "body", "transport"]):
            result = benchmark.measure(8080, 1, 2)
        self.assertEqual(result["warmup_failures"], {"timeout": 1})
        self.assertEqual(result["failures"], {"body": 1, "transport": 1})
        self.assertIsNone(result["latency_us"])

    def test_local_transport_and_redaction(self):
        paths = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                paths.append(self.path)
                self.send_response(302 if len(paths) == 1 else 200)
                self.send_header("Location", "/private")
                self.end_headers()
                self.wfile.write(b"private-data" if len(paths) == 2 else b"ok")

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                result = benchmark.measure(server.server_port, 0, 3)
            finally:
                server.shutdown()
                thread.join()
        self.assertEqual(paths, ["/health/live"] * 3)
        self.assertEqual(result["successes"], 1)
        self.assertEqual(result["failures"], {"status": 1, "body": 1})
        self.assertNotIn("private", json.dumps(result))
        self.assertEqual(set(result["environment"]), {"os", "architecture", "logical_cpus", "python"})


if __name__ == "__main__":
    unittest.main()
