"""Signals, draining and trace export of the real server process.

The collector check needs Docker with host networking. Run only `Process`
where Docker is unavailable.
"""
import http.client
import json
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.rehearsal import free_port, request, wait

COLLECTOR = "otel/opentelemetry-collector:0.142.0@sha256:27e249dac470545ed31beefc86f9e1dc260a21e85aaa256903a2b6e0393a2d91"


class Base(unittest.TestCase):
    def start(self, **settings):
        self.port = free_port()
        env = {"AUTHIKA_BIND": f"127.0.0.1:{self.port}", **settings}
        child = subprocess.Popen([ROOT / "target/debug/authika-server"], env=env,
                                 stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def stop():
            child.kill()
            child.wait()
        self.addCleanup(stop)
        wait(lambda: self.status("live") == 200, 10, "server")
        return child

    def status(self, probe):
        return request(self.port, "GET", "/health/" + probe)[0]


class Process(Base):
    def test_terminate_drains_first(self):
        child = self.start(AUTHIKA_DRAIN_SECONDS="1")
        self.assertEqual(self.status("ready"), 200)
        start = time.monotonic()
        child.send_signal(signal.SIGTERM)
        wait(lambda: self.status("ready") == 503, 0.5, "failed readiness")
        # Still serving while load balancers notice.
        self.assertEqual(self.status("live"), 200)
        self.assertEqual(child.wait(timeout=5), 0)
        self.assertGreaterEqual(time.monotonic() - start, 1)

    def test_interrupt_and_second_signal_skip_the_delay(self):
        for signals in ([signal.SIGINT], [signal.SIGTERM, signal.SIGTERM]):
            child = self.start(AUTHIKA_DRAIN_SECONDS="30")
            start = time.monotonic()
            for number in signals:
                child.send_signal(number)
                time.sleep(0.2)
            self.assertEqual(child.wait(timeout=5), 0)
            self.assertLess(time.monotonic() - start, 5)

    def test_idle_connection_cannot_hold_shutdown(self):
        child = self.start(AUTHIKA_DRAIN_SECONDS="0")
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(connection.close)
        connection.request("GET", "/health/live")
        self.assertEqual(connection.getresponse().read(), b"ok")
        child.send_signal(signal.SIGTERM)
        self.assertEqual(child.wait(timeout=5), 0)

    def test_invalid_settings_stop_startup_without_echo(self):
        for name in ("AUTHIKA_DRAIN_SECONDS", "AUTHIKA_MAX_IN_FLIGHT", "AUTHIKA_OTLP_ENDPOINT",
                     "AUTHIKA_TRACE_RATIO", "AUTHIKA_METRICS_BIND"):
            result = subprocess.run([ROOT / "target/debug/authika-server"], capture_output=True, text=True,
                                    timeout=5, env={"AUTHIKA_BIND": f"127.0.0.1:{free_port()}", name: "private"})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(name, result.stderr)
            self.assertNotIn("private", result.stderr)


class Collector(Base):
    def test_real_collector_accepts_the_export(self):
        port, name = free_port(), "authika-live-" + secrets.token_hex(4)
        config = {"receivers": {"otlp": {"protocols": {"http": {"endpoint": f"127.0.0.1:{port}"}}}},
                  "exporters": {"debug": {"verbosity": "detailed"}},
                  "service": {"telemetry": {"metrics": {"level": "none"}},
                              "pipelines": {"traces": {"receivers": ["otlp"], "exporters": ["debug"]}}}}
        with tempfile.TemporaryDirectory() as temp:
            Path(temp).chmod(0o755)
            path = Path(temp) / "config.yaml"
            path.write_text(json.dumps(config))
            subprocess.run(["docker", "run", "-d", "--name", name, "--network", "host", "-v",
                            f"{path}:/etc/otelcol/config.yaml:ro", COLLECTOR], check=True, capture_output=True,
                           timeout=200)
            self.addCleanup(subprocess.run, ["docker", "rm", "-fv", name], capture_output=True)
            wait(lambda: request(port, "GET", "/")[0] == 404, 20, "collector")
            child = self.start(AUTHIKA_OTLP_ENDPOINT=f"127.0.0.1:{port}", AUTHIKA_TRACE_RATIO="1",
                               AUTHIKA_DRAIN_SECONDS="0")
            trace = secrets.token_hex(16)
            connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            connection.request("GET", "/private-path?code=private", headers={
                "traceparent": f"00-{trace}-{secrets.token_hex(8)}-00", "authorization": "Bearer private",
                "connection": "close"})
            self.assertEqual(connection.getresponse().status, 404)
            connection.close()
            # Stopping flushes the queue.
            child.send_signal(signal.SIGTERM)
            self.assertEqual(child.wait(timeout=5), 0)

            def logs():
                result = subprocess.run(["docker", "logs", name], capture_output=True, text=True)
                return result.stdout + result.stderr
            wait(lambda: trace in logs(), 10, "exported trace")
            text = logs()
            for expected in ("service.name: Str(authika-server)", "http.route: Str(unmatched)",
                             "http.response.status_code: Int(404)", "GET /health/live"):
                self.assertIn(expected, text)
            self.assertNotIn("private", text)


if __name__ == "__main__":
    unittest.main()
