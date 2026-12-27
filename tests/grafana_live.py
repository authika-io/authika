"""Provision the dashboard in disposable Grafana and Prometheus containers.

Needs Docker with host networking and a built server. All traffic stays on
loopback. Exercises provisioning, access control, every query, target loss
and recovery.
"""
import base64
import http.client
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.parse import quote

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.rehearsal import free_port, request, wait

GRAFANA = "grafana/grafana:12.3.0@sha256:70d9599b186ce287be0d2c5ba9a78acb2e86c1a68c9c41449454d0fc3eeb84e8"
PROMETHEUS = "prom/prometheus:v3.8.0@sha256:d936808bdea528155c0154a922cd42fd75716b8bb7ba302641350f9f3eaeba09"


class Live(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.root.chmod(0o755)
        self.password = secrets.token_hex(16)
        self.servers = [self.server() for _ in range(2)]
        self.prometheus, self.grafana = free_port(), free_port()
        targets = ",".join(f'"127.0.0.1:{metrics}"' for *_, metrics in self.servers)
        (self.root / "prometheus.yml").write_text(
            "global: {scrape_interval: 1s, scrape_timeout: 1s}\n"
            f"scrape_configs: [{{job_name: authika, static_configs: [{{targets: [{targets}]}}]}}]\n")
        self.container(PROMETHEUS, ["-v", f"{self.root}/prometheus.yml:/etc/prometheus/prometheus.yml:ro"],
                       ["--config.file=/etc/prometheus/prometheus.yml", "--storage.tsdb.path=/prometheus",
                        f"--web.listen-address=127.0.0.1:{self.prometheus}"])
        sources = self.root / "sources"
        sources.mkdir()
        (sources / "authika.yaml").write_text(json.dumps({"apiVersion": 1, "datasources": [{
            "name": "Authika", "uid": "authika-prometheus", "type": "prometheus", "access": "proxy",
            "url": f"http://127.0.0.1:{self.prometheus}", "editable": False}]}))
        deploy, provisioning = ROOT / "deploy/grafana", "/etc/grafana/provisioning"
        self.name = self.container(GRAFANA, [
            "-v", f"{sources}:{provisioning}/datasources:ro",
            "-v", f"{deploy}/provisioning/dashboards:{provisioning}/dashboards:ro",
            "-v", f"{deploy}/dashboards:/var/lib/grafana/dashboards/authika:ro",
            "-e", f"GF_SECURITY_ADMIN_PASSWORD={self.password}", "-e", "GF_SERVER_HTTP_ADDR=127.0.0.1",
            "-e", f"GF_SERVER_HTTP_PORT={self.grafana}", "-e", "GF_ANALYTICS_REPORTING_ENABLED=false",
            "-e", "GF_ANALYTICS_CHECK_FOR_UPDATES=false", "-e", "GF_PLUGINS_PREINSTALL_DISABLED=true"], [])

    def server(self, ports=None):
        port, metrics = ports or (free_port(), free_port())
        child = subprocess.Popen(
            [ROOT / "target/debug/authika-server"], stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
            env={"AUTHIKA_BIND": f"127.0.0.1:{port}", "AUTHIKA_METRICS_BIND": f"127.0.0.1:{metrics}"})

        def stop():
            child.kill()
            child.wait()
        self.addCleanup(stop)
        wait(lambda: request(port, "GET", "/health/live")[0] == 200, 10, "server")
        return child, port, metrics

    def container(self, image, options, command):
        name = "authika-live-" + secrets.token_hex(4)
        subprocess.run(["docker", "run", "-d", "--name", name, "--network", "host", *options, image, *command],
                       check=True, capture_output=True, timeout=300)
        self.addCleanup(subprocess.run, ["docker", "rm", "-fv", name], capture_output=True)
        return name

    def api(self, path, body=None, user="admin", password=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.grafana, timeout=10)
        headers = {"Content-Type": "application/json"}
        if user:
            pair = f"{user}:{password or self.password}".encode()
            headers["Authorization"] = "Basic " + base64.b64encode(pair).decode()
        try:
            connection.request("POST" if body is not None else "GET", path,
                               None if body is None else json.dumps(body), headers)
            response = connection.getresponse()
            return response.status, json.loads(response.read() or b"null")
        except (OSError, http.client.HTTPException, ValueError):
            return 0, None
        finally:
            connection.close()

    def query(self, expression):
        """Evaluate through Grafana, the way a panel does."""
        path = "/api/datasources/proxy/uid/authika-prometheus/api/v1/query?query=" + quote(expression)
        status, answer = self.api(path)
        self.assertEqual((status, answer["status"]), (200, "success"), expression)
        return [float(row["value"][1]) for row in answer["data"]["result"]]

    def test_provisioned_dashboard(self):
        wait(lambda: self.api("/api/dashboards/uid/authika-http")[0] == 200, 90, "provisioning")
        _, answer = self.api("/api/dashboards/uid/authika-http")
        board, meta = answer["dashboard"], answer["meta"]
        self.assertTrue(meta["provisioned"])
        self.assertEqual((meta["folderUid"], board["editable"]), ("authika-operations", False))
        self.assertEqual(len(board["panels"]), 8)
        logs = subprocess.run(["docker", "logs", self.name], capture_output=True, text=True)
        lines = (logs.stdout + logs.stderr).splitlines()
        self.assertEqual([x for x in lines if "level=error" in x and "provision" in x], [])
        # Changes belong in version control, and strangers see nothing.
        self.assertEqual(self.api("/api/dashboards/db", {"dashboard": board, "overwrite": True})[0], 400)
        for user in (None, "viewer"):
            for path in ("/api/dashboards/uid/authika-http", "/api/datasources/uid/authika-prometheus"):
                self.assertEqual(self.api(path, user=user)[0], 401)

        # Nine successes and one failure per round, on both servers.
        until = time.monotonic() + 8
        while time.monotonic() < until:
            for _, port, _ in self.servers:
                for i in range(10):
                    request(port, "GET", "/missing" if i == 0 else "/health/live")
            time.sleep(0.05)
        for panel in board["panels"]:
            for target in panel["targets"]:
                values = self.query(target["expr"])
                self.assertEqual(len(values), 1, target["expr"])
                self.assertEqual(values[0], values[0], "not a number")
        availability, health = (board["panels"][i]["targets"][0]["expr"] for i in (0, 1))
        self.assertAlmostEqual(self.query(availability)[0], 0.9, delta=0.02)
        self.assertEqual(self.query(health), [1.0])

        child, port, metrics = self.servers[1]
        child.kill()
        child.wait()
        wait(lambda: self.query(health) == [0.5], 10, "lost target")
        self.server((port, metrics))
        wait(lambda: self.query(health) == [1.0], 10, "recovered target")


if __name__ == "__main__":
    unittest.main()
