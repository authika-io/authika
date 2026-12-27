"""Throwaway kind cluster helpers shared by the Kubernetes checks.

Load the images first:
  authika-server:one, authika-server:two   the same build under two tags
  postgres:rehearsal                       any supported PostgreSQL Alpine image
"""
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


def run(*args, stdin=None, check=True, timeout=240):
    done = subprocess.run([str(a) for a in args], input=stdin, text=True,
                          capture_output=True, timeout=timeout)
    if check and done.returncode:
        raise RuntimeError(f"{args[0]} {args[1]} failed: {done.stderr[-1500:]}")
    return done


def context():
    """Refuse anything but a local kind cluster."""
    name = os.environ.get("AUTHIKA_KIND_CONTEXT", "")
    if not name.startswith("kind-"):
        raise RuntimeError("set AUTHIKA_KIND_CONTEXT to a kind-* context")
    return name


def until(check, seconds, what):
    deadline = time.monotonic() + seconds
    while True:
        value = check()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError("timed out waiting for " + what)
        time.sleep(0.5)


class Lab:
    """One namespace with a TLS-only PostgreSQL and a random password."""

    def __init__(self, settings=()):
        self.context = context()
        self.namespace = "authika-" + secrets.token_hex(4)
        self.password = secrets.token_hex(16)
        self.kubectl("create", "namespace", self.namespace)
        try:
            self._database(settings)
        except BaseException:
            self.close()
            raise

    def close(self):
        self.kubectl("delete", "namespace", self.namespace, "--wait=false", check=False)

    def kubectl(self, *args, **options):
        return run("kubectl", "--context", self.context, *args, **options)

    def k(self, *args, **options):
        return self.kubectl("-n", self.namespace, *args, **options)

    def apply(self, *objects):
        return self.k("apply", "-f", "-", stdin=json.dumps(
            {"apiVersion": "v1", "kind": "List", "items": list(objects)}))

    def get(self, kind, name=None, selector=None):
        args = [kind, *([name] if name else []), *(["-l", selector] if selector else [])]
        done = self.k("get", *args, "-o", "json", "--ignore-not-found")
        value = json.loads(done.stdout or "{}")
        return value if name else value.get("items", [])

    def pods(self, instance):
        return [p for p in self.get("pods", selector="app.kubernetes.io/instance=" + instance)
                if not p["metadata"].get("deletionTimestamp")]

    def ready(self, instance):
        return [p for p in self.pods(instance) if any(
            c["type"] == "Ready" and c["status"] == "True"
            for c in p["status"].get("conditions", []))]

    def restarts(self, instance):
        return sum(c["restartCount"] for p in self.pods(instance)
                   for c in p["status"].get("containerStatuses", []))

    def _database(self, settings):
        host = f"db.{self.namespace}.svc.cluster.local"
        with tempfile.TemporaryDirectory() as folder:
            at = Path(folder)
            run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj",
                "/CN=rehearsal ca", "-keyout", at / "ca.key", "-out", at / "ca.pem")
            run("openssl", "req", "-newkey", "ec", "-pkeyopt",
                "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=" + host,
                "-keyout", at / "tls.key", "-out", at / "tls.csr")
            (at / "ext").write_text("subjectAltName=DNS:" + host)
            run("openssl", "x509", "-req", "-days", "2", "-in", at / "tls.csr",
                "-CA", at / "ca.pem", "-CAkey", at / "ca.key", "-CAcreateserial",
                "-extfile", at / "ext", "-out", at / "tls.crt")
            files = {n: (at / n).read_text() for n in ("ca.pem", "tls.key", "tls.crt")}
        labels = {"app": "db"}
        flags = "".join(" -c " + s for s in ("ssl=on", "ssl_cert_file=/tls/tls.crt",
                                            "ssl_key_file=/tls/tls.key", *settings))
        self.apply(
            {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "db-ca"},
             "data": {"ca.pem": files["ca.pem"]}},
            {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "db"}, "stringData": {
                "url": f"postgresql://postgres:{self.password}@{host}:5432/authika?sslmode=verify-full",
                "password": self.password}},
            {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "db-tls"},
             "stringData": {n: files[n] for n in ("tls.key", "tls.crt")}},
            {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "db"},
             "spec": {"selector": labels, "ports": [{"port": 5432}]}},
            {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "db"}, "spec": {
                "selector": {"matchLabels": labels}, "strategy": {"type": "Recreate"},
                "template": {"metadata": {"labels": labels}, "spec": {
                    "terminationGracePeriodSeconds": 1,
                    "securityContext": {"fsGroup": 70},
                    "containers": [{
                        "name": "db", "image": "postgres:rehearsal",
                        "imagePullPolicy": "Never",
                        "command": ["sh", "-c", "exec docker-entrypoint.sh postgres" + flags],
                        "env": [{"name": "POSTGRES_DB", "value": "authika"},
                                {"name": "POSTGRES_PASSWORD", "valueFrom": {
                                    "secretKeyRef": {"name": "db", "key": "password"}}}],
                        "readinessProbe": {"periodSeconds": 1, "exec": {"command": [
                            "pg_isready", "-h", "127.0.0.1", "-U", "postgres"]}},
                        "volumeMounts": [{"name": "tls", "mountPath": "/tls"}]}],
                    "volumes": [{"name": "tls", "secret": {
                        "secretName": "db-tls", "defaultMode": 0o440}}]}}}})
        self.k("rollout", "status", "deployment/db", "--timeout=90s")

    def client(self, name, script, labels=None):
        """A small shell pod, used as traffic source or connection holder."""
        self.apply({"apiVersion": "v1", "kind": "Pod",
                    "metadata": {"name": name, "labels": labels or {}},
                    "spec": {"terminationGracePeriodSeconds": 1, "restartPolicy": "Never",
                             "containers": [{"name": "client", "image": "postgres:rehearsal",
                                             "imagePullPolicy": "Never",
                                             "command": ["sh", "-c", script]}]}})
        self.k("wait", "--for=condition=Ready", "pod/" + name, "--timeout=60s")

    def reaches(self, pod, url):
        return self.k("exec", pod, "--", "wget", "-q", "-T", "3", "-O", "/dev/null", url,
                      check=False).returncode == 0

    def enforces_policies(self):
        """Compare one canary before and after a policy that denies everything."""
        labels = {"app": "canary"}
        self.apply({"apiVersion": "v1", "kind": "Pod",
                    "metadata": {"name": "canary", "labels": labels},
                    "spec": {"containers": [{"name": "server", "image": "authika-server:one",
                                             "imagePullPolicy": "Never"}]}})
        self.k("wait", "--for=condition=Ready", "pod/canary", "--timeout=60s")
        address = self.get("pod", "canary")["status"]["podIP"]
        url = f"http://{address}:8080/health/live"
        self.client("caller", "sleep 600")
        until(lambda: self.reaches("caller", url), 20, "the canary")
        self.apply({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                    "metadata": {"name": "canary"},
                    "spec": {"podSelector": {"matchLabels": labels}, "policyTypes": ["Ingress"]}})
        for _ in range(5):
            if not self.reaches("caller", url):
                return True
            time.sleep(1)
        return False

    def results(self, name):
        lines = self.k("logs", name).stdout.split()
        return lines.count("ok"), lines.count("fail")


def fetch(url, pause="0.02"):
    return (f"while :; do wget -q -T 3 -O /dev/null {url} && echo ok || echo fail; "
            f"sleep {pause}; done")
