"""Chart rendering, and install, upgrade and rollback on a local kind cluster.

Run `Render` with Helm alone. `Install` needs AUTHIKA_KIND_CONTEXT and the
images named in tests/kube.py. Some kernels cannot enforce network policies.
AUTHIKA_REQUIRE_NETWORK_POLICY=1 turns that skip into a failure.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tests.kube import Lab, fetch, run, until

CHART = ROOT / "deploy/helm/authika"
IMAGE = ("image.repository=authika-server", "image.tag=one")


def flags(values):
    return [part for value in values for part in ("--set", value)]


class Render(unittest.TestCase):
    def render(self, *values, image=IMAGE):
        return subprocess.run(["helm", "template", "authika", CHART, "--kube-version", "1.33.0",
                               *flags([*image, *values])], capture_output=True, text=True)

    def objects(self, *values):
        done = self.render(*values)
        self.assertEqual(done.returncode, 0, done.stderr)
        # Convert without a cluster and without a YAML dependency here.
        result = {}
        for text in done.stdout.split("\n---\n"):
            if "\nkind: " in "\n" + text:
                kind = ("\n" + text).split("\nkind: ")[1].split("\n")[0]
                result[kind] = text
        return result

    def refuse(self, message, *values, image=IMAGE):
        done = self.render(*values, image=image)
        self.assertNotEqual(done.returncode, 0, values)
        self.assertIn(message, done.stderr)

    def test_lint(self):
        run("helm", "lint", "--strict", CHART, "--kube-version", "1.33.0", *flags(IMAGE))

    def test_defaults_harden_the_pod(self):
        found = self.objects("database.existingSecret=db", "database.caConfigMap=ca")
        self.assertEqual(set(found), {"Deployment", "Service", "ServiceAccount",
                                      "PodDisruptionBudget", "NetworkPolicy"})
        pod = found["Deployment"]
        for text in ("runAsNonRoot: true", "readOnlyRootFilesystem: true", "drop: [ALL]",
                     "allowPrivilegeEscalation: false", "type: RuntimeDefault",
                     "automountServiceAccountToken: false", "path: /health/startup",
                     "path: /health/live", "path: /health/ready", "limits:", "requests:",
                     "secretKeyRef: {name: db, key: url}", "maxUnavailable: 0",
                     "terminationGracePeriodSeconds: 20", "SSL_CERT_FILE"):
            self.assertIn(text, pod)

    def test_grace_period_follows_the_drain(self):
        self.assertIn("terminationGracePeriodSeconds: 45",
                      self.objects("server.drainSeconds=30")["Deployment"])

    def test_autoscaler_owns_the_replica_count(self):
        found = self.objects("autoscaling.enabled=true")
        self.assertIn("HorizontalPodAutoscaler", found)
        self.assertNotIn("\n  replicas:", found["Deployment"])
        self.assertIn("\n  replicas: 2", self.objects()["Deployment"])

    def test_digest_wins_over_tag(self):
        digest = "sha256:" + "a" * 64
        self.assertIn("authika-server@" + digest,
                      self.objects("image.digest=" + digest)["Deployment"])

    def test_single_replica_can_be_drained(self):
        # A budget over one replica would only slow a node drain down.
        self.assertNotIn("PodDisruptionBudget", self.objects("replicaCount=1"))

    def test_refuses_unsafe_values(self):
        self.refuse("repository", image=())
        self.refuse("image.tag or image.digest", image=IMAGE[:1])
        self.refuse("tag", "image.tag=latest")
        self.refuse("url", "database.url=postgresql://user:hunter2@db/authika")
        self.refuse("drainSeconds", "server.drainSeconds=61")
        self.refuse("maxInFlight", "server.maxInFlight=0")
        self.refuse("minReplicas exceeds", "autoscaling.enabled=true",
                    "autoscaling.minReplicas=5")
        self.refuse("limits", "resources.limits=null")

    def test_rollout_must_fit_the_connection_budget(self):
        database = "database.existingSecret=db"
        # Four replicas and one surge pod with eleven connections each.
        self.objects(database, "autoscaling.enabled=true", "database.connectionBudget=55")
        self.refuse("connectionBudget", database, "autoscaling.enabled=true",
                    "database.connectionBudget=54")
        self.refuse("connectionBudget", database, "replicaCount=5")


class Install(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = Lab()
        cls.addClassCleanup(cls.lab.close)

    def helm(self, command, *args, values=(), check=True):
        return run("helm", command, "authika", *args, "--kube-context", self.lab.context,
                   "-n", self.lab.namespace, *flags(values), check=check)

    def settled(self, count=2):
        until(lambda: len(self.lab.ready("authika")) == count == len(self.lab.pods("authika")),
              60, f"{count} ready pods")

    def test_lifecycle(self):
        lab = self.lab
        base = ("image.repository=authika-server", "image.pullPolicy=Never",
                "database.existingSecret=db", "database.caConfigMap=db-ca",
                "server.drainSeconds=3", "networkPolicy.ingressFrom[0].podSelector.matchLabels.role=edge")
        self.helm("install", CHART, "--wait", "--timeout", "90s",
                  values=(*base, "image.tag=one"))
        self.settled()
        # Draining pods answer readiness with 503 on purpose, so measure
        # traffic on a path that stands for ordinary requests.
        url = "http://authika/health/live"
        lab.client("edge", fetch(url), {"role": "edge"})
        until(lambda: lab.results("edge")[0] > 20, 30, "traffic")

        with self.subTest("other pods cannot connect"):
            lab.client("stranger", "sleep 600")
            if not lab.enforces_policies():
                if os.environ.get("AUTHIKA_REQUIRE_NETWORK_POLICY"):
                    self.fail("this cluster does not enforce network policies")
                self.skipTest("this cluster does not enforce network policies")
            self.assertFalse(lab.reaches("stranger", url))

        with self.subTest("upgrade and rollback lose no request"):
            before = {p["metadata"]["name"] for p in lab.pods("authika")}
            self.helm("upgrade", CHART, "--wait", "--timeout", "120s",
                      values=(*base, "image.tag=two"))
            self.settled()
            after = {p["metadata"]["name"] for p in lab.pods("authika")}
            self.assertFalse(before & after)
            self.helm("rollback", "1", "--wait", "--timeout", "120s")
            self.settled()
            self.assertEqual({p["spec"]["containers"][0]["image"] for p in lab.pods("authika")},
                             {"authika-server:one"})
            self.assertEqual(lab.results("edge")[1], 0)

        with self.subTest("a broken upgrade keeps serving"):
            failed = self.helm("upgrade", CHART, "--wait", "--timeout", "10s",
                               values=(*base, "image.tag=missing"), check=False)
            self.assertNotEqual(failed.returncode, 0)
            self.assertEqual(len(lab.ready("authika")), 2)
            self.helm("rollback", "1", "--wait", "--timeout", "60s")
            self.settled()
            self.assertEqual(lab.results("edge")[1], 0)

        with self.subTest("concurrent upgrades"):
            command = ["helm", "upgrade", "authika", CHART, "--kube-context", lab.context,
                       "-n", lab.namespace, "--wait", "--timeout", "90s"]
            racers = [subprocess.Popen([str(a) for a in command] + flags((*base, "image.tag=" + tag)),
                                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
                      for tag in ("one", "two")]
            errors = [r.communicate(timeout=120)[1] for r in racers]
            self.assertEqual(sorted(r.returncode for r in racers), [0, 1], errors)
            self.settled()

        with self.subTest("database outage fails readiness without restarts"):
            restarts = lab.restarts("authika")
            lab.k("scale", "deployment/db", "--replicas=0")
            until(lambda: not lab.ready("authika"), 60, "failed readiness")
            lab.k("scale", "deployment/db", "--replicas=1")
            self.settled()
            self.assertEqual(lab.restarts("authika"), restarts)

        with self.subTest("credentials stay in the secret"):
            seen = self.helm("get", "all").stdout
            seen += json.dumps(lab.pods("authika"))
            for pod in lab.pods("authika"):
                seen += lab.k("logs", pod["metadata"]["name"]).stdout
            self.assertNotIn(lab.password, seen)

        with self.subTest("uninstall leaves the database alone"):
            self.helm("uninstall", "--wait")
            self.assertTrue(lab.get("secret", "db"))
            self.assertFalse(lab.get("deployment", "authika"))


if __name__ == "__main__":
    unittest.main()
