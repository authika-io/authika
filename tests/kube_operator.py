"""The operator on a local kind cluster: drift, conflicts, failures, deletion.

Needs AUTHIKA_KIND_CONTEXT, the images named in tests/kube.py and
authika-operator:rehearsal.
"""
import json
from pathlib import Path
import subprocess
import sys
import time
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tests.kube import Lab, until

OPERATOR = ROOT / "deploy/operator"
CHILDREN = ("deployment", "service", "serviceaccount", "networkpolicy", "poddisruptionbudget")
DATABASE = {"urlSecret": {"name": "db", "key": "url"},
            "caConfigMap": {"name": "db-ca", "key": "ca.pem"}}


def server(name, **spec):
    return {"apiVersion": "authika.io/v1alpha1", "kind": "AuthikaServer",
            "metadata": {"name": name}, "spec": {"image": "authika-server:one", **spec}}


class Schema(unittest.TestCase):
    def test_committed_schema_matches_the_code(self):
        built = subprocess.run([OPERATOR / "target/debug/authika-operator", "crd"],
                               capture_output=True, text=True, check=True)
        self.assertEqual(built.stdout, (OPERATOR / "crd.json").read_text())


class Operator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = lab = Lab()
        # A guarded object would otherwise keep the namespace forever.
        cls.addClassCleanup(cls.release)
        lab.kubectl("apply", "-f", OPERATOR / "crd.json")
        lab.kubectl("wait", "--for=condition=Established", "crd/authikaservers.authika.io",
                    "--timeout=30s")
        lab.k("apply", "-f", OPERATOR / "install.yaml")
        lab.k("rollout", "status", "deployment/authika-operator", "--timeout=60s")

    @classmethod
    def release(cls):
        cls.lab.k("scale", "deployment/authika-operator", "--replicas=0", check=False)
        for item in cls.lab.get("authikaservers"):
            cls.lab.k("patch", "authikaserver", item["metadata"]["name"], "--type=merge",
                      "-p", '{"metadata":{"finalizers":null}}', check=False)
        cls.lab.close()

    def condition(self, name, kind="Ready"):
        found = self.lab.get("authikaserver", name).get("status", {}).get("conditions", [])
        return next((c for c in found if c["type"] == kind), {})

    def reason(self, name, reason, seconds=60):
        until(lambda: self.condition(name).get("reason") == reason, seconds,
              f"{name} to report {reason}")

    def versions(self, name):
        return {kind: self.lab.get(kind, name)["metadata"]["resourceVersion"]
                for kind in (*CHILDREN, "authikaserver")}

    def test_refuses_invalid_objects(self):
        for text, spec in (
                ("explicit tag", {"image": "authika-server:latest"}),
                ("explicit tag", {"image": "authika-server"}),
                ("spec.replicas", {"replicas": 0}),
                ("connectionBudget", {"replicas": 5, "database": DATABASE}),
                ("spec.drainSeconds", {"drainSeconds": 61})):
            with self.subTest(spec=spec), self.assertRaisesRegex(RuntimeError, text):
                self.lab.apply(server("invalid", **spec))

    def test_repairs_drift_and_then_stays_quiet(self):
        lab = self.lab
        lab.apply(server("drift", database=DATABASE))
        self.reason("drift", "Available")
        before = self.versions("drift")
        # Restart the operator, so it reconciles everything again.
        lab.k("delete", "pod", "-l", "app.kubernetes.io/name=authika-operator")
        lab.k("rollout", "status", "deployment/authika-operator", "--timeout=60s")
        time.sleep(5)
        self.assertEqual(self.versions("drift"), before)

        container = "/spec/template/spec/containers/0"
        lab.k("patch", "deployment", "drift", "--type=json", "-p", json.dumps([
            {"op": "replace", "path": "/spec/replicas", "value": 1},
            {"op": "replace", "path": container + "/image", "value": "authika-server:two"},
            {"op": "replace", "path": container + "/securityContext/readOnlyRootFilesystem",
             "value": False}]))
        lab.k("delete", "service,networkpolicy", "drift")

        def repaired():
            found = lab.get("deployment", "drift")["spec"]
            pod = found["template"]["spec"]["containers"][0]
            return (found["replicas"] == 2 and pod["image"] == "authika-server:one"
                    and pod["securityContext"]["readOnlyRootFilesystem"]
                    and lab.get("service", "drift") and lab.get("networkpolicy", "drift"))
        until(repaired, 20, "repaired drift")
        self.reason("drift", "Available")

    def test_changes_roll_out_and_failures_recover(self):
        lab = self.lab
        lab.apply(server("change", image="authika-server:missing", replicas=1))
        self.reason("change", "Progressing")
        lab.apply(server("change", image="authika-server:two", replicas=2))
        self.reason("change", "Available")
        self.assertEqual({p["spec"]["containers"][0]["image"] for p in lab.ready("change")},
                         {"authika-server:two"})

    def test_never_adopts_foreign_objects(self):
        lab = self.lab
        lab.apply({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "taken"},
                   "spec": {"selector": {"app": "other"}, "ports": [{"port": 81}]}})
        before = lab.get("service", "taken")
        lab.apply(server("taken", replicas=1))
        self.reason("taken", "ForeignObject")
        self.assertIn("Service taken", self.condition("taken")["message"])
        self.assertEqual(lab.get("service", "taken"), before)
        self.assertFalse(lab.get("deployment", "taken"))
        # Removing the obstacle is enough to recover.
        lab.k("delete", "service", "taken")
        self.reason("taken", "Available")

    def test_deletion_needs_confirmation(self):
        lab = self.lab
        lab.apply(server("guard", replicas=1))
        self.reason("guard", "Available")
        uid = lab.get("authikaserver", "guard")["metadata"]["uid"]
        lab.k("delete", "authikaserver", "guard", "--wait=false")
        until(lambda: self.condition("guard", "DeletionBlocked").get("status") == "True",
              20, "a blocked deletion")
        lab.k("annotate", "authikaserver", "guard", "authika.io/confirm-deletion=yes")
        # Still protected, and still repaired.
        lab.k("delete", "service", "guard")
        until(lambda: lab.get("service", "guard"), 20, "the service")
        self.assertEqual(len(lab.ready("guard")), 1)
        lab.k("annotate", "--overwrite", "authikaserver", "guard",
              "authika.io/confirm-deletion=" + uid)
        until(lambda: not lab.get("authikaserver", "guard"), 20, "deletion")
        until(lambda: not any(lab.get(kind, "guard") for kind in CHILDREN), 60,
              "removed children")

    def test_permissions_exclude_secrets_and_other_namespaces(self):
        lab = self.lab
        account = f"system:serviceaccount:{lab.namespace}:authika-operator"

        def can(verb, kind, namespace):
            return lab.kubectl("auth", "can-i", verb, kind, "-n", namespace, "--as", account,
                               check=False).stdout.strip() == "yes"
        self.assertTrue(can("patch", "deployments.apps", lab.namespace))
        for verb in ("get", "list", "watch"):
            self.assertFalse(can(verb, "secrets", lab.namespace))
        self.assertFalse(can("delete", "deployments.apps", lab.namespace))
        self.assertFalse(can("get", "authikaservers.authika.io", "default"))
        logs = lab.k("logs", "deployment/authika-operator").stdout
        self.assertNotIn(lab.password, logs)


if __name__ == "__main__":
    unittest.main()
