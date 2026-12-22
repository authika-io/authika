"""Synthetic cross-scope and redaction checks for the offline role planner."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from uuid import UUID


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True
from tools.migration.roles import plan


class RolePlan(unittest.TestCase):
    def setUp(self):
        common = dict(version=1, snapshot=3, realm="east", realmId="r1")
        role = dict(id="PRIVATE", name="reader", composite=False)
        self.source = dict(common, roles=[
            dict(role, clientRole=False, containerId="r1"),
            dict(role, clientRole=True, containerId="app"),
        ])
        self.target = dict(common, targetRealm=str(UUID(int=1)), clients=[
            dict(source="app", target=str(UUID(int=2))),
            dict(source="other", target=str(UUID(int=4))),
        ], allowed=[dict(client=c, id="PRIVATE", name="reader", target=str(UUID(int=3)))
                    for c in (None, "app")])

    def test_scoped_plan_and_repeat(self):
        result = plan("east", self.source, self.target)
        self.assertEqual(result, plan("east", self.source, self.target))
        realm, client = result
        self.assertEqual((realm.source_client, realm.target_client), (None, None))
        self.assertEqual((client.source_client, client.target_client), ("app", UUID(int=2)))
        self.assertEqual(realm.target_role, client.target_role)
        self.assertEqual(client.target_realm, UUID(int=1))
        self.assertNotIn("PRIVATE", repr(result))

    def test_reject_escalation_or_invalid_shape(self):
        for patch in (dict(clientRole=False), dict(containerId="unknown"),
                      dict(containerId="other"), dict(name="admin"), dict(id="admin"),
                      dict(composite=True), dict(members=["actor"]), dict(clientRole=1),
                      dict(composite=0), dict(containerId=[]), dict(name=None)):
            source = deepcopy(self.source)
            source["roles"][1].update(patch)
            with self.assertRaises(ValueError):
                plan("east", source, self.target)
        self.source["roles"].append(self.source["roles"][1])
        with self.assertRaises(ValueError):
            plan("east", self.source, self.target)

    def test_trusted_input_checks(self):
        for patch in (dict(realm="west"), dict(realmId="other"), dict(snapshot=4),
                      dict(snapshot=True), dict(targetRealm=str(UUID(int=0))), dict(clients=[]),
                      dict(allowed=[]), dict(allowed=self.target["allowed"] * 2)):
            with self.assertRaises(ValueError):
                plan("east", self.source, self.target | patch)
        for patch in (dict(id="r2", name="reader"), dict(id="r2", name="admin"),
                      dict(target="bad"), dict(client="missing")):
            target = deepcopy(self.target)
            target["allowed"].append(target["allowed"][1] | patch)
            with self.assertRaises(ValueError):
                plan("east", self.source, target)
        self.target["clients"][1]["target"] = self.target["clients"][0]["target"]
        with self.assertRaises(ValueError):
            plan("east", self.source, self.target)

    def test_command_is_read_only_and_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, target = Path(tmp) / "PRIVATE", Path(tmp) / "target"
            source.write_text(json.dumps(self.source))
            target.write_text(json.dumps(self.target))

            def check(realm, expected):
                before = {p: p.read_bytes() for p in Path(tmp).iterdir()}
                result = subprocess.run([sys.executable, "-B", "-m", "tools.migration.roles",
                                         realm, source, target], cwd=ROOT, timeout=10,
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, int(expected["status"] == "blocked"))
                self.assertEqual(result.stderr, "")
                self.assertEqual(json.loads(result.stdout), expected)
                self.assertEqual(before, {p: p.read_bytes() for p in Path(tmp).iterdir()})

            check("east", dict(status="review_required", realm_roles=1, client_roles=1))
            blocked = dict(status="blocked")
            check("west", blocked)
            target.unlink()
            check("east", blocked)
            target.write_text('{"PRIVATE": 1, "PRIVATE": 2}')
            check("east", blocked)


if __name__ == "__main__":
    unittest.main()
