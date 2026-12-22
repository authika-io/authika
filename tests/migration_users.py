"""Read-only, synthetic user mapping checks."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/migration"
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
from tools.migration.preview import UnsupportedExport
from tools.migration.users import plan


class Users(unittest.TestCase):
    def setUp(self):
        self.export = json.loads((FIXTURES / "keycloak-east.json").read_bytes())
        self.first = dict(realm="east", source="u1", target="new1")
        self.second = dict(realm="east", source="u2", target="new2")
        self.existing = dict(realm="east", source=None, target="existing", username="Existing")
        self.target = dict(version=1, realm="east", snapshot=7, users=[self.first],
                           observed=[self.existing])

    def test_scoped_replay_and_reference(self):
        self.export["users"].insert(0, dict(id="u2", username="Birch", enabled=True))
        self.target["users"].append(self.second)
        before = json.dumps([self.export, self.target])
        with ThreadPoolExecutor(2) as pool:
            jobs = [pool.submit(plan, "east", 7, self.export, self.target) for _ in range(2)]
            first, replay = [job.result() for job in jobs]
        self.assertEqual(first, replay)
        self.assertEqual(json.dumps([self.export, self.target]), before)
        self.assertEqual([u.reference() for u in first], self.target["users"])
        self.assertEqual([u.username for u in first], ["Aster", "Birch"])
        self.assertTrue(all(u.snapshot == 7 and not u.enabled for u in first))
        self.assertNotIn("Aster", repr(first))

    def test_duplicate_source_or_username(self):
        self.target["users"].append(self.second)
        for key, name in (("u1", "Birch"), ("u2", "ASTER"), ("u2", "existing")):
            extra = dict(id=key, username=name, enabled=True)
            export = self.export | {"users": self.export["users"] + [extra]}
            with self.assertRaises(ValueError):
                plan("east", 7, export, self.target)

    def test_existing_collision_and_wrong_scope(self):
        for changes in (dict(snapshot=8), dict(snapshot=True), dict(realm="west"),
                        dict(users=[]), dict(users=[self.first, self.second]),
                        dict(users=[self.first, self.first]),
                        dict(users=[self.first | {"realm": "west"}]),
                        dict(observed=[self.existing | {"realm": "west"}]),
                        dict(observed=[self.existing | {"source": "u1"}]),
                        dict(observed=[self.existing | {"target": "new1"}]),
                        dict(observed=[self.existing | {"username": "aster"}])):
            with self.assertRaises(ValueError):
                plan("east", 7, self.export, self.target | changes)

    def test_unsupported_user_fields(self):
        for changes in (dict(credentials=[]), dict(enabled=False), dict(password="private"),
                        dict(federatedIdentities=[])):
            export = self.export | {"users": [self.export["users"][0] | changes]}
            with self.assertRaises(UnsupportedExport):
                plan("east", 7, export, self.target)

    def test_cli_redaction_and_outage(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "private-target.json"
            target.write_text(json.dumps(self.target))

            def run(scope="east", rev="7", fixture="east"):
                source = FIXTURES / f"keycloak-{fixture}.json"
                return subprocess.run([sys.executable, "-B", "-m", "tools.migration.users",
                                       scope, rev, source, target], cwd=ROOT, timeout=10,
                                      text=True, capture_output=True)

            result = run()
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stderr, "")
            self.assertEqual(json.loads(result.stdout), {"disabled": 1, "status": "review_required"})
            invalid = [run("west"), run(rev="07"), run(fixture="credential"),
                       run(fixture="duplicate"), run(fixture="west")]
            target.write_text('{"realm":"east","realm":"private"}')
            invalid.append(run())
            target.unlink()
            invalid.append(run())
            for result in invalid:
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr, '{"status":"blocked"}\n')


if __name__ == "__main__":
    unittest.main()
