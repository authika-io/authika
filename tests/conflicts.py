"""Synthetic, independent projected inventories."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "tools/migration/conflicts.py"


class ConflictTests(unittest.TestCase):
    def setUp(self):
        self.row = dict(realm="east", kind="user", id="secret-id", value="SecretLogin")
        self.source = dict(version=1, snapshot=3, rows=[self.row])
        self.target = dict(version=1, snapshot=3, clients=[],
                           observed=[dict(self.row, id="dest", value="secretlogin")])
        self.choice = dict(realm="east", kind="user", id="secret-id", action="map", target="dest")
        self.decisions = dict(version=1, snapshot=3, choices=[self.choice])

    def check(self, code, missing=False):
        with tempfile.TemporaryDirectory() as folder:
            files = [Path(folder) / name for name in ("source", "target", "secret-plan")]
            for path, obj in zip(files, (self.source, self.target, self.decisions)):
                path.write_text(json.dumps(obj))
            before = [p.read_bytes() for p in files]
            if missing:
                files[-1].unlink()
            result = subprocess.run([sys.executable, SCRIPT, *files], capture_output=True, text=True)
            self.assertEqual(result.stderr, "")
            self.assertNotIn("secret", result.stdout.lower())
            self.assertEqual(result.returncode, code, result.stdout)
            if not missing:
                self.assertEqual(before, [p.read_bytes() for p in files])
            return json.loads(result.stdout)

    def test_map_repeat_and_isolation(self):
        self.source["rows"].append(dict(self.row, realm="west"))
        first = self.check(0)
        self.assertEqual(first, self.check(0))
        self.assertEqual(first["counts"]["map"], 1)
        self.assertEqual(first["counts"]["create"], 1)

    def test_no_default_overwrite(self):
        self.decisions["choices"] = []
        self.assertEqual(self.check(1)["counts"]["unresolved"], 1)
        del self.choice["target"]
        self.decisions["choices"] = [self.choice]
        for action, code in (("skip", 0), ("reject", 1), ("overwrite", 2)):
            self.choice["action"] = action
            self.check(code)

    def test_forbidden_map(self):
        self.choice["realm"] = "west"
        self.check(2)
        self.choice["realm"] = "east"
        self.target["observed"].append(dict(self.row, value="other"))
        self.check(2)
        self.target["observed"].pop(0)
        self.choice["target"] = self.row["id"]
        self.check(2)

    def test_bad_inputs(self):
        self.check(2, missing=True)
        self.decisions["snapshot"] = 2
        self.check(2)
        self.decisions["snapshot"] = 3
        self.decisions["choices"] *= 2
        self.check(2)
        self.decisions["choices"] = [None]
        self.check(2)
        self.decisions["choices"] = [self.choice]
        self.target["observed"] = []
        self.check(2)
        del self.target["observed"]
        self.check(2)

    def test_clients_and_roles(self):
        client = dict(realm="east", kind="client", id="app", value="https://app.test/cb")
        role = dict(realm="east", kind="role", id="reader", value="app")
        self.source["rows"] = [role, client]
        self.target["observed"] = [client]
        self.target["clients"] = [client]
        choice = dict(realm="east", kind="client", id="app", action="skip")
        self.decisions["choices"] = [choice]
        self.check(2)
        choice.update(action="map", target="app")
        self.check(0)
        self.target["clients"] = []
        self.check(2)


if __name__ == "__main__":
    unittest.main()
