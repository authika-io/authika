from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.migration.engine import dry_run

FIXTURES = Path("tests/fixtures/migration")


class Engine(unittest.TestCase):
    def setUp(self):
        self.src, self.dst = (json.loads((FIXTURES / f"bundle-{part}.json").read_bytes())
                              for part in ("source", "target"))

    def test_replay(self):
        with ThreadPoolExecutor(2) as pool:
            jobs = [pool.submit(dry_run, "east", self.src, self.dst) for _ in range(2)]
            first, second = [job.result() for job in jobs]
        self.assertEqual(first, second)
        self.assertEqual(first["counts"], dict(realms=1, disabled_users=1, groups=1,
                                                memberships=1, fields=1, clients=1,
                                                roles=2, disabled_providers=1))
        self.src["attributes"][0]["attributes"]["department"] = ["Changed"]
        self.assertNotEqual(first["plan_id"], dry_run("east", self.src, self.dst)["plan_id"])

    def test_broken_links(self):
        with self.assertRaises(ValueError):
            dry_run("west", self.src, self.dst)
        for key, path, value in [
            ("groups", (0, "members", 0, "id"), "unknown"),
            ("attributes", (0, "id"), "unknown"),
            ("roles", (0, "containerId"), "foreign"),
            ("clients", (0, "roles"), []),
            ("settings", ("enabled",), False),
        ]:
            changed = deepcopy(self.src)
            row = changed[key]
            for part in path[:-1]:
                row = row[part]
            row[path[-1]] = value
            with self.assertRaises(ValueError):
                dry_run("east", changed, self.dst)
        for delta in [dict(snapshot=8), dict(realmId="foreign"), dict(version=True)]:
            with self.assertRaises(ValueError):
                dry_run("east", self.src, self.dst | delta)

    def test_recover_only_matching_checkpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst, checkpoint = Path(tmp) / "target", Path(tmp) / "previous"
            args = [sys.executable, "-B", "-m", "tools.migration.engine", "east",
                    FIXTURES / "bundle-source.json", dst, checkpoint]
            dst.write_text(json.dumps(self.dst))
            report = dry_run("east", self.src, self.dst)
            checkpoint.write_text(json.dumps(report))
            self.assertEqual(json.loads(subprocess.check_output(args)), report)
            dst.write_text(json.dumps(self.dst | {"passwordMinimum": 20}))
            self.assertEqual(subprocess.run(args, capture_output=True).returncode, 1)
            dst.write_text(json.dumps(self.dst))
            report["counts"]["roles"] = 0
            checkpoint.write_text(json.dumps(report))
            self.assertEqual(subprocess.run(args, capture_output=True).returncode, 1)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp) / "source", Path(tmp) / "target"
            args = [sys.executable, "-B", "-m", "tools.migration.engine", "east", src, dst]
            src.write_text(json.dumps(self.src))
            for invalid in [None, "private", '{"version":1,"version":1}']:
                if invalid:
                    dst.write_text(invalid)
                result = subprocess.run(args, capture_output=True)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (1, b"", b'{"status":"blocked"}\n'))
            dst.write_text(json.dumps(self.dst))
            before = [f.read_bytes() for f in (src, dst)]
            output = subprocess.check_output(args)
            self.assertNotIn(b"Aster", output)
            self.assertEqual(json.loads(output), dry_run("east", self.src, self.dst))
            self.assertEqual(before, [f.read_bytes() for f in (src, dst)])


if __name__ == "__main__":
    unittest.main()
