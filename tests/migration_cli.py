"""Black-box checks for the offline migration command."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import sqlite3
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class MigrationCLI(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        fixtures = Path("tests/fixtures/migration")
        self.source = base / "private-source"
        self.source.write_bytes((fixtures / "keycloak-east.json").read_bytes())
        self.target = base / "private-target"
        self.target.write_bytes((fixtures / "target-east.json").read_bytes())
        self.ledger = base / "counts.db"
        self.inputs = ["east", self.source, self.target, "--snapshot", "7"]
        self.job = [*self.inputs, "--ledger", self.ledger]

    def call(self, *args, status=0):
        result = subprocess.run([sys.executable, "-B", "-m", "tools.migration.cli", *args],
                                text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, status, result.stderr)
        if status:
            self.assertEqual(result.stdout, "")
            self.assertIn(result.stderr, ('{"error":"preview refused"}\n',
                                           "Invalid arguments. Use --help for usage.\n"))
        else:
            self.assertEqual(result.stderr, "")
            return json.loads(result.stdout)

    def test_replay_and_recovery(self):
        self.assertEqual(self.call("discover", "east", self.source), {"records": 2})
        plan = self.call("dry-run", *self.inputs)
        self.assertFalse(self.ledger.exists())
        self.call("start", *self.job, "--approve", plan["plan_id"])
        with closing(sqlite3.connect(self.ledger)) as db:
            events = db.execute("SELECT cursor, action, outcome FROM events").fetchall()
            self.assertEqual(events, [(0, "start", "confirmed")])
        self.assertEqual(self.ledger.stat().st_mode & 0o077, 0)
        self.call("start", *self.job, "--approve", plan["plan_id"], status=1)
        with ThreadPoolExecutor(2) as pool:
            calls = [pool.submit(self.call, "resume", *self.job, "--expected", "0",
                                 "--batch-size", "1") for _ in range(2)]
            for call in calls:
                self.assertEqual(call.result(), {"committed": 1, "total": 2})
        self.call("resume", *self.job, "--expected", "2", status=1)
        original = self.target.read_bytes()
        self.target.write_bytes(b"private-invalid")
        self.call("resume", *self.job, "--expected", "1", status=1)
        self.target.write_bytes(original)
        self.assertEqual(self.call("resume", *self.job, "--expected", "1")["committed"], 2)

    def test_repeatable_read_only_plan(self):
        before = {p: (p.read_bytes(), p.stat().st_mtime_ns)
                  for p in (self.source, self.target)}
        with ThreadPoolExecutor(2) as pool:
            calls = [pool.submit(self.call, "dry-run", *self.inputs) for _ in range(2)]
            first, second = [call.result() for call in calls]
        self.assertEqual(first, second)
        digest = first.pop("plan_id")
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        self.assertEqual(first, {"operation": "count-v1", "snapshot": 7, "records": 2,
                                 "by_kind": {"client": 1, "user": 1}})
        self.assertEqual(set(self.source.parent.iterdir()), set(before))
        for path, state in before.items():
            self.assertEqual((path.read_bytes(), path.stat().st_mtime_ns), state)

        export = json.loads(self.source.read_bytes())
        self.source.write_text(json.dumps(export, sort_keys=True))
        self.assertEqual(self.call("dry-run", *self.inputs)["plan_id"], digest)
        target = json.loads(self.target.read_bytes())
        target["snapshot"] = 8
        self.target.write_text(json.dumps(target))
        self.call("dry-run", *self.inputs, status=1)
        updated = [*self.inputs[:-1], "8"]
        self.assertNotEqual(self.call("dry-run", *updated)["plan_id"], digest)
        self.call("start", *updated, "--ledger", self.ledger, "--approve", digest, status=1)
        self.assertFalse(self.ledger.exists())
        self.target.unlink()
        self.call("dry-run", *updated, status=1)

    def test_plan_and_scope(self):
        self.call("discover", "west", self.source, status=1)
        self.call("dry-run", "west", *self.inputs[1:], status=1)
        self.call("start", *self.job, status=2)
        self.call("resume", *self.job, "--expected", "0", status=1)
        self.call("start", *self.job, "--approve", "private-invalid", status=1)
        digest = self.call("dry-run", *self.inputs)["plan_id"]
        # A renamed client can project to identical rows. Approval must still expire.
        self.source.write_text(self.source.read_text().replace('"portal"', '"different"'))
        self.call("start", *self.job, "--approve", digest, status=1)
        self.assertFalse(self.ledger.exists())
        self.call("dry-run", *self.inputs[:-1], "8", status=1)
        self.source.write_bytes(b"private-invalid")
        self.call("discover", "east", self.source, status=1)


if __name__ == "__main__":
    unittest.main()
