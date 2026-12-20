"""Black-box checks for the offline migration command."""
from concurrent.futures import ThreadPoolExecutor
import json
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
