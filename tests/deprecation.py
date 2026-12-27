"""Exercise the schedule published in the API deprecation guide."""
import hashlib
import json
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
GUIDE = (ROOT / "docs/api-deprecation.md").read_text(encoding="utf-8")
PREFIX = "python3 tools/release/deprecation.py "
EXAMPLE, = [line[len(PREFIX):].split() for line in GUIDE.splitlines()
            if line.startswith(PREFIX)]


class Schedule(unittest.TestCase):
    def run_check(self, args):
        return subprocess.run(
            [sys.executable, "tools/release/deprecation.py", *args],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )

    def test_published_boundary(self):
        self.assertEqual(EXAMPLE, ["1.4.0", "2028-01-01", "2028-01-02",
                                   "2.0.0", "2028-06-30"])
        self.assertEqual(self.run_check(EXAMPLE).returncode, 0)

    def test_short_window_and_recovery(self):
        for index, value in [(1, "2028-01-03"), (2, "2028-01-03"), (4, "2028-06-29")]:
            with self.subTest(index=index):
                args = EXAMPLE.copy()
                args[index] = value
                result = self.run_check(args)
                self.assertEqual(result.returncode, 2)
                self.assertIn("180 days", result.stderr)
                args[4] = "2028-07-01"
                self.assertEqual(self.run_check(args).returncode, 0)

    def test_invalid_or_incompatible_inputs(self):
        for index, value in [(0, "0.9.0"), (0, "10.0.0"), (3, "1.5.0"),
                             (3, "2.0.1"), (3, "2.1.0"), (3, "2.0.0-rc"),
                             (3, "02.0.0"), (1, "2028-02-31"), (2, "20280101"),
                             (4, "synthetic-private-value")]:
            with self.subTest(index=index, value=value):
                args = EXAMPLE.copy()
                args[index] = value
                result = self.run_check(args)
                self.assertEqual(result.returncode, 2)
                self.assertNotIn("synthetic-private-value", result.stderr)


class Transition(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.old = Path(tmp.name) / "old"
        self.new = Path(tmp.name) / "new"
        self.notices = Path(tmp.name) / "notices.json"
        self.line = dict(line="1", released="2027-01-01", lts=False,
                         announced="2027-05-01", end_of_support="2029-01-01")
        for root in (self.old, self.new):
            (root / "api/demo").mkdir(parents=True)
            (root / "docs").mkdir()
            (root / "docs/support-lines.json").write_text(json.dumps([self.line]))
            self.publish(root, "1.4.0", {"/old": {"get": {"responses": {}}}})
        previous = json.loads((self.old / "api/versions.json").read_text())
        candidate = self.publish(self.new, "2.0.0", {})
        self.notice = dict(previous=previous["demo/1.4.0"], candidate=candidate,
                           deprecated="1.4.0", reference="2028-01-01", notes="2028-01-02",
                           replacement="2028-01-02", removal="2028-06-30",
                           changes=["GET /old: removed"],
                           evidence={key: "sha256:" + "a" * 64 for key in
                                     ("reference", "notes", "migration", "realm_checks", "rollback")})

    def publish(self, root, version, paths):
        lock = root / "api/versions.json"
        inventory = json.loads(lock.read_text()) if lock.exists() else {}
        spec = json.dumps(dict(info=dict(version=version), servers=[], paths=paths)).encode()
        (root / "api/demo" / (version + ".json")).write_bytes(spec)
        digest = hashlib.sha256(spec).hexdigest()
        inventory["demo/" + version] = digest
        lock.write_text(json.dumps(inventory))
        return digest

    def verify(self, notices, expected):
        self.notices.write_text(json.dumps(notices))
        result = subprocess.run([sys.executable, "-B", "-m", "tools.release.transitions",
                                 self.old, self.new, self.notices], cwd=ROOT, capture_output=True)
        self.assertEqual(result.returncode, expected, result.stderr)
        if expected:
            self.assertEqual(result.stderr, b"API transition evidence incomplete or incompatible.\n")

    def test_notice_and_evidence(self):
        self.verify({}, 1)
        for change in (dict(notes="2028-01-03"), dict(changes=[]), dict(previous="private"),
                       dict(evidence={}), dict(candidate="stale"), dict(deprecated="1.2.0")):
            self.verify({"demo/2.0.0": self.notice | change}, 1)
        self.verify({"demo/2.0.0": self.notice}, 0)

    def test_history_cannot_be_rewritten(self):
        table = self.new / "docs/support-lines.json"
        for rows in ([], [self.line | dict(end_of_support="2028-12-01")]):
            table.write_text(json.dumps(rows))
            self.verify({"demo/2.0.0": self.notice}, 1)
        table.write_text(json.dumps([self.line]))
        self.publish(self.new, "1.4.0", {})
        self.verify({}, 1)


if __name__ == "__main__":
    unittest.main()
