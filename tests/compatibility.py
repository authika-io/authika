"""Black-box checks with synthetic flow projections."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


TOOL = Path(__file__).resolve().parents[1] / "tools/migration/compatibility.py"


class Compatibility(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        common = dict(version=1, snapshot=3, realm="east", flow="browser")
        self.source = dict(common, executions=[
            dict(authenticator="auth-username-password-form", requirement="REQUIRED"),
            dict(authenticator="auth-otp-form", requirement="REQUIRED"),
        ])
        self.target = dict(common, required=["identify", "password", "mfa:otp"])

    def check_report(self, code, raw=None, realm="east"):
        src, dst = self.root / "source", self.root / "target"
        src.write_text(json.dumps(self.source) if raw is None else raw)
        dst.write_text(json.dumps(self.target))
        before = {p: p.read_bytes() for p in self.root.iterdir()}
        result = subprocess.run([sys.executable, "-B", TOOL, realm, src, dst],
                                text=True, capture_output=True, timeout=5)
        self.assertEqual(result.stderr, "")
        self.assertEqual(result.returncode, code)
        self.assertEqual(before, {p: p.read_bytes() for p in self.root.iterdir()})
        for marker in ("PRIVATE", "east", "browser", str(self.root)):
            self.assertNotIn(marker, result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "blocked" if code else "review_required")
        return report

    def test_repeatable_review(self):
        self.assertEqual(self.check_report(0), self.check_report(0))
        self.source["executions"].pop()
        self.target["required"].pop()
        self.check_report(0)

    def test_no_downgrade(self):
        for steps in (["identify", "password"], ["identify", "password", "mfa"],
                      ["identify", "mfa:otp", "password"], ["PRIVATE"]):
            self.target["required"] = steps
            self.check_report(1)

    def test_unsupported_steps_are_located(self):
        self.source["executions"][0]["requirement"] = "ALTERNATIVE"
        self.source["executions"][1]["authenticator"] = "PRIVATE"
        self.source["executions"].append({"flowAlias": "PRIVATE"})
        report = self.check_report(1)
        self.assertEqual([e["execution"] for e in report["errors"]], [1, 2, 3])

    def test_primary_required_and_no_duplicates(self):
        self.source["executions"].pop(0)
        self.target["required"] = ["mfa:otp"]
        self.check_report(1)
        self.source["executions"] *= 2
        self.target["required"] *= 2
        self.check_report(1)

    def test_scope_and_snapshot(self):
        self.check_report(2, realm="west")
        for key, value in (("snapshot", 4), ("realm", "west"), ("flow", "PRIVATE"),
                           ("version", True), ("required", ["x"] * 65)):
            original = self.target[key]
            self.target[key] = value
            self.check_report(2)
            self.target[key] = original

    def test_invalid_or_unavailable(self):
        for raw in ('{"version":1,' + json.dumps(self.source)[1:], "{PRIVATE", " " * 1048577):
            self.check_report(2, raw)
        result = subprocess.run([sys.executable, "-B", TOOL, "east", "PRIVATE", "PRIVATE"],
                                cwd=self.root, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(b"PRIVATE", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
