import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


INVENTORY = {"Class": "os-pkgs", "Packages": [
    {"Name": name, "Version": "1"} for name in
    ("base-files", "libc6", "libgcc-s1", "gcc-12-base")
]}


class ScanSummary(unittest.TestCase):
    def check_report(self, rows, expected):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            report.write_text(json.dumps({"Results": rows}))
            result = subprocess.run(
                [sys.executable, "tools/scan_summary.py", report],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, expected, result.stderr)
            return result.stdout

    def test_inventory(self):
        self.check_report([INVENTORY], 0)
        self.check_report([{"Class": "os-pkgs"}], 1)
        self.check_report([INVENTORY | {"Packages": INVENTORY["Packages"][1:]}], 1)
        self.check_report([{"Class": "lang-pkgs"}], 1)
        self.check_report([{**INVENTORY, "Vulnerabilities": {}}], 1)

    def test_findings_block_and_escape(self):
        items = [
            {"Severity": "CRITICAL", "PkgName": "demo", "VulnerabilityID": "CVE-TEST"},
            {"Severity": "HIGH", "PkgName": "a|b\n::warning::", "FixedVersion": "1:2.3"},
        ]
        output = self.check_report([{**INVENTORY, "Vulnerabilities": items}], 1)
        for value in ("1 critical and 1 high", "1 of 2", "CVE-TEST", "1:2.3", "demo"):
            self.assertIn(value, output)
        self.assertNotIn("warning", output)

    def test_limit_does_not_hide_total(self):
        items = [{"Severity": "HIGH", "PkgName": "demo"}] * 101
        output = self.check_report([{**INVENTORY, "Vulnerabilities": items}], 1)
        self.assertIn("101 high", output)
        self.assertEqual(output.count("`demo`"), 100)


if __name__ == "__main__":
    unittest.main()
