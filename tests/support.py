"""Exercise the support table rules with synthetic release lines."""
from datetime import date, timedelta
from pathlib import Path
import json
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.release.support import load, supported

LINES = [
    dict(line="1", released="2030-01-01", lts=True, end_of_support="2032-12-31", announced="2032-07-04"),
    dict(line="2", released="2031-01-01", lts=False, end_of_support="2032-01-01", announced="2031-06-01"),
]


class Support(unittest.TestCase):
    def test_boundaries(self):
        for version, when, expected in [
            ("1.0.0", "2029-12-31", False), ("1.0.0", "2030-01-01", True), ("1.9.3", "2032-12-31", True),
            ("1.9.3", "2033-01-01", False), ("2.0.0", "2032-01-01", True), ("2.0.0", "2032-01-02", False),
            ("3.0.0", "2031-06-01", False),
        ]:
            with self.subTest(version=version, when=when):
                self.assertIs(supported(LINES, version, date.fromisoformat(when)), expected)
        # Pre-alpha has no supported line at all.
        self.assertFalse(supported([], "1.0.0", date(2030, 1, 1)))

    def test_invalid_rows_block_every_answer(self):
        for change in [dict(end_of_support="2032-12-30"), dict(announced="2032-07-05"), dict(line="0"),
                       dict(line="2"), dict(line="1.0"), dict(lts="yes"), dict(released="20300101"),
                       dict(note="extra")]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                load([LINES[0] | change, LINES[1]])

    def test_calendar_years_and_leap_days(self):
        for start, last in [("2032-01-01", "2032-12-31"), ("2032-02-29", "2033-02-28")]:
            row = LINES[1] | dict(released=start, announced=start, end_of_support=last)
            load([row])
            with self.assertRaises(ValueError):
                load([row | dict(end_of_support=(date.fromisoformat(last) - timedelta(days=1)).isoformat())])

    def test_duplicate_fields_and_private_input(self):
        with tempfile.TemporaryDirectory() as directory:
            table = Path(directory) / "lines.json"
            for data in [json.dumps([LINES[0]]).replace('"lts": true', '"lts": false, "lts": true'),
                         json.dumps([LINES[0] | dict(released="private-value")])]:
                table.write_text(data)
                result = subprocess.run([sys.executable, "-B", "tools/release/support.py", str(table),
                                         "1.0.0", "2031-01-01"], cwd=ROOT, capture_output=True)
                self.assertEqual(result.returncode, 2)
                self.assertNotIn(b"private-value", result.stderr)

    def test_command(self):
        published = ROOT / "docs/support-lines.json"
        with tempfile.TemporaryDirectory() as directory:
            table = Path(directory) / "lines.json"
            table.write_text(json.dumps(LINES))
            for args, code in [((table, "1.0.0", "2031-01-01"), 0), ((table, "2.0.0", "2033-01-01"), 1),
                               ((published, "1.0.0", "2031-01-01"), 1), ((table, "0.1.0", "2031-01-01"), 2),
                               ((table, "1.0.0", "today"), 2), ((Path(directory) / "none", "1.0.0", "2031-01-01"), 2)]:
                result = subprocess.run([sys.executable, "-B", "tools/release/support.py", *map(str, args)],
                                        cwd=ROOT, capture_output=True, check=False)
                self.assertEqual(result.returncode, code, args)


if __name__ == "__main__":
    unittest.main()
