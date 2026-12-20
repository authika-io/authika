"""Exercise the schedule published in the API deprecation guide."""
from pathlib import Path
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


if __name__ == "__main__":
    unittest.main()
