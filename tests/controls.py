"""Check the published matrix and every reason to reject it."""
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.release import controls

HEAD = "| ID | Requirement | Evidence | Status | Remaining work |\n|---|---|---|---|---|\n"


class Matrix(unittest.TestCase):
    def test_published(self):
        seen, problems = controls.check(controls.MATRIX.read_text(encoding="utf-8"))
        self.assertEqual(problems, [])
        self.assertGreater(len(seen), 20)

    def test_rejections(self):
        good = "| X-01 | Rule | `tests/oidc_abuse.py::forgery` | tested | None |\n"
        self.assertEqual(controls.check(HEAD + good)[1], [])
        cases = {
            "duplicate": good + good,
            "missing file": good.replace("oidc_abuse", "absent"),
            "missing test": good.replace("forgery", "forger"),
            "without evidence": good.replace("`tests/oidc_abuse.py::forgery`", ""),
            "unknown status": good.replace("tested", "approved"),
            "remaining work": good.replace("tested", "partial"),
            "malformed": good.replace("X-01", "first"),
            "CI does not run": "| X-01 | Rule | `tools/sizing.sh::bench` | tested | None |\n",
            "no controls": "",
        }
        for message, text in cases.items():
            with self.subTest(message=message):
                self.assertTrue(any(message in p for p in controls.check(HEAD + text)[1]))
        outside = good.replace("tests/oidc_abuse.py", "../authika/tests/oidc_abuse.py")
        self.assertTrue(controls.check(HEAD + outside)[1])


if __name__ == "__main__":
    unittest.main()
