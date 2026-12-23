import io
from contextlib import redirect_stdout
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import regression


class Regression(unittest.TestCase):
    def test_outlier_and_sustained_slowdown(self):
        for value, expected in [(119, "no_regression"), (125, "regression")]:
            result = regression.compare([(100, value)] * 6 + [(1, 1000)])
            self.assertEqual(result["status"], expected)
        noisy = [(10, n) for n in (5, 6, 8, 10, 12, 14, 15)]
        self.assertEqual(regression.compare(noisy)["status"], "inconclusive")

    def test_invalid_or_incomplete(self):
        for pairs in [[], [(1, 2)] * 6, [(0, 1)] * 7, [(1, -1)] * 7,
                      [(1, float("nan"))] * 7, [(1, True)] * 7]:
            with self.assertRaises(ValueError):
                regression.compare(pairs)

    def test_alternation_and_redaction(self):
        with patch.object(regression, "sample", side_effect=lambda name: 1 if name == "a" else 2) as run:
            report = regression.measure("a", "b")
            self.assertEqual(report["paired_ms"], [(1, 2)] * 7)
            self.assertEqual([call.args[0] for call in run.call_args_list[:6]], list("ababba"))
        out = io.StringIO()
        with patch.object(regression, "sample", side_effect=OSError("private")), redirect_stdout(out):
            self.assertEqual(regression.main(["old", "new"]), 2)
        self.assertEqual(out.getvalue(), '{"status":"measurement_failed"}\n')


if __name__ == "__main__":
    unittest.main()
