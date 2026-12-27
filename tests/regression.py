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
        calls = []

        def sample(name):
            calls.append(name)
            return 1 if name == "a" else 2
        report = regression.measure("a", "b", sample)
        self.assertEqual(report["paired_ms"], [(1, 2)] * 7)
        self.assertEqual(report["status"], "regression")
        self.assertEqual(report["control"]["paired_ms"], [(1, 1)] * 7)
        self.assertEqual(calls[:16], ["a"] * 16)
        self.assertEqual(calls[16:22], list("ababba"))
        out = io.StringIO()
        with patch.dict(regression.WORKLOADS, liveness=lambda _: exec("raise OSError('private')")):
            with redirect_stdout(out):
                self.assertEqual(regression.main(["old", "new"]), 2)
        self.assertEqual(out.getvalue(), '{"status":"measurement_failed"}\n')

    def test_noisy_control_voids_both_verdicts(self):
        for drift in (0.7, 1.4):
            for candidate in (1, 2):
                # The base changes speed after its first control sample.
                controls = [1, drift]
                values = iter([1, 1] + sum(([a, b] if i % 2 == 0 else [b, a]
                                            for i, (a, b) in enumerate([controls] * 7)), [])
                              + [1, 1] + sum(([1, candidate] if i % 2 == 0 else [candidate, 1]
                                              for i in range(7)), []))
                report = regression.measure("a", "b", lambda _: next(values))
                self.assertEqual(report["status"], "inconclusive")


if __name__ == "__main__":
    unittest.main()
