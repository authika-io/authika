"""Executable adapter contract. Signature verification remains external."""
import json
from pathlib import Path
import unittest

FIXTURE = json.loads(Path(__file__).with_suffix(".json").read_text())


def decision(transaction, assertion):
    bindings = ("realm", "client", "session", "operation", "origin", "flow", "challenge")
    matches = all(assertion.get(key) == transaction[key] for key in bindings)
    if matches and assertion.get("verified") is True and assertion["at"] < transaction["expires"]:
        return "permit_once"
    return "deny"


def sends(events):
    attempts = 0
    for event in events:
        attempts += 1
        if attempts == 3 or event != "transient":
            break
    return attempts


class FlowContracts(unittest.TestCase):
    def test_bindings(self):
        for case in FIXTURE["cases"]:
            with self.subTest(case=case):
                result = decision(FIXTURE["transaction"], FIXTURE["assertion"] | case["patch"])
                self.assertEqual(result, case["expected"])

    def test_delivery(self):
        for case in FIXTURE["delivery"]:
            with self.subTest(case=case):
                self.assertEqual(sends(case["events"]), case["sends"])


if __name__ == "__main__":
    unittest.main()
