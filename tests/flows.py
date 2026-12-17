"""Synthetic adapter contracts. Proof verification and time come from the server."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from threading import Lock
import unittest

FIXTURE = json.loads(Path(__file__).with_suffix(".json").read_text())


class Challenges:
    """Model a single atomic claim per trusted realm and transaction ID."""

    def __init__(self):
        self.pending = {}
        self.lock = Lock()

    def begin(self, transaction):
        key = transaction["realm"], transaction["id"]
        with self.lock:
            if key in self.pending:
                raise ValueError("transaction already pending")
            self.pending[key] = transaction.copy()

    def finish(self, realm, transaction_id, assertion, now):
        with self.lock:
            tx = self.pending.pop((realm, transaction_id), None)
        if tx is None or not tx["issued"] <= now < tx["expires"]:
            return "deny"
        bindings = ("realm", "subject", "client", "session", "operation", "origin",
                    "rp_id", "flow", "challenge")
        for key in bindings:
            value = assertion.get(key)
            if type(value) is not type(tx[key]) or value != tx[key]:
                return "deny"
        if assertion.get("verified") is not True or assertion.get("present") is not True:
            return "deny"
        return "permit_once"


class Delivery:
    """Drive one outbox intent from synthetic provider responses."""

    def __init__(self, expires):
        self.expires = expires
        self.attempts = 0
        self.state = "ready"

    def step(self, event, now):
        if self.state == "unknown":
            if event == "confirmed":
                self.state = "accepted"
            elif event == "not_delivered":
                self.state = "ready" if self.attempts < 3 else "exhausted"
            return
        if self.state != "ready" or event == "duplicate":
            return
        if now >= self.expires:
            self.state = "expired"
            return
        self.attempts += 1
        if event == "transient":
            self.state = "ready" if self.attempts < 3 else "exhausted"
        elif event in ("accepted", "permanent"):
            self.state = event
        else:
            self.state = "unknown"


class FlowContracts(unittest.TestCase):
    def setUp(self):
        self.tx = FIXTURE["transaction"].copy()
        self.assertion = FIXTURE["assertion"]
        self.store = Challenges()

    def finish(self, realm="east", proof=None, now=30):
        return self.store.finish(realm, self.tx["id"],
                                 self.assertion if proof is None else proof, now)

    def test_bindings_and_one_use_even_after_failure(self):
        for case in FIXTURE["cases"]:
            with self.subTest(case=case):
                self.store = Challenges()
                self.store.begin(self.tx)
                result = self.finish(proof=self.assertion | case["patch"], now=case.get("now", 30))
                self.assertEqual(result, case["expected"])
                self.assertEqual(self.finish(), "deny")

    def test_foreign_realm_cannot_consume_challenge(self):
        self.store.begin(self.tx)
        self.assertEqual(self.finish("west"), "deny")
        self.assertEqual(self.finish(), "permit_once")

    def test_unknown_transaction_cannot_consume_challenge(self):
        self.store.begin(self.tx)
        self.assertEqual(self.store.finish("east", "other", self.assertion, 30), "deny")
        self.assertEqual(self.finish(), "permit_once")

    def test_changing_flow_does_not_replace_pending_version(self):
        self.store.begin(self.tx)
        self.tx["flow"] += 1
        with self.assertRaises(ValueError):
            self.store.begin(self.tx)
        self.assertEqual(self.finish(), "permit_once")

    def test_concurrent_finish(self):
        self.store.begin(self.tx)
        with ThreadPoolExecutor(2) as pool:
            outcomes = list(pool.map(self.finish, ["east", "east"]))
        self.assertCountEqual(outcomes, ["permit_once", "deny"])

    def test_delivery(self):
        for case in FIXTURE["delivery"]:
            with self.subTest(case=case):
                delivery = Delivery(case.get("expires", 60))
                for now, event in enumerate(case["events"]):
                    delivery.step(event, now)
                self.assertEqual(delivery.attempts, case["sends"])
                self.assertEqual(delivery.state, case["state"])


if __name__ == "__main__":
    unittest.main()
