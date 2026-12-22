"""Offline regression scenarios for the checked-in synthetic exports."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import doctest
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/migration"
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
from tools.migration.preview import Record, load, rollback_plan, rows, simulate_rollback


class Fixtures(unittest.TestCase):
    def test_rollback_guide(self):
        result = doctest.testfile(str(ROOT / "docs/migration-compatibility.md"),
                                  module_relative=False, encoding="utf-8")
        self.assertGreaterEqual(result.attempted, 8)
        self.assertEqual(result.failed, 0)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.originals = {f.name: f.read_bytes() for f in FIXTURES.glob("*.json")}
        for name, contents in self.originals.items():
            (self.directory / name).write_bytes(contents)

    def tearDown(self):
        after = {p.name: p.read_bytes() for p in self.directory.iterdir()}
        self.assertEqual(self.originals, after)

    def preview(self, source, target="east", snapshot="7"):
        args = [sys.executable, ROOT / "tools/migration/preview.py"]
        if source.startswith("keycloak-"):
            args.extend(["--keycloak", snapshot])
        result = subprocess.run([*args, f"{source}.json", f"target-{target}.json"],
                                cwd=self.directory, capture_output=True, timeout=10)
        self.assertEqual(result.stderr, b"")
        return result.returncode, json.loads(result.stdout)

    def test_isolation_and_concurrent_replays(self):
        # Both exports deliberately share login, IDs and redirect URI.
        expected = (0, {"records": 2, "errors": [], "differences": {
            "missing": 0, "extra": 0, "conflicting": 0}})
        with ThreadPoolExecutor(max_workers=4) as pool:
            jobs = [(src, dst, pool.submit(self.preview, f"keycloak-{src}", dst))
                    for src in ("east", "west") for dst in ("east", "west")]
            replay = pool.submit(self.preview, "keycloak-east")
            for src, dst, job in jobs:
                self.assertEqual(job.result(), expected if src == dst else
                                 (1, {"records": 2, "errors": ["unapproved redirect"]}))
            self.assertEqual(replay.result(), expected)

    def test_blockers_are_redacted(self):
        self.assertEqual(self.preview("keycloak-duplicate"),
                         (1, {"records": 3, "errors": ["duplicate login"]}))
        self.assertEqual(self.preview("projection-missing-client"),
                         (1, {"records": 2, "errors": ["missing client"]}))
        self.assertEqual(self.preview("keycloak-credential"),
                         (1, {"errors": ["unsupported Keycloak export"]}))
        self.assertEqual(self.preview("keycloak-east", snapshot="6"),
                         (1, {"records": 2, "errors": ["stale"]}))
        self.assertEqual(self.preview("keycloak-east", target="absent"),
                         (2, {"errors": ["invalid or unreadable projection"]}))

    def test_receipt_recovery_after_rejected_rollbacks(self):
        # Model a committed receipt in memory. The CLI has no apply operation.
        source = load(self.directory / "projection-rollback.json")
        receipt = {(realm, kind, key): Record(value, 1, "batch-7")
                   for realm, kind, key, value in rows(source["rows"])}
        client = ("east", "client", "c1")
        role = ("east", "role", "r1")
        west = ("west", "client", "c1")
        current = receipt | {west: Record(receipt[client].value, 1, None)}
        before = current.copy()
        changed = current | {client: replace(current[client], revision=2)}
        for run, state, refs in [("batch-8", current, set()), ("batch-7", changed, set()),
                                 ("batch-7", current, {client})]:
            with self.assertRaises(ValueError):
                rollback_plan(run, receipt, state, refs, realm="east")
        order = rollback_plan("batch-7", receipt, current, set(), realm="east")
        self.assertEqual(set(order), set(receipt))
        self.assertLess(order.index(role), order.index(client))
        self.assertNotIn(west, order)
        def undo(state, batch=receipt, realm="east", refs=frozenset()):
            return simulate_rollback("batch-7", batch, state, refs, realm=realm)

        after = undo(current)
        self.assertEqual(after, {west: current[west]})
        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(list(pool.map(undo, [current, current])), [after, after])
        # A retry against the already rolled back snapshot must refuse removal.
        bad = replace(receipt[client], revision=True)
        for attempt in [
            lambda: undo(after), lambda: undo(current, realm="west"),
            lambda: undo(current, {role: receipt[role]}),
            lambda: undo(current, receipt | {west: receipt[client]}),
            lambda: undo(current | {client: bad}), lambda: undo(changed),
            lambda: undo(current, refs={role}), lambda: undo(current, refs=None),
            lambda: undo(None), lambda: undo(current, refs={"private marker"}),
            lambda: undo(current | {("east", "role", "later"): Record("c1", 1, None)}),
        ]:
            with self.assertRaises(ValueError) as failure:
                attempt()
            self.assertNotIn("private marker", str(failure.exception))
        self.assertEqual(current, before)


if __name__ == "__main__":
    unittest.main()
