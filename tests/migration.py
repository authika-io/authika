"""Synthetic projected records only. No Keycloak or target connection."""
import unittest
import json
import subprocess
import tempfile
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools/migration/preview.py"
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
from tools.migration.preview import Record, plan as check_plan, reconcile, rollback_plan


# Trusted target registrations, independent of the source export.
REDIRECTS = {
    ("east", "2"): "https://app.example.test/callback",
    ("west", "2"): "https://west.example.test/callback",
}


def plan(rows, snapshot, current):
    return check_plan(rows, snapshot, current, REDIRECTS)


class Migration(unittest.TestCase):
    rows = [("east", "user", "1", "Alice"), ("west", "user", "1", "Alice"),
            ("east", "client", "2", "https://app.example.test/callback"),
            ("east", "role", "3", "2")]

    def test_scoped_repeatable_plan(self):
        result = plan(self.rows, 1, 1)
        self.assertEqual(result, ([], {row[:3]: row[3] for row in self.rows}))
        self.assertEqual(result, plan(self.rows[::-1], 1, 1))

    def test_blockers(self):
        self.assertEqual(plan(self.rows, 1, 2), (["stale"], {}))
        for row, diagnostic in [
            (("east", "user", "4", "ALICE"), "duplicate login"),
            (("west", "role", "4", "2"), "missing client"),
            (("east", "credential", "5", None), "unsupported"),
            (("east", "client", "6", "http://app.example.test"), "unapproved redirect"),
        ]:
            self.assertEqual(plan(self.rows + [row], 1, 1), ([diagnostic], {}))


    def test_exact_target_registration(self):
        for redirect in [
            "https://", "https://app.example.test@other.example.test/callback",
            "https://app.example.test/*", "https://app.example.test/callback/",
            "https://app.example.test/callback#fragment", "https://app.example.test/callback?x=1",
            REDIRECTS["west", "2"], None,
        ]:
            with self.subTest(redirect=redirect):
                self.assertEqual(plan([("east", "client", "2", redirect)], 1, 1),
                                 (["unapproved redirect"], {}))
        self.assertEqual(plan([("east", "client", "9", REDIRECTS["east", "2"])], 1, 1),
                         (["unapproved redirect"], {}))

    def test_incomplete_export(self):
        self.assertEqual(plan(iter([self.rows[-1]]), 1, 1), (["missing client"], {}))
        self.assertEqual(plan([self.rows[0], self.rows[0]], 1, 1),
                         (["duplicate login", "duplicate source"], {}))

    def test_reconcile_across_realms(self):
        _, expected = plan(self.rows, 1, 1)
        observed = expected.copy()
        del observed["west", "user", "1"]
        observed["east", "user", "1"] = "Bob"
        observed["west", "user", "5"] = "Alice"
        self.assertEqual(reconcile(expected, observed), {
            "missing": [("west", "user", "1")],
            "extra": [("west", "user", "5")],
            "conflicting": [("east", "user", "1")],
        })

    def test_rollback_uses_only_creation_receipt(self):
        client, role = self.rows[2][:3], self.rows[3][:3]
        receipt = {client: Record(self.rows[2][3], 1, "run1"), role: Record("2", 1, "run1")}
        current = receipt | {("west", "role", "3"): Record("2", 1, None)}
        self.assertEqual(rollback_plan("run1", receipt, current, set()), [role, client])
        for actual, refs in [
            ({client: receipt[client]}, set()),
            (current | {client: Record(self.rows[2][3], 2, "run1")}, set()),
            (current | {("east", "role", "4"): Record("2", 1, None)}, set()),
            (current, {role}),
        ]:
            with self.assertRaises(ValueError):
                rollback_plan("run1", receipt, actual, refs)
        with self.assertRaises(ValueError):
            rollback_plan("run2", receipt, current, set())
        with self.assertRaises(ValueError):
            rollback_plan("run1", current, current, set())


class Command(unittest.TestCase):
    user = dict(realm="east", kind="user", id="1", value="PrivateUser")
    source = dict(version=1, snapshot=3, rows=[user])
    target = dict(version=1, snapshot=3, clients=[])

    def invoke(self, status, source, target):
        with tempfile.TemporaryDirectory() as directory:
            paths = [Path(directory) / name for name in ("source", "target")]
            for path, obj in zip(paths, (source, target)):
                path.write_bytes(obj if isinstance(obj, bytes) else json.dumps(obj).encode())
            before = {path: path.read_bytes() for path in paths}
            result = subprocess.run([sys.executable, SCRIPT, *paths], cwd=directory,
                                    capture_output=True, timeout=10)
            self.assertEqual(before, {p: p.read_bytes() for p in Path(directory).iterdir()})
            self.assertEqual(result.returncode, status)
            self.assertEqual(result.stderr, b"")
            self.assertNotIn(b"PrivateUser", result.stdout)
            return json.loads(result.stdout)

    def test_preview_and_reconcile(self):
        self.assertEqual(self.invoke(0, self.source, self.target), {"records": 1, "errors": []})
        self.invoke(0, self.source, self.target | {"observed": [self.user]})
        report = self.invoke(1, self.source, self.target | {"observed": []})
        self.assertEqual(report["differences"], {"missing": 1, "extra": 0, "conflicting": 0})
        self.invoke(1, self.source, self.target | {"snapshot": 4})

    def test_target_registration(self):
        client = self.user | dict(kind="client", value="https://app.example.test/login")
        source = self.source | dict(rows=[client])
        self.invoke(1, source, self.target)
        self.invoke(0, source, self.target | dict(clients=[client]))
        self.invoke(2, source, self.target | dict(clients=[client, client]))

    def test_reject_bad_inputs(self):
        for source in [json.dumps(self.source).replace('{', '{"version":1,', 1).encode(), b'\xff',
                       b" " * 1048577, self.source | dict(version=True),
                       self.source | dict(snapshot=False), self.source | dict(rows=[]),
                       self.source | dict(rows=[self.user | dict(password="PrivateUser")]),
                       self.source | dict(rows=[self.user | dict(kind="credential")]),
                       self.source | dict(rows=[self.user | dict(realm="../east")])]:
            self.invoke(2, source, self.target)


if __name__ == "__main__":
    unittest.main()
