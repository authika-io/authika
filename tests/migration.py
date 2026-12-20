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
        self.assertEqual(rollback_plan("run1", receipt, current, set(), realm="east"), [role, client])
        for actual, refs in [
            ({client: receipt[client]}, set()),
            (current | {client: Record(self.rows[2][3], 2, "run1")}, set()),
            (current | {("east", "role", "4"): Record("2", 1, None)}, set()),
            (current, {role}),
        ]:
            with self.assertRaises(ValueError):
                rollback_plan("run1", receipt, actual, refs, realm="east")
        with self.assertRaises(ValueError):
            rollback_plan("run2", receipt, current, set(), realm="east")
        with self.assertRaises(ValueError):
            rollback_plan("run1", current, current, set(), realm="east")


class Command(unittest.TestCase):
    user = dict(realm="east", kind="user", id="1", value="PrivateUser")
    source = dict(version=1, snapshot=3, rows=[user])
    target = dict(version=1, snapshot=3, clients=[])

    def invoke(self, status, source, target, *options):
        with tempfile.TemporaryDirectory() as directory:
            paths = [Path(directory) / name for name in ("source", "target")]
            for path, obj in zip(paths, (source, target)):
                path.write_bytes(obj if isinstance(obj, bytes) else json.dumps(obj).encode())
            before = {path: path.read_bytes() for path in paths}
            result = subprocess.run([sys.executable, SCRIPT, *options, *paths], cwd=directory,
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

    kc_user = dict(id="1", username="PrivateUser", enabled=True)
    kc_client = dict(id="2", clientId="PrivateUser-web", enabled=True, publicClient=True,
                     protocol="openid-connect", redirectUris=["https://app.example.test/login"])
    export = dict(id="east", realm="east", enabled=True, users=[kc_user], clients=[kc_client])
    registration = dict(kind="client", realm="east", id="2", value=kc_client["redirectUris"][0])

    def test_reconcile_equal_counts_detect_substitution_and_broken_link(self):
        role = dict(realm="east", kind="role", id="PrivateRole", value="2")
        source = self.source | dict(rows=[self.user, self.registration, role])
        target = self.target | dict(clients=[self.registration], observed=[
            self.user | dict(value="Changed"), self.registration | dict(id="3"), role,
        ])
        for _ in range(2):
            report = self.invoke(1, source, target, "--reconcile", "east")
            self.assertEqual(report, {
                "records": 3, "errors": ["reconciliation mismatch"],
                "differences": dict(missing=1, extra=1, conflicting=1),
                "by_kind": {
                    "user": dict(expected=1, observed=1, missing=0, extra=0, conflicting=1),
                    "client": dict(expected=1, observed=1, missing=1, extra=1, conflicting=0),
                    "role": dict(expected=1, observed=1, missing=0, extra=0,
                                 conflicting=0, unresolved_clients=1),
                },
            })
        target["observed"] = source["rows"][::-1]
        grouped = self.invoke(0, source, target, "--reconcile", "east")["by_kind"]
        self.assertEqual(grouped["role"]["unresolved_clients"], 0)

    def test_reconcile_requires_complete_scoped_inputs(self):
        target = self.target | dict(observed=[self.user])
        foreign = self.user | dict(realm="west")
        for source, current in [
            (self.source, self.target),
            (self.source, target | dict(observed=[self.user, self.user])),
            (self.source, target | dict(observed=[foreign])),
            (self.source, target | dict(clients=[self.registration | dict(realm="west")])),
            (self.source | dict(rows=[foreign]), target),
            (self.source, b'{"PrivateUser":'),
        ]:
            self.assertEqual(self.invoke(2, source, current, "--reconcile", "east"),
                             {"errors": ["invalid or unreadable projection"]})
        stale = self.invoke(1, self.source, target | dict(snapshot=4), "--reconcile", "east")
        self.assertEqual(stale, {"records": 1, "errors": ["stale"]})
        missing = subprocess.run([sys.executable, SCRIPT, "--reconcile", "east",
                                  SCRIPT.parent / "PrivateUser", SCRIPT], capture_output=True)
        self.assertEqual((missing.returncode, missing.stderr), (2, b""))
        self.assertEqual(json.loads(missing.stdout), {"errors": ["invalid or unreadable projection"]})

    def test_keycloak_discovery_uses_existing_checks(self):
        target = self.target | dict(clients=[self.registration], observed=[self.user, self.registration])
        report = self.invoke(0, self.export, target, "--keycloak", "3")
        self.assertEqual(report, {"records": 2, "errors": [],
                                  "differences": {"missing": 0, "extra": 0, "conflicting": 0}})
        for expected, form, snapshot in [
            ("stale", target, "4"), ("unapproved redirect", self.target, "3"),
            ("reconciliation mismatch", target | dict(observed=[self.user]), "3"),
        ]:
            self.assertEqual(self.invoke(1, self.export, form, "--keycloak", snapshot)["errors"],
                             [expected])

    def test_keycloak_unsupported_fields_block_entire_export(self):
        for patch in [
            {"PrivateUser-unknown": "PrivateUser"}, {"privateKey": "PrivateUser"},
            {"roles": {}}, {"enabled": False}, {"id": "west"},
            {"users": [self.kc_user | {"credentials": [{"value": "PrivateUser"}]}]},
            {"users": [self.kc_user | {"enabled": False}]},
            {"clients": [self.kc_client | {"secret": "PrivateUser"}]},
            {"clients": [self.kc_client | {"publicClient": False}]},
            {"clients": [self.kc_client | {"redirectUris": []}]},
            {"clients": [self.kc_client, self.kc_client | {"id": "3"}]},
        ]:
            result = self.invoke(1, self.export | patch, self.target, "--keycloak", "3")
            self.assertEqual(result, {"errors": ["unsupported Keycloak export"]})

    def test_keycloak_invalid_snapshot_and_shape(self):
        self.invoke(2, self.export, self.target, "--keycloak", "-1")
        self.invoke(2, self.export | dict(users=[None]), self.target, "--keycloak", "3")

    def test_reject_bad_inputs(self):
        for source in [json.dumps(self.source).replace('{', '{"version":1,', 1).encode(), b'\xff',
                       b" " * 1048577, self.source | dict(version=True),
                       self.source | dict(snapshot=False), self.source | dict(rows=[]),
                       self.source | dict(rows=[self.user | dict(password="PrivateUser")]),
                       self.source | dict(rows=[self.user | dict(kind="credential")]),
                       self.source | dict(rows=[self.user | dict(realm="../east")])]:
            self.invoke(2, source, self.target)


@unittest.skipUnless(sys.platform.startswith(("linux", "darwin")), "POSIX journal")
class Audit(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.source = self.directory / "PrivateSource.json"
        self.target = self.directory / "PrivateTarget.json"
        self.source.write_text(json.dumps(Command.source))
        self.target.write_text(json.dumps(Command.target))

    def invoke(self, filename, status, *options):
        result = subprocess.run([sys.executable, SCRIPT, "--audit", filename, *options,
                                 self.source, self.target], cwd=self.directory,
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, status)
        self.assertEqual(result.stderr, b"")
        self.assertNotIn(b"Private", result.stdout)
        return json.loads(result.stdout)

    def event(self, filename, outcome):
        path = self.directory / filename
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        raw = path.read_text()
        self.assertEqual(len(raw.splitlines()), 1)
        for marker in ["Private", "east", "west", "credentials", "example.test"]:
            self.assertNotIn(marker, raw)
        event = json.loads(raw)
        self.assertEqual(set(event), {"version", "time", "event_id", "action", "outcome",
                                      "approval", "realm_scopes"})
        self.assertEqual(event["approval"], "not_requested")
        self.assertEqual(event["outcome"], outcome)
        return event

    def test_scopes_and_replay(self):
        users = [Command.user, Command.user | {"realm": "west"}]
        self.source.write_text(json.dumps(Command.source | {"rows": users}))
        self.invoke("first.jsonl", 0)
        first = self.event("first.jsonl", "passed")
        self.assertEqual(first["realm_scopes"], [{"ordinal": 1, "records": 1},
                                                 {"ordinal": 2, "records": 1}])
        self.assertEqual(first["action"], "projection_preview")
        self.invoke("first.jsonl", 2)
        self.assertEqual(first, self.event("first.jsonl", "passed"))
        self.invoke("second.jsonl", 0)
        self.assertNotEqual(first["event_id"], self.event("second.jsonl", "passed")["event_id"])

    def test_failure_audits(self):
        self.source.write_text(json.dumps(Command.export | {"credentials": ["PrivateValue"]}))
        self.invoke("blocked.jsonl", 1, "--keycloak", "3")
        event = self.event("blocked.jsonl", "blocked")
        self.assertEqual(event["action"], "keycloak_preview")
        self.assertEqual(event["realm_scopes"], [])
        self.source.write_text("malformed PrivateValue")
        self.invoke("invalid.jsonl", 2)
        self.event("invalid.jsonl", "invalid_input")
        self.source.write_text(json.dumps(Command.source))
        self.target.unlink()
        self.invoke("missing.jsonl", 2)
        self.event("missing.jsonl", "invalid_input")

    def test_journal_destination_rejected(self):
        link = self.directory / "linked.jsonl"
        link.symlink_to(self.source)
        original = self.source.read_bytes()
        for filename in ["linked.jsonl", "../escape.jsonl", "/tmp/escape.jsonl", ".hidden.jsonl"]:
            self.assertEqual(self.invoke(filename, 2), {"errors": ["audit journal unavailable"]})
        self.assertEqual(self.source.read_bytes(), original)
        self.assertTrue(link.is_symlink())
        self.assertFalse(list(self.directory.glob(".audit-*")))


if __name__ == "__main__":
    unittest.main()
