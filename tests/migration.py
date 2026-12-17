"""Synthetic projected records only. No Keycloak or target connection."""
import unittest
from dataclasses import dataclass


# Trusted target registrations, independent of the source export.
REDIRECTS = {
    ("east", "2"): "https://app.example.test/callback",
    ("west", "2"): "https://west.example.test/callback",
}


def plan(rows, snapshot, current):
    if snapshot != current:
        return ["stale"], {}
    mapping, logins, errors = {}, set(), set()
    rows = tuple(rows)  # Resolve references after consuming even a one-shot export.
    for realm, kind, source, value in rows:
        key = (realm, kind, source)
        if key in mapping:
            errors.add("duplicate source")
        if kind == "user":
            if not isinstance(value, str) or not value.isascii() or not value.strip():
                errors.add("invalid login")
                continue
            login = realm, value.lower()
            if login in logins:
                errors.add("duplicate login")
            logins.add(login)
        elif kind == "client":
            if not isinstance(value, str) or REDIRECTS.get((realm, source)) != value:
                errors.add("unapproved redirect")
        elif kind != "role":
            errors.add("unsupported")
        mapping[key] = value
    for realm, kind, _, client in rows:
        if kind == "role" and (realm, "client", client) not in mapping:
            errors.add("missing client")
    return sorted(errors), {} if errors else mapping


def reconcile(expected, observed):
    """Compare projected contents. Report keys only, never raw values."""
    shared = expected.keys() & observed.keys()
    return {
        "missing": sorted(expected.keys() - observed.keys()),
        "extra": sorted(observed.keys() - expected.keys()),
        "conflicting": sorted(key for key in shared if expected[key] != observed[key]),
    }


@dataclass(frozen=True)
class Record:
    value: str
    revision: int
    created_by: str | None  # Immutable migration run ID, absent for existing rows.


def rollback_plan(run, checkpoint, current, external_refs):
    """Return a deletion order only for a complete, unchanged creation receipt."""
    if not run or not checkpoint:
        raise ValueError("missing creation receipt")
    for key, record in checkpoint.items():
        if record.created_by != run or key[1] not in {"user", "client", "role"}:
            raise ValueError("unowned record")
        if current.get(key) != record:
            raise ValueError("missing or changed record")
        if key in external_refs:
            raise ValueError("external reference")
    # Roles created outside this checkpoint can still depend on its clients.
    for key, record in current.items():
        realm, kind, _ = key
        if (kind == "role" and key not in checkpoint
                and (realm, "client", record.value) in checkpoint):
            raise ValueError("dependent role")
    return sorted(checkpoint, key=lambda key: (key[1] != "role", key))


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


if __name__ == "__main__":
    unittest.main()
