"""Synthetic projected records only. No Keycloak or target connection."""
import unittest


def plan(rows, snapshot, current):
    if snapshot != current:
        return ["stale"], {}
    mapping, logins, errors = {}, set(), set()
    for realm, kind, source, value in rows:
        key = (realm, kind, source)
        if key in mapping:
            errors.add("duplicate source")
        if kind == "user":
            login = realm, value.lower()
            if login in logins:
                errors.add("duplicate login")
            logins.add(login)
        elif kind == "client":
            if not value.startswith("https://"):
                errors.add("insecure redirect")
        elif kind != "role":
            errors.add("unsupported")
        mapping[key] = value
    for realm, kind, _, client in rows:
        if kind == "role" and (realm, "client", client) not in mapping:
            errors.add("missing client")
    return sorted(errors), {} if errors else mapping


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
            (("east", "client", "6", "http://app.example.test"), "insecure redirect"),
        ]:
            self.assertEqual(plan(self.rows + [row], 1, 1), ([diagnostic], {}))


if __name__ == "__main__":
    unittest.main()
