"""Synthetic source transport only. No live accounts or network."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.migration.discovery import Grant, Scope, read


def fixture(source):
    scope = Scope(source, f"https://{source}.example.test", "east", 7)
    grant = Grant(scope, "view-users" if source == "keycloak" else "users:read", 20)
    pages = []
    for offset in (0, 100):
        items = []
        for n in range(offset, min(offset + 100, 101)):
            if source == "keycloak":
                items.append(dict(id=f"u{n}", username=f"Private{n}", enabled=True))
            else:
                items.append(dict(externalId=f"u{n}", login=f"Private{n}", active=True))
        pages.append(dict(version=1, source=source, issuer=scope.issuer, realm="east", snapshot=7,
                          status=200, offset=offset, total=101, items=items))
    return scope, grant, pages


class Discovery(unittest.TestCase):
    def test_scoped_pagination_and_replay(self):
        for source in ("keycloak", "legacy"):
            scope, grant, pages = fixture(source)

            def run():
                requests = []

                def get(received, path, query):
                    self.assertIs(received, grant)
                    requests.append((path, query))
                    return pages[len(requests) - 1]

                result = read(scope, grant, get, lambda: 10)
                if source == "keycloak":
                    expected = [("/admin/realms/east/users", dict(first=n, max=100,
                                 briefRepresentation="true")) for n in (0, 100)]
                else:
                    expected = [("/v1/realms/east/users", dict(offset=n, limit=100))
                                for n in (0, 100)]
                self.assertEqual(requests, expected)
                return result

            with ThreadPoolExecutor(2) as pool:
                a, b = [pool.submit(run) for _ in range(2)]
                result = a.result()
                self.assertEqual(result, b.result())
            self.assertEqual(len(result), 101)
            self.assertEqual(result[0].reference(), (scope.issuer, "east", "user", "u0"))
            self.assertNotIn("Private", repr(result))

    def test_authorize_each_read(self):
        scope, grant, pages = fixture("keycloak")
        for bad in [replace(grant, expires_at=10), replace(grant, permission="manage-users"),
                    replace(grant, scope=replace(scope, realm="west")), fixture("legacy")[1]]:
            with self.assertRaises(ValueError):
                read(scope, bad, lambda *_: self.fail("unexpected fetch"), lambda: 10)
        for times in ([10, 20], [10, 10, 20], [10, 10, 10, 20]):
            with self.assertRaises(ValueError):
                read(scope, grant, lambda *_: pages.pop(0), iter(times).__next__)
            _, _, pages = fixture("keycloak")

    def test_whole_batch_refused(self):
        for source in ("keycloak", "legacy"):
            scope, grant, pages = fixture(source)
            first, final = pages
            for change in (dict(status=401), dict(status=403), dict(status=429), dict(status=503),
                           dict(status=302), dict(realm="west"), dict(issuer="private"),
                           dict(version=True), dict(snapshot=8), dict(offset=0), dict(total=102),
                           dict(items=[]), dict(items=[first["items"][0]]), dict(token="private")):
                script = iter([first, final | change])
                with self.assertRaisesRegex(ValueError, "^discovery refused$"):
                    read(scope, grant, lambda *_: next(script), lambda: 10)
            key = "username" if source == "keycloak" else "login"
            for change in ({key: "PRIVATE0"}, {key: None}, {"credentials": ["private"]}):
                script = iter([first, final | {"items": [final["items"][0] | change]}])
                with self.assertRaises(ValueError):
                    read(scope, grant, lambda *_: next(script), lambda: 10)

    def test_outage_and_recovery(self):
        scope, grant, pages = fixture("legacy")

        def unavailable(_, path, query):
            if query["offset"]:
                raise TimeoutError("private")
            return pages[0]

        with self.assertRaisesRegex(ValueError, "^discovery refused$"):
            read(scope, grant, unavailable, lambda: 10)
        fresh = iter(pages)
        self.assertEqual(len(read(scope, grant, lambda *_: next(fresh), lambda: 10)), 101)

    def test_redacted_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "private"
            args = [sys.executable, "-B", "-m", "tools.migration.discovery", "legacy", "east", "7", path]
            _, _, pages = fixture("legacy")
            for script in [None, pages[:1], pages + pages, [{"status": 429, "token": "private"}]]:
                if script is not None:
                    path.write_text(json.dumps(dict(version=1, snapshot=7, pages=script)))
                result = subprocess.run(args, capture_output=True)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (1, b"", b'{"status":"blocked"}\n'))
            path.write_text(json.dumps(dict(version=1, snapshot=7, pages=pages)))
            self.assertEqual(json.loads(subprocess.check_output(args)),
                             {"status": "review_required", "users": 101})


if __name__ == "__main__":
    unittest.main()
