"""Synthetic public OIDC client mapping tests."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True
from tools.migration.clients import plan


class ClientPlan(unittest.TestCase):
    def setUp(self):
        scope = dict(version=1, snapshot=5, realm="east", realmId="r1")
        self.source = dict(scope, clients=[])
        self.target = dict(scope, targetRealm=str(UUID(int=1)), clients=[],
                           registrations=[], allowed=[])
        for n, key in enumerate(("a", "b"), 2):
            uri = f"https://{key}.example.test/login"
            self.source["clients"].append(dict(
                id=key, clientId=f"app-{key}", publicClient=True, enabled=True,
                protocol="openid-connect", redirectUris=[uri], roles=[dict(id="read", name="view")]))
            self.target["clients"].append(dict(source=key, target=str(UUID(int=n))))
            self.target["registrations"].append(dict(
                source=key, clientId=f"app-{key}", redirectUri=uri))
            self.target["allowed"].append(dict(client=key, id="read", name="view",
                                               target=str(UUID(int=n+2))))

    def test_scoped_bindings_and_idempotence(self):
        first = plan("east", self.source, self.target)
        self.source["clients"].reverse()
        self.assertEqual(first, plan("east", self.source, self.target))
        self.assertEqual([item.roles for item in first], [(UUID(int=4),), (UUID(int=5),)])
        self.assertEqual(first[0].target_id, UUID(int=2))
        self.assertEqual(first[0].target_realm, UUID(int=1))
        self.assertNotIn("app-a", repr(first))

    def test_type_callback_and_roles(self):
        for patch in (dict(enabled=1), dict(publicClient=False), dict(protocol="saml"),
                      dict(clientId="app-b"), dict(id="b"), dict(secret="PRIVATE"),
                      dict(redirectUris=["https://a.example.test/login/"]),
                      dict(redirectUris=["https://a.example.test/login", "PRIVATE"]),
                      dict(roles=[dict(name="admin", id="read")]), dict(roles=[]),
                      dict(roles=[dict(name="view", id="read")] * 2),
                      dict(roles=[dict(name="view", id="read", composite=True)])):
            source = deepcopy(self.source)
            source["clients"][0].update(patch)
            with self.assertRaises(ValueError):
                plan("east", source, self.target)
        for uri in ("http://a.example.test", "https://a.test/*", "https://a.test/login?x=1",
                    "https://a.test@other.test/login", "https://production.example/login"):
            self.source["clients"][0]["redirectUris"] = [uri]
            self.target["registrations"][0]["redirectUri"] = uri
            with self.assertRaises(ValueError):
                plan("east", self.source, self.target)

    def test_stale_foreign_unresolved_and_ambiguous(self):
        for patch in (dict(snapshot=6), dict(realm="west"), dict(realmId="other"),
                      dict(targetRealm=str(UUID(int=0))), dict(clients=[]),
                      dict(allowed=self.target["allowed"][:1]), dict(registrations=[])):
            with self.assertRaises(ValueError):
                plan("east", self.source, self.target | patch)
        for field in ("allowed", "registrations", "clients"):
            target = deepcopy(self.target)
            target[field].append(target[field][0])
            with self.assertRaises(ValueError):
                plan("east", self.source, target)
        self.target["allowed"][0]["client"] = None
        with self.assertRaises(ValueError):
            plan("east", self.source, self.target)

    def test_redacted_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp) / "PRIVATE", Path(tmp) / "target"
            src.write_text(json.dumps(self.source))
            dst.write_text(json.dumps(self.target))

            def check(realm, expected):
                before = {p: p.read_bytes() for p in Path(tmp).iterdir()}
                result = subprocess.run([sys.executable, "-B", "-m", "tools.migration.clients",
                                         realm, src, dst], cwd=ROOT, timeout=10,
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, int(expected["status"] == "blocked"))
                self.assertEqual(result.stderr, "")
                self.assertEqual(json.loads(result.stdout), expected)
                self.assertEqual(before, {p: p.read_bytes() for p in Path(tmp).iterdir()})

            check("east", dict(status="review_required", clients=2, roles=2))
            blocked = dict(status="blocked")
            check("west", blocked)
            self.source["clients"][1]["secret"] = "PRIVATE"
            src.write_text(json.dumps(self.source))
            check("east", blocked)
            src.write_text('{"PRIVATE":1,"PRIVATE":2}')
            check("east", blocked)
            dst.unlink()
            check("east", blocked)


if __name__ == "__main__":
    unittest.main()
