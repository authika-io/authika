"""Synthetic OIDC provider projection and CLI checks."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
from tools.migration.providers import plan


class Providers(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.src, self.dst = self.root / "source", self.root / "target"
        common = dict(version=1, snapshot=3, realm="east")
        config = dict(issuer="https://login.example.test/team", clientId="PrivateClient")
        self.provider = dict(alias="old", providerId="oidc", enabled=True, config=config)
        self.binding = dict(sourceAlias="old", targetAlias="new", **config)
        self.source = dict(common, identityProviders=[self.provider])
        self.target = dict(common, bindings=[self.binding])

    def invoke(self, realm="east", blocked=False):
        result = subprocess.run([sys.executable, "-B", "-m", "tools.migration.providers",
                                 realm, self.src, self.dst], cwd=ROOT, timeout=5,
                                text=True, capture_output=True)
        self.assertEqual(result.stderr, "")
        self.assertEqual(result.returncode, int(blocked))
        expected = {"status": "blocked"} if blocked else {
            "status": "provisioning_required", "disabled": 1, "secrets_required": 1}
        self.assertEqual(json.loads(result.stdout), expected)

    def test_scoped_mapping_never_activates(self):
        for enabled in (False, True):
            self.provider["enabled"] = enabled
            item, = plan("east", self.source, self.target)
            self.assertEqual((item.realm, item.snapshot, item.source_alias, item.target_alias),
                             ("east", 3, "old", "new"))
            self.assertEqual(item.issuer, self.binding["issuer"])
            self.assertEqual(item.client_id, "PrivateClient")
            self.assertNotIn(item.client_id, repr(item))
            self.assertFalse(item.enabled)
            self.assertTrue(item.requires_secret)

    def test_atomic_duplicate_and_collision_refusal(self):
        providers = self.source["identityProviders"]
        bindings = self.target["bindings"]
        providers.append(dict(self.provider, alias="other"))
        bindings.append(dict(self.binding, sourceAlias="other", targetAlias="alternate"))
        first = plan("east", self.source, self.target)
        providers.reverse()
        self.assertEqual(plan("east", self.source, self.target), first)
        for changes in ({"sourceAlias": "old"}, {"targetAlias": "new"}):
            with self.assertRaises(ValueError):
                plan("east", self.source,
                     dict(self.target, bindings=[self.binding, dict(bindings[1], **changes)]))
        for bad in ([self.provider, self.provider], providers[:1], []):
            with self.assertRaises(ValueError):
                plan("east", dict(self.source, identityProviders=bad), self.target)

    def test_reject_unsupported_stale_and_untrusted(self):
        for changes in (dict(realm="west"), dict(snapshot=4), dict(version=True),
                        dict(snapshot=False), dict(bindings=[None]), dict(secret="Private")):
            with self.assertRaises(ValueError):
                plan("east", self.source, dict(self.target, **changes))
        for changes in (dict(providerId="saml"), dict(enabled=1), dict(alias="other"),
                        dict(config=None), dict(clientSecret="Private"), dict(trustEmail=True)):
            with self.assertRaises(ValueError):
                plan("east", dict(self.source, identityProviders=[dict(self.provider, **changes)]),
                     self.target)
        for key in ("issuer", "clientId"):
            changed = deepcopy(self.source)
            changed["identityProviders"][0]["config"][key] += "x"
            with self.assertRaises(ValueError):
                plan("east", changed, self.target)
        for issuer in ("http://login.test", "https://login.test@outside.test",
                       "https://outside.org", "https://example.test?private", None):
            self.binding["issuer"] = self.provider["config"]["issuer"] = issuer
            with self.assertRaises(ValueError):
                plan("east", self.source, self.target)

    def test_cli_redaction_outage_and_concurrent_replay(self):
        self.src.write_text(json.dumps(self.source))
        self.invoke(blocked=True)
        self.dst.write_text(json.dumps(self.target))
        self.invoke("west", blocked=True)
        before = {p: p.read_bytes() for p in self.root.iterdir()}
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(self.invoke, ["east", "east"]))
        self.assertEqual(before, {p: p.read_bytes() for p in self.root.iterdir()})
        self.provider["config"]["clientSecret"] = "PrivateMarker"
        self.src.write_text(json.dumps(self.source))
        self.invoke(blocked=True)
        for data in ('{"Private":', '{"a":1,"a":2}', "x" * 1_048_577):
            self.src.write_text(data)
            self.invoke(blocked=True)


if __name__ == "__main__":
    unittest.main()
