"""Check launch claims offline: brand file, contact channels and funding links."""
import hashlib
import json
from pathlib import Path
import re
import sys
import unittest
from urllib.parse import urlsplit

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "https://github.com/authika-io/authika/"
OFFICIAL = {"docs.github.com", "docs.oscollective.org", "nlnet.nl", "alpha-omega.dev",
            "sovereign.tech", "www.scaleway.com", "startup.ovhcloud.com", "discover.vultr.com"}
PAYMENT = re.compile(r"https?://\S*(github\.com/sponsors/|opencollective\.com/|patreon\.com|"
                     r"paypal\.|ko-fi\.com|buymeacoffee\.com|stripe\.com)", re.I)


def funding(text):
    """Return problems with program links. Relative links stay in the repository."""
    problems = []
    for url in re.findall(r"\]\(([^)]+)\)", text):
        parts = urlsplit(url)
        if not parts.scheme and not parts.netloc:
            continue
        if parts.scheme != "https" or parts.netloc not in OFFICIAL:
            problems.append(f"unofficial link {url}")
    if PAYMENT.search(text):
        problems.append("active payment link")
    return problems


def channels(text):
    return {url for url in re.findall(r"https://github\.com/[^\s)]+", text)
            if url.startswith(REPOSITORY + "discussions/categories/")
            or url == REPOSITORY + "security/advisories/new"}


class Launch(unittest.TestCase):
    def read(self, name):
        return (ROOT / name).read_text(encoding="utf-8")

    def test_brand_file_matches_review(self):
        recorded = re.search(r"SHA-256 is `([0-9a-f]{64})`", self.read("docs/brand-review.md"))
        actual = hashlib.sha256((ROOT / "assets/brand/icon.svg").read_bytes()).hexdigest()
        self.assertEqual(recorded[1], actual)

    def test_funding_links(self):
        self.assertEqual(funding(self.read("FUNDING.md")), [])
        self.assertFalse((ROOT / ".github/FUNDING.yml").exists(), "enrollment is not recorded")

    def test_funding_rejections(self):
        for text in ("[a](http://nlnet.nl/x)", "[a](https://nlnet.nl.example.test/)",
                     "[a](https://user@nlnet.nl/)", "[a](//nlnet.nl/x)",
                     "Donate at https://github.com/sponsors/example",
                     "[a](https://opencollective.com/example)"):
            with self.subTest(text=text):
                self.assertTrue(funding(text))

    def test_version_one_rules_admit_only_maintainers(self):
        # GitHub's built-in repository roles: 2 is Maintain and 5 is Admin.
        maintainers = [(2, "RepositoryRole"), (5, "RepositoryRole")]
        expected = {"main-from-v1": ("branch", "~DEFAULT_BRANCH", {"update", "deletion", "non_fast_forward"}),
                    "releases-from-v1": ("tag", "refs/tags/v*", {"creation", "update", "deletion"})}
        self.assertEqual({p.stem for p in (ROOT / ".github/rulesets").iterdir()}, set(expected))
        for name, (target, ref, rules) in expected.items():
            with self.subTest(name=name):
                rule = json.loads(self.read(f".github/rulesets/{name}.json"))
                self.assertEqual((rule["target"], rule["enforcement"]), (target, "active"))
                self.assertEqual(rule["conditions"]["ref_name"], {"include": [ref], "exclude": []})
                self.assertEqual({r["type"] for r in rule["rules"]}, rules)
                self.assertEqual([(a["actor_id"], a["actor_type"]) for a in rule["bypass_actors"]], maintainers)

    def test_conduct_contact_agrees(self):
        found = [set(re.findall(r"[\w.+-]+@[\w-]+\.\w+", self.read(name)))
                 for name in ("GOVERNANCE.md", "CODE_OF_CONDUCT.md")]
        self.assertEqual(len(found[0]), 1)
        self.assertEqual(found[0], found[1])

    def test_contact_channels_agree(self):
        chooser = channels(self.read(".github/ISSUE_TEMPLATE/config.yml"))
        governance = channels(self.read("GOVERNANCE.md"))
        self.assertIn(REPOSITORY + "security/advisories/new", chooser)
        self.assertLessEqual(chooser, governance)
        for name in ("SECURITY.md", "CONTRIBUTING.md", "docs/security/disclosure.md"):
            self.assertIn(REPOSITORY + "security/advisories/new", channels(self.read(name)))


if __name__ == "__main__":
    unittest.main()
