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


def pull_request_checks(text):
    """Return check names from a workflow that runs on every pull request."""
    head, _, body = text.partition("\njobs:\n")
    trigger = re.search(r"^on:.*?(?=^permissions:)", head + "\n", re.M | re.S)[0]
    if "pull_request" not in trigger or re.search(r"^  pull_request:\n    ", trigger, re.M):
        return set()
    names = set()
    for job in re.split(r"^  (?=[\w-]+:$)", body, flags=re.M)[1:]:
        name = job.partition(":")[0]
        runners = re.search(r"^        runner: \[(.+)\]", job, re.M)
        names |= {f"{name} ({r.strip()})" for r in runners[1].split(",")} if runners else {name}
    return names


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

    def test_required_checks_always_run(self):
        rules = {r["type"]: r.get("parameters") for r in json.loads(self.read(".github/rulesets/main.json"))["rules"]}
        self.assertLessEqual({"deletion", "non_fast_forward", "pull_request"}, set(rules))
        required = {c["context"] for c in rules["required_status_checks"]["required_status_checks"]}
        actual = set()
        for path in (ROOT / ".github/workflows").glob("*.yml"):
            actual |= pull_request_checks(path.read_text(encoding="utf-8"))
        # A required check that never starts would block every merge.
        self.assertEqual(required, actual)
        filtered = "on:\n  pull_request:\n    paths: [a]\npermissions:\n\njobs:\n  one:\n"
        self.assertEqual(pull_request_checks(filtered), set())

    def test_contact_channels_agree(self):
        chooser = channels(self.read(".github/ISSUE_TEMPLATE/config.yml"))
        governance = channels(self.read("GOVERNANCE.md"))
        self.assertIn(REPOSITORY + "security/advisories/new", chooser)
        self.assertLessEqual(chooser, governance)
        for name in ("SECURITY.md", "CONTRIBUTING.md", "docs/security/disclosure.md"):
            self.assertIn(REPOSITORY + "security/advisories/new", channels(self.read(name)))


if __name__ == "__main__":
    unittest.main()
