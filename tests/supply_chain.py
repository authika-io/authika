"""Check the committed policy, then prove that each rule rejects a violation."""
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import supply_chain as policy

PIN = "a" * 40
GOOD = f"""name: Example
on:
  push:
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{PIN}
        with:
          persist-credentials: false
      - run: cargo +1.100.1 test --locked --workspace
      - run: |
          cargo build \\
            --locked
"""
WRITER = """  draft:
    environment: release
    permissions:
      contents: write
"""


class Workflows(unittest.TestCase):
    def test_repository(self):
        self.assertEqual(policy.repository(), [])

    def test_valid(self):
        self.assertEqual(policy.workflow(GOOD), [])
        manual = GOOD.replace("  push:", "  workflow_dispatch:")
        self.assertEqual(policy.workflow(manual + WRITER), [])

    def test_violations(self):
        cases = {
            "full commit": GOOD.replace("@" + PIN, "@v6"),
            "exactly contents": GOOD.replace("contents: read", "contents: write"),
            "privileged trigger": GOOD.replace("  push:", "  pull_request_target:"),
            "drop its credentials": GOOD.replace("persist-credentials: false", "fetch-depth: 1"),
            "cargo test must be locked": GOOD.replace(" --locked --workspace", ""),
            "cargo build must be locked": GOOD.replace("            --locked\n", "            --release\n"),
            "manual start": GOOD + WRITER,
            "without manual start and an environment":
                GOOD.replace("  push:", "  workflow_dispatch:") + WRITER.replace("    environment: release\n", ""),
            "opaque": GOOD + "  other:\n    permissions: write-all\n",
            "pinned digest": GOOD + "      - run: docker run postgres:17 true\n",
            "image must use": GOOD + "    services:\n      db:\n        image: postgres:17\n",
            "through env": GOOD + "      - run: echo ${{ github.event.pull_request.title }}\n",
        }
        for message, text in cases.items():
            with self.subTest(message=message):
                found = [m for _, m in policy.workflow(text)]
                self.assertTrue(any(message in m for m in found), found)
        extra = GOOD.replace("contents: read", "contents: read\n  packages: write")
        self.assertTrue(policy.workflow(extra))
        missing = GOOD.replace("permissions:\n  contents: read\n", "")
        self.assertTrue(policy.workflow(missing))

    def test_images_and_updates(self):
        digest = "@sha256:" + "a" * 64
        good = f"FROM rust:1{digest} AS build\nRUN cargo build --locked\nFROM scratch\nCOPY --from=build /a /a\n"
        self.assertEqual(policy.dockerfile(good), [])
        self.assertTrue(policy.dockerfile(good.replace(digest, "")))
        self.assertTrue(policy.dockerfile(good.replace(" --locked", "")))
        text = (policy.ROOT / ".github/dependabot.yml").read_text()
        self.assertEqual(policy.updates(text), [])
        self.assertEqual(len(policy.updates(text.replace("weekly", "monthly"))), len(policy.ECOSYSTEMS))
        self.assertEqual(policy.updates(text.replace(": cargo", ": npm")), [(1, "no scheduled updates for cargo")])


class Licenses(unittest.TestCase):
    def report(self, license, name="crate"):
        return dict(target=None, excluded=[], packages=[dict(name=name, version="1.0.0", license=license)])

    def sbom(self, name="crate"):
        return dict(components=[dict(name=name, version="1.0.0")])

    def test_expressions(self):
        for text, expected in {
            "MIT/Apache-2.0": True, "GPL-3.0-only OR MIT": True, "MIT AND GPL-3.0-only": False,
            "MIT AND (GPL-3.0-only OR ISC)": True, "GPL-3.0-only OR MIT AND GPL-2.0-only": False,
            "Apache-2.0 WITH LLVM-exception": True, "GPL-3.0-only WITH Classpath-exception-2.0": False,
        }.items():
            with self.subTest(text=text):
                self.assertIs(policy.permitted(text, policy.ALLOWED), expected)
        for text in ("", "MIT OR", "(MIT", "MIT)", "AND MIT", "MIT ISC", "MIT; ISC"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                policy.permitted(text, policy.ALLOWED)

    def test_distribution_boundary(self):
        self.assertEqual(policy.licenses(self.report("MIT"), self.sbom()), ([], []))
        problems, review = policy.licenses(self.report("MPL-2.0", "helper") | {}, self.sbom("iam-core"))
        self.assertEqual((problems, len(review)), ([], 1))
        self.assertIn("cannot ship", policy.licenses(self.report("MPL-2.0"), self.sbom())[0][0])
        self.assertIn("not approved", policy.licenses(self.report("AGPL-3.0-only"), self.sbom())[0][0])
        self.assertIn("no provenance", policy.licenses(self.report("MIT"), self.sbom("hidden"))[0][0])

    def test_partial_evidence(self):
        for change in (dict(target="x86_64-unknown-linux-gnu"), dict(excluded=["x"]), dict(packages=[])):
            with self.assertRaises(ValueError):
                policy.licenses(self.report("MIT") | change, self.sbom())
        with self.assertRaises(ValueError):
            policy.licenses(self.report("MIT"), dict(components=[]))


if __name__ == "__main__":
    unittest.main()
