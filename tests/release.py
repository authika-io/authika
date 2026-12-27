"""Synthetic release checklist tests. No production evidence."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
from tools.release.check import CI, GATES, check, unique_object

SCOPE = dict(commit="a" * 40, image="sha256:" + "b" * 64, sbom="sha256:" + "c" * 64)


def fixture():
    gates = {}
    for name, items in GATES.items():
        gates[name] = dict(SCOPE, owner="team", reviewer="auditor", date="2025-01-01",
                           environment="lab", toolchain="test-1", result="pass",
                           evidence={key: f"vault/{name}/{key}" for key in items})
    gates["ci"]["runs"] = {
        name: dict(id=i, head_sha=SCOPE["commit"], conclusion="success")
        for i, name in enumerate(sorted(CI), 1)
    }
    gates["oidc"]["mandatory_failures"] = 0
    return dict(gates=gates, open_blockers=[], remediation_record="vault/findings")


class ReleaseRecord(unittest.TestCase):
    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "record.json"
            command = [sys.executable, str(ROOT / "tools/release/check.py"), str(path)]
            for key, value in SCOPE.items():
                command.extend(["--" + key, value])
            path.write_text(json.dumps(fixture()))
            result = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn("Human release approval required", result.stdout)
            path.write_text("{}")
            self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)

    def test_missing_evidence(self):
        self.assertEqual(set(GATES), {"ci", "assessment", "oidc", "recovery", "upgrade", "artifacts"})
        for gate in GATES:
            record = fixture()
            del record["gates"][gate]
            with self.assertRaises(ValueError):
                check(record, SCOPE)
            for item in GATES[gate]:
                record = fixture()
                del record["gates"][gate]["evidence"][item]
                with self.assertRaises(ValueError):
                    check(record, SCOPE)

    def test_candidate_workflow_results(self):
        for workflow in CI:
            self.assertTrue((ROOT / ".github/workflows" / f"{workflow}.yml").is_file())
            record = fixture()
            runs = record["gates"]["ci"]["runs"]
            saved = runs.pop(workflow)
            with self.assertRaises(ValueError):
                check(record, SCOPE)
            for change in (dict(id=True), dict(id=0), dict(id=next(iter(runs.values()))["id"]),
                           dict(head_sha="f"*40), dict(conclusion=None), dict(conclusion="failure"),
                           dict(conclusion="skipped"), dict(conclusion="cancelled")):
                runs[workflow] = saved | change
                with self.subTest(workflow=workflow, change=change), self.assertRaises(ValueError):
                    check(record, SCOPE)
            runs[workflow] = saved
            check(record, SCOPE)

    def test_blockers(self):
        for value in (["IAM-1"], None, False, {}):
            with self.assertRaises(ValueError):
                check(dict(fixture(), open_blockers=value), SCOPE)
        with self.assertRaises(ValueError):
            json.loads('{"open_blockers":["IAM-1"],"open_blockers":[]}',
                       object_pairs_hook=unique_object)

    def test_invalid_claims(self):
        for key, value in [("mandatory_failures", 1), ("mandatory_failures", False),
                           ("reviewer", " TEAM "), ("result", "pending"), ("date", "2999-01-01"),
                           ("toolchain", "TBD"), ("environment", None),
                           ("commit", "d" * 40), ("image", SCOPE["sbom"]), ("sbom", SCOPE["image"])]:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                record = fixture()
                record["gates"]["oidc"][key] = value
                check(record, SCOPE)


if __name__ == "__main__":
    unittest.main()
