"""Exercise the versioned API specifications offline. Run from the repository root."""
import contextlib
import copy
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.api import contract


def admin():
    return json.loads((contract.API / "admin-demo/0.1.0.json").read_text())


class BreakingChanges(unittest.TestCase):
    def changes(self, edit):
        new = admin()
        edit(new, new["components"]["schemas"], new["paths"]["/api"]["post"])
        return contract.breaking(admin(), new)

    def test_identical_and_additive_changes_pass(self):
        def additive(spec, schemas, operation):
            schemas["Command"]["properties"]["trace"] = {"type": "string"}
            schemas["Command"]["properties"]["kind"]["enum"].append("group")
            schemas["Command"]["properties"]["limit"]["maximum"] = 200
            schemas["Record"]["properties"]["note"] = {"type": "string"}
            schemas["Record"]["description"] = "Clarified"
            operation["responses"]["429"] = {"description": "Slow down"}
            spec["paths"]["/other"] = {"get": {"responses": {"200": {"description": "New"}}}}

        self.assertEqual(self.changes(lambda *_: None), [])
        self.assertEqual(self.changes(additive), [])

    def test_each_breaking_change_is_reported(self):
        edits = {
            "path removed": lambda s, c, o: s["paths"].pop("/api"),
            "server changed": lambda s, c, o: s["servers"][0].update(url="http://127.0.0.1:1"),
            "request field removed": lambda s, c, o: c["Command"]["properties"].pop("label"),
            "request field required": lambda s, c, o: c["Command"]["required"].append("id"),
            "request value removed": lambda s, c, o: c["Command"]["properties"]["kind"]["enum"].remove("client"),
            "request range narrowed": lambda s, c, o: c["Command"]["properties"]["limit"].update(maximum=10),
            "request limit introduced": lambda s, c, o: c["Command"]["properties"]["label"].update(maxLength=5),
            "request pattern changed": lambda s, c, o: c["Command"]["properties"]["id"].update(pattern="^a$"),
            "response field removed": lambda s, c, o: c["Record"]["properties"].pop("version"),
            "response field optional": lambda s, c, o: c["Record"]["required"].remove("version"),
            "response type changed": lambda s, c, o: c["Record"]["properties"]["enabled"].update(type="string"),
            "response range widened": lambda s, c, o: c["Page"]["properties"]["items"].update(maxItems=500),
            "response variant added": lambda s, c, o: o["responses"]["200"]["content"]["application/json"]
                ["schema"]["oneOf"].append({"type": "string"}),
            "status removed": lambda s, c, o: o["responses"].pop("409"),
            "error meaning changed": lambda s, c, o: o["responses"]["403"].update({"x-authika-error": "invalid"}),
            "authentication added": lambda s, c, o: o.update(security=[{"basic": []}]),
            "operation removed": lambda s, c, o: o["x-authika-operations"].pop("list"),
            "operation input added": lambda s, c, o: o["x-authika-operations"]["read"]["requires"].append("label"),
            "retry safety lost": lambda s, c, o: o["x-authika-operations"]["read"].update(idempotent=False),
        }
        for name, edit in edits.items():
            with self.subTest(name):
                self.assertTrue(self.changes(edit))

    def test_unsupported_constructs_fail_closed(self):
        with self.assertRaises(ValueError):
            self.changes(lambda s, c, o: c["Record"].update({"not": {}}))


class Versions(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "demo").mkdir()
        self.specs = {}

    def publish(self, version, edit=lambda spec: None, lock=True):
        spec = admin()
        spec["info"]["version"] = version
        edit(spec)
        path = self.root / "demo" / (version + ".json")
        path.write_text(json.dumps(spec))
        if lock:
            self.specs["demo/" + version] = contract.digest(path)
        (self.root / "versions.json").write_text(json.dumps(self.specs))

    def remove_field(self, spec):
        del spec["components"]["schemas"]["Record"]["properties"]["version"]

    def test_breaking_change_needs_a_version_boundary(self):
        for old, new, allowed in [("0.1.0", "0.1.1", False), ("0.1.0", "0.2.0", True),
                                  ("1.4.0", "1.5.0", False), ("1.9.0", "2.0.0", True),
                                  ("1.9.0", "1.10.0", False)]:
            with self.subTest(new=new):
                self.setUp()
                self.publish(old)
                self.publish(new, self.remove_field)
                self.assertEqual(not contract.problems(self.root), allowed)

    def test_published_versions_are_immutable_and_recorded(self):
        self.publish("0.1.0")
        self.assertEqual(contract.problems(self.root), [])
        self.publish("0.1.0", lambda s: s["info"].update(title="Edited"), lock=False)
        self.assertIn("changed after publication", contract.problems(self.root)[0])
        self.publish("0.2.0", lock=False)
        self.assertTrue(any("unrecorded" in p for p in contract.problems(self.root)))
        (self.root / "demo/0.1.0.json").unlink()
        self.assertTrue(any("missing" in p for p in contract.problems(self.root)))

    def test_version_must_match_its_file(self):
        self.publish("0.1.0", lambda s: s["info"].update(version="0.3.0"))
        self.assertTrue(contract.problems(self.root))


class Generation(unittest.TestCase):
    def test_repository_contracts_are_current(self):
        self.assertEqual(contract.problems(contract.API), [])
        self.assertEqual(contract.stale(contract.GENERATED), [])

    def test_output_is_reproducible_across_processes(self):
        with tempfile.TemporaryDirectory() as temp:
            for seed in ("1", "2"):
                subprocess.run([sys.executable, "-B", "tools/api/contract.py", "generate", f"{temp}/{seed}"],
                               cwd=contract.ROOT, env={"PYTHONHASHSEED": seed}, check=True)
            first, second = ({p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}
                             for root in (Path(temp, "1"), Path(temp, "2")))
        self.assertEqual(first, second)
        self.assertEqual(len(first), len(contract.TARGETS))

    def test_edited_output_is_detected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            contract.generate(root)
            self.assertEqual(contract.stale(root), [])
            target = root / next(iter(contract.TARGETS))
            target.write_text(target.read_text() + "\n")
            self.assertEqual(contract.stale(root), [next(iter(contract.TARGETS))])

    def test_command_reports_failure(self):
        errors = io.StringIO()
        with tempfile.TemporaryDirectory() as temp, contextlib.redirect_stderr(errors):
            self.assertEqual(contract.main(["check", temp]), 1)
        self.assertIn("missing", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
