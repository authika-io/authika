"""Exercise the locked workspace graph using synthetic artifact bytes."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class Inventory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.binary = Path(tmp.name) / "authika-server"
        self.binary.write_bytes(b"synthetic release fixture")
        self.output = self.binary.with_suffix(".json")
        script = Path(__file__).resolve().parents[1] / "tools/sbom.py"
        self.command = [sys.executable, str(script), str(self.binary)]
        self.output.write_bytes(subprocess.check_output(self.command))
        self.bom = json.loads(self.output.read_bytes())

    def verify(self):
        return subprocess.run(self.command + ["--verify", str(self.output)], capture_output=True)

    def test_graph(self):
        self.assertEqual(self.bom["bomFormat"], "CycloneDX")
        self.assertEqual(self.bom["specVersion"], "1.5")
        subject = self.bom["metadata"]["component"]
        self.assertEqual(subject["name"], "authika-server")
        digest = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        self.assertEqual(subject["hashes"], [{"alg": "SHA-256", "content": digest}])
        components = self.bom["components"]
        names = {p["name"] for p in components}
        self.assertTrue({"iam-core", "sqlx-postgres", "axum", "tokio"} <= names)
        self.assertFalse({"oxide-auth", "jsonwebtoken", "sqlx-mysql", "sqlx-sqlite",
                          "serde_derive", "tokio-macros"} & names)
        refs = {p["bom-ref"] for p in components} | {subject["bom-ref"]}
        self.assertEqual(len(refs), len(components) + 1)
        graph = {node["ref"]: node["dependsOn"] for node in self.bom["dependencies"]}
        self.assertEqual(set(graph), refs)
        todo = [subject["bom-ref"]]
        reached = set()
        while todo:
            ref = todo.pop()
            if ref not in reached:
                reached.add(ref)
                todo.extend(graph[ref])
        self.assertEqual(reached, refs)

    def test_reproducibility_and_artifact_binding(self):
        self.assertEqual(self.verify().returncode, 0)
        self.binary.write_bytes(b"changed")
        self.assertNotEqual(self.verify().returncode, 0)

    def test_modified_inventory(self):
        self.bom["components"].pop()
        self.output.write_text(json.dumps(self.bom, sort_keys=True, indent=2) + "\n")
        self.assertNotEqual(self.verify().returncode, 0)


if __name__ == "__main__":
    unittest.main()
