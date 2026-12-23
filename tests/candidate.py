"""Synthetic, disposable candidate evidence. No network, signatures or releases."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
from release import fixture
from tools.release.check_candidate import verify


def ref(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


class Candidate(unittest.TestCase):
    def store(self, name):
        data = name.encode()
        value = ref(data)
        (self.folder / value[7:]).write_bytes(data)
        return value

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.path = self.folder / "candidate.json"
        review = fixture()
        self.scope = ["a" * 40, self.store("image"), self.store("sbom")]
        review["remediation_record"] = self.store("findings")
        for gate in review["gates"].values():
            gate.update(image=self.scope[1], sbom=self.scope[2])
            for key, name in gate["evidence"].items():
                gate["evidence"][key] = self.store(name)
        self.record = dict(version="1.0.0", review=review, notes=self.store("notes"),
                           risks=self.store("risks"), signoffs={
                               name: self.store(name) for name in ("security", "release", "maintainer")
                           })
        self.pin = self.write()

    def write(self):
        data = json.dumps(self.record).encode()
        self.path.write_bytes(data)
        return ref(data)

    def cli(self, pin):
        return subprocess.run([sys.executable, "-B", "-m", "tools.release.check_candidate",
                               self.folder, pin, *self.scope], cwd=ROOT, capture_output=True, text=True)

    def test_pins_and_redaction(self):
        result = self.cli(self.pin)
        self.assertEqual(result.returncode, 0)
        self.assertIn("Human review required", result.stdout)
        for i in range(3):
            scope = self.scope.copy()
            scope[i] = "d" * 40 if not i else self.store("other")
            with self.assertRaises(ValueError):
                verify(self.folder, self.pin, *scope)
        self.record["notes"] = "https://private.example.test/secret"
        new_pin = self.write()
        for pin in (self.pin, new_pin):
            result = self.cli(pin)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, "Candidate evidence incomplete or inconsistent.\n")

    def test_every_blob_is_required(self):
        for path in self.folder.iterdir():
            if path == self.path:
                continue
            data = path.read_bytes()
            path.write_bytes(b"modified")
            with self.assertRaises(ValueError):
                verify(self.folder, self.pin, *self.scope)
            path.write_bytes(data)
        verify(self.folder, self.pin, *self.scope)

    def test_missing_and_linked_files(self):
        notes = self.folder / self.record["notes"][7:]
        other = notes.rename(self.folder / "other")
        self.assertNotEqual(self.cli(self.pin).returncode, 0)
        notes.symlink_to(other)
        self.assertNotEqual(self.cli(self.pin).returncode, 0)
        self.path.unlink()
        self.assertNotEqual(self.cli(self.pin).returncode, 0)

    def test_unresolved_or_ambiguous_evidence(self):
        review = self.record["review"]
        review["open_blockers"] = ["private-finding"]
        self.assertNotEqual(self.cli(self.write()).returncode, 0)
        review["open_blockers"] = []
        artifacts = review["gates"]["artifacts"]["evidence"]
        artifacts["arm64"] = artifacts["amd64"]
        self.assertNotEqual(self.cli(self.write()).returncode, 0)
        artifacts["arm64"] = self.store("arm64")
        del self.record["signoffs"]["maintainer"]
        self.assertNotEqual(self.cli(self.write()).returncode, 0)

    def test_duplicate_keys_and_large_input(self):
        for data in (b'{"version":"1.0.0",' + self.path.read_bytes()[1:], b" " * 65537):
            self.path.write_bytes(data)
            self.assertNotEqual(self.cli(ref(data)).returncode, 0)


if __name__ == "__main__":
    unittest.main()
