"""Exercise release gating with synthetic runs and binaries. No network access."""
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.release import bundle

COMMIT = "a1" * 20
OTHER = "b2" * 20


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Preflight(unittest.TestCase):
    def setUp(self):
        self.runs = [dict(id=n, head_sha=COMMIT, head_branch="main", event="push",
                          path=".github/workflows/" + name, conclusion="success")
                     for n, name in enumerate(sorted(bundle.REQUIRED), 1)]
        self.build = dict(self.runs[0], id=50, event="workflow_dispatch",
                          path=".github/workflows/reproducibility.yml")
        self.runs.append(self.build)

    def check(self, build=50, total=None):
        bundle.preflight(dict(workflow_runs=self.runs, total_count=total or len(self.runs)),
                         COMMIT, build)

    def reject(self, message, **options):
        with self.assertRaisesRegex(ValueError, message):
            self.check(**options)

    def test_newest_runs_decide(self):
        self.check()
        rerun = dict(self.runs[0], id=60, conclusion="failure")
        self.runs.append(rerun)
        self.reject("did not succeed")
        rerun["conclusion"] = None
        self.reject("did not succeed")
        self.runs.append(dict(rerun, id=61, conclusion="success"))
        self.check()

    def test_missing_workflow_or_other_origin(self):
        original = self.runs[0]
        for change in (dict(head_sha=OTHER), dict(head_branch="feature"), dict(event="pull_request")):
            with self.subTest(change=change):
                self.runs[0] = original | change
                self.reject("no run on main")
        self.runs[0] = original
        self.reject("incomplete run list", total=200)

    def test_build_run_is_bound(self):
        for build in (1, 49):
            self.reject("newest manual", build=build)
        self.build["event"] = "push"
        self.reject("newest manual")


class Bundle(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "Cargo.toml").write_text('[workspace.package]\nversion = "0.1.0"\n')
        (self.root / "Cargo.lock").write_text("synthetic lock\n")
        self.lock = sha(b"synthetic lock\n")
        self.provenance = self.root / "provenance.json"
        self.provenance.write_text(json.dumps(dict(lock_sha256=self.lock, target=None, excluded=[])))
        self.inputs = {arch: self.candidate(arch) for arch in bundle.MACHINES}
        self.output = self.root / "bundle"

    def candidate(self, arch):
        directory = self.root / arch
        directory.mkdir()
        binary = b"\x7fELF\x02\x01" + bytes(12) + struct.pack("<H", bundle.MACHINES[arch]) + arch.encode()
        component = dict(hashes=[dict(alg="SHA-256", content=sha(binary))], properties=[
            dict(name="authika:target", value=bundle.TARGETS[arch] + "unknown-linux-musl"),
            dict(name="authika:Cargo.lock:sha256", value=self.lock)])
        files = {"authika-server": binary, "image-id.txt": b"sha256:" + b"c" * 64 + b"\n",
                 "source-commit.txt": COMMIT.encode() + b"\n",
                 "server.cdx.json": json.dumps(dict(metadata=dict(component=component))).encode()}
        for name, data in files.items():
            (directory / name).write_bytes(data)
        self.seal(directory)
        return directory

    def seal(self, directory):
        (directory / "SHA256SUMS").write_text("".join(
            f"{sha((directory / name).read_bytes())}  {name}\n" for name in sorted(bundle.CANDIDATE)))

    def assemble(self, version="0.1.0", commit=COMMIT):
        bundle.assemble(version, commit, self.inputs, self.provenance, self.output, self.root)

    def reject(self, message, **options):
        with self.assertRaisesRegex(ValueError, message):
            self.assemble(**options)
        self.assertFalse(self.output.exists())

    def test_complete_bundle(self):
        self.assemble()
        manifest = json.loads((self.output / "manifest.json").read_text())
        self.assertIs(manifest["signed"], False)
        self.assertEqual(set(manifest["images"]), {"amd64", "arm64"})
        bundle.verify(self.output, "0.1.0", COMMIT)
        with self.assertRaises(FileExistsError):
            self.assemble()

    def test_version_and_commit(self):
        for version in ("0.1.1", "v0.1.0", "0.1", "0.1.0;id"):
            self.reject("match the workspace", version=version)
        self.reject("another commit", commit=OTHER)
        self.reject("invalid commit", commit="main")

    def test_altered_or_substituted_inputs(self):
        amd, arm = self.inputs["amd64"], self.inputs["arm64"]
        binary = amd / "authika-server"
        original = binary.read_bytes()
        binary.write_bytes(original + b"x")
        self.reject("was altered")
        self.seal(amd)  # A consistent checksum list cannot hide a different inventory.
        self.reject("describes another binary")
        binary.write_bytes((arm / "authika-server").read_bytes())
        self.seal(amd)
        self.reject("wrong architecture")
        binary.write_bytes(original)
        self.seal(amd)
        (amd / "extra").write_text("unexpected")
        self.reject("unexpected files")
        (amd / "extra").unlink()
        self.assemble()

    def test_partial_provenance(self):
        record = json.loads(self.provenance.read_text())
        for change in (dict(target="x86_64-unknown-linux-gnu"), dict(excluded=["a"]),
                       dict(lock_sha256="0" * 64)):
            self.provenance.write_text(json.dumps(copy.deepcopy(record) | change))
            self.reject("does not cover")

    def test_reverification_after_transfer(self):
        self.assemble()
        with self.assertRaisesRegex(ValueError, "another candidate"):
            bundle.verify(self.output, "0.1.0", OTHER)
        target = self.output / "authika-server-linux-arm64"
        original = target.read_bytes()
        target.write_bytes(original + b"x")
        with self.assertRaisesRegex(ValueError, "was altered"):
            bundle.verify(self.output, "0.1.0", COMMIT)
        target.unlink()
        with self.assertRaisesRegex(ValueError, "missing or unexpected"):
            bundle.verify(self.output, "0.1.0", COMMIT)


if __name__ == "__main__":
    unittest.main()
