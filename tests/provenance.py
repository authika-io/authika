"""Offline regression tests with an isolated synthetic registry."""
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.provenance import REGISTRY, index_path, report


class Provenance(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        registry = Path(directory.name)
        cache = "index.crates.io-test"
        self.archive = registry / "cache" / cache / "demo-1.0.0.crate"
        self.index = registry / "index" / cache / ".cache/de/mo/demo"
        self.manifest = registry / "src" / cache / "demo-1.0.0/Cargo.toml"
        for path in (self.archive, self.index, self.manifest):
            path.parent.mkdir(parents=True)
        self.manifest.write_bytes(b'[package]\nname="demo"\nversion="1.0.0"\n'
                                  b'license="MIT"\nrepository="https://example.test/demo"\n')
        with tarfile.open(self.archive, "w:gz") as crate:
            for name, content in [
                ("Cargo.toml", self.manifest.read_bytes()),
                (".cargo_vcs_info.json", json.dumps({"git": {"sha1": "b"*40}}).encode()),
            ]:
                entry = tarfile.TarInfo("demo-1.0.0/" + name)
                entry.size = len(content)
                crate.addfile(entry, io.BytesIO(content))
        checksum = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.index.write_bytes(b"\x001.0.0\x00" + json.dumps(
            dict(name="demo", vers="1.0.0", cksum=checksum)).encode() + b"\x00")
        self.lock = (f'[[package]]\nname="demo"\nversion="1.0.0"\nsource="{REGISTRY}"\n'
                     f'checksum="{checksum}"\n').encode()
        self.metadata = dict(workspace_members=[], packages=[
            dict(name="demo", version="1.0.0", source=REGISTRY, license="MIT", id="demo",
                 repository="https://example.test/demo", manifest_path=str(self.manifest))])

    def test_release(self):
        result = report(self.lock, self.metadata, None)
        self.assertEqual(result["excluded"], [])
        package, = result["packages"]
        self.assertEqual(package["license"], "MIT")
        self.assertEqual(package["upstream_commit"], "b"*40)
        self.assertEqual(package["release"], "https://crates.io/crates/demo/1.0.0")

    def test_corruption(self):
        for path in (self.archive, self.manifest, self.index):
            original = path.read_bytes()
            path.write_bytes(b"")
            with self.assertRaises(ValueError):
                report(self.lock, self.metadata, None)
            path.write_bytes(original)

    def test_coverage(self):
        lock = self.lock + self.lock.replace(b"demo", b"second")
        with self.assertRaises(ValueError):
            report(lock, self.metadata, None)
        self.assertEqual(report(lock, self.metadata, "linux")["excluded"], [("second", "1.0.0")])

    def test_unverified_metadata(self):
        for key, value in [("source", None), ("source", "git+example"), ("license", "MIT OR ISC")]:
            with self.subTest(key=key):
                altered = self.metadata["packages"][0] | {key: value}
                with self.assertRaises(ValueError):
                    report(self.lock, self.metadata | {"packages": [altered]}, None)

    def test_short_names(self):
        for name, path in [("A", "1/a"), ("ab", "2/ab"), ("abc", "3/a/abc")]:
            self.assertEqual(index_path(name), Path(path))


if __name__ == "__main__":
    unittest.main()
