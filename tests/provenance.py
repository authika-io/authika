"""Offline regression tests with an isolated synthetic registry."""
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import provenance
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

    def rebuild(self, manifest, commit):
        """Replace the synthetic crate and return its checksum and lockfile."""
        self.manifest.write_bytes(manifest)
        files = [("Cargo.toml", manifest)]
        if commit:
            files.append((".cargo_vcs_info.json", json.dumps({"git": {"sha1": commit}}).encode()))
        with tarfile.open(self.archive, "w:gz") as crate:
            for name, content in files:
                entry = tarfile.TarInfo("demo-1.0.0/" + name)
                entry.size = len(content)
                crate.addfile(entry, io.BytesIO(content))
        checksum = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.index.write_bytes(b"\x001.0.0\x00" + json.dumps(
            dict(name="demo", vers="1.0.0", cksum=checksum)).encode() + b"\x00")
        return checksum, (f'[[package]]\nname="demo"\nversion="1.0.0"\nsource="{REGISTRY}"\n'
                          f'checksum="{checksum}"\n').encode()

    def assert_reviewed(self, lock, metadata, accepted, rejected):
        for reviewed in rejected:
            with patch.object(provenance, "REVIEWED", reviewed), self.assertRaises(ValueError):
                report(lock, metadata, None)
        with patch.object(provenance, "REVIEWED", accepted):
            record, = report(lock, metadata, None)["packages"]
        self.assertTrue(record["reviewed_exception"])
        return record

    def test_reviewed_repository(self):
        checksum, lock = self.rebuild(
            b'[package]\nname="demo"\nversion="1.0.0"\nlicense="MIT"\n', "b"*40)
        package = self.metadata["packages"][0] | {"repository": None}
        metadata = self.metadata | {"packages": [package]}
        url = "https://example.test/demo"
        good = {("demo-1.0.0", checksum): (url, "b"*40)}
        record = self.assert_reviewed(lock, metadata, good, [
            {}, {("demo-1.0.0", "0"*64): (url, "b"*40)},
            {("demo-1.0.1", checksum): (url, "b"*40)},
            {("demo-1.0.0", checksum): (url, "c"*40)},
            {("demo-1.0.0", checksum): (url, None)}])
        self.assertEqual(record["repository"], url)
        # A record never overrides inconsistent metadata.
        altered = package | {"repository": "https://other.example.test"}
        with patch.object(provenance, "REVIEWED", good), self.assertRaises(ValueError):
            report(lock, metadata | {"packages": [altered]}, None)

    def test_reviewed_missing_commit(self):
        checksum, lock = self.rebuild(self.manifest.read_bytes(), None)
        url = "https://example.test/demo"
        record = self.assert_reviewed(
            lock, self.metadata, {("demo-1.0.0", checksum): (url, None)}, [
                {}, {("demo-1.0.0", "0"*64): (url, None)},
                {("demo-1.0.0", checksum): (url, "b"*40)},
                {("demo-1.0.0", checksum): ("https://other.example.test", None)}])
        self.assertIsNone(record["upstream_commit"])

    def test_short_names(self):
        for name, path in [("A", "1/a"), ("ab", "2/ab"), ("abc", "3/a/abc")]:
            self.assertEqual(index_path(name), Path(path))


if __name__ == "__main__":
    unittest.main()
