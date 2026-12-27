"""Generate verified dependency records from a pre-populated Cargo sparse cache."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"

# Exceptions for incomplete publisher metadata. Each entry pins one archive to
# a repository and commit. The first three crates omit the repository, which
# the wasmtime crate declares for the same commit. embedded-io has no commit
# reference. It is locked through an optional feature and never compiled.
# Review every entry again when a version or checksum changes.
WASMTIME = ("https://github.com/bytecodealliance/wasmtime",
            "41bebab129cd4beef397c702738ac0685c6b63d1")
REVIEWED = {
    ("cranelift-assembler-x64-0.135.12",
     "3e47c69ebe7c131d863ea4c02108172896eda698e6c6860209d87bf99a2ab9b6"): WASMTIME,
    ("cranelift-assembler-x64-meta-0.135.12",
     "4454f050afe9e7ffed5e8ccd672fed5a5a1ed1b23276f0c67d24387321ad65d2"): WASMTIME,
    ("wasmtime-internal-core-48.0.12",
     "a2b1a3d30cbdf4f0a7acc07969f150d5d0a8e6bfe67a6a3e93a7f2fe40a33837"): WASMTIME,
    ("embedded-io-0.4.0",
     "ef1a6892d9eef45c8fa6b9e0086428a2cca8491aca8f787c534a3d6d0bcb3ced"):
        ("https://github.com/embassy-rs/embedded-io", None),
}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def index_path(name):
    name = name.lower()
    if len(name) < 3:
        return Path(str(len(name)), name)
    if len(name) == 3:
        return Path("3", name[0], name)
    return Path(name[:2], name[2:4], name)


def verify(package, checksum):
    name, version = package["name"], package["version"]
    label = f"{name}-{version}"
    manifest = Path(package["manifest_path"])
    registry = manifest.parents[3]
    cache = manifest.parents[1].name
    check(manifest.parent.name == label and cache.startswith("index.crates.io-"),
          f"{label}: unsupported Cargo cache")
    archive = registry / "cache" / cache / (label + ".crate")
    index = registry / "index" / cache / ".cache" / index_path(name)
    # Cargo's sparse cache stores NUL-delimited version and JSON pairs.
    fields = index.read_bytes().split(b"\0")
    matches = [json.loads(fields[i+1]) for i, field in enumerate(fields[:-1])
               if field == version.encode()]
    check(len(matches) == 1 and matches[0]["name"] == name
          and matches[0]["vers"] == version and matches[0]["cksum"] == checksum,
          f"{label}: registry index mismatch")
    with archive.open("rb") as stream:
        check(hashlib.file_digest(stream, "sha256").hexdigest() == checksum,
              f"{label}: archive checksum mismatch")
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r:gz") as crate:
            def read(filename):
                entry = crate.getmember(f"{label}/{filename}")
                check(entry.isfile() and entry.size <= 1048576, f"{label}: invalid {filename}")
                return crate.extractfile(entry).read()

            raw = read("Cargo.toml")
            check(raw == manifest.read_bytes(), f"{label}: extracted manifest mismatch")
            metadata = tomllib.loads(raw.decode())["package"]
            commit = None
            if f"{label}/.cargo_vcs_info.json" in crate.getnames():
                commit = json.loads(read(".cargo_vcs_info.json"))["git"]["sha1"]
                check(isinstance(commit, str) and re.fullmatch("[0-9a-f]{40}", commit),
                      f"{label}: missing upstream reference")
    undeclared = "repository" not in metadata and package["repository"] is None
    reviewed = commit is None or undeclared
    if reviewed:
        repository, revision = REVIEWED.get((label, checksum), (None, None))
        check(repository is not None and revision == commit
              and (undeclared or metadata.get("repository") == repository),
              f"{label}: missing repository or upstream reference")
        metadata["repository"] = repository
        if undeclared:
            package = package | {"repository": repository}
    for key in ("name", "version", "license", "repository"):
        check(isinstance(metadata.get(key), str) and metadata[key].strip()
              and metadata[key] == package[key], f"{label}: missing or inconsistent {key}")
    check(metadata["repository"].startswith("https://"), f"{label}: non-HTTPS upstream")
    return {"name": name, "version": version, "sha256": checksum,
            "license": metadata["license"], "repository": metadata["repository"],
            "reviewed_exception": reviewed,
            "upstream_commit": commit, "release": f"https://crates.io/crates/{name}/{version}"}


def report(lock, metadata, target):
    packages = tomllib.loads(lock.decode())["package"]
    members = set(metadata["workspace_members"])
    local = {(p["name"], p["version"]) for p in metadata["packages"]
             if p["id"] in members and p["source"] is None}
    locked = {}
    for item in packages:
        key = (item["name"], item["version"])
        if key in local and "source" not in item:
            continue
        check(item.get("source") == REGISTRY and key not in locked, f"unsupported source {key}")
        locked[key] = item["checksum"]
    records = []
    for package in metadata["packages"]:
        key = package["name"], package["version"]
        if package["id"] in members and package["source"] is None:
            continue
        check(package["source"] == REGISTRY and key in locked, f"unexpected package {key}")
        records.append(verify(package, locked.pop(key)))
    check(records and (target or not locked), "incomplete lockfile coverage")
    return {"lock_sha256": hashlib.sha256(lock).hexdigest(),
            "target": target, "excluded": sorted(locked),
            "packages": sorted(records, key=lambda p: (p["name"], p["version"]))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", help="limit coverage to one Cargo target triple")
    args = parser.parse_args()
    command = ["cargo", "metadata", "--locked", "--offline", "--format-version", "1"]
    if args.target:
        command.extend(["--filter-platform", args.target])
    try:
        lock = (ROOT / "Cargo.lock").read_bytes()
        result = subprocess.run(command, cwd=ROOT, check=True, stdout=subprocess.PIPE)
        evidence = report(lock, json.loads(result.stdout), args.target)
        check((ROOT / "Cargo.lock").read_bytes() == lock, "lockfile changed")
    except (OSError, ValueError, TypeError, KeyError, IndexError, tarfile.TarError,
            subprocess.CalledProcessError) as error:
        print(f"Provenance verification failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(evidence, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
