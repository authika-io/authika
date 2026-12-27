"""Check, assemble and reverify unsigned release bundles. Never publishes anything."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[2]
MACHINES = {"amd64": 62, "arm64": 183}
TARGETS = {"amd64": "x86_64-", "arm64": "aarch64-"}
CANDIDATE = {"authika-server", "server.cdx.json", "image-id.txt", "source-commit.txt"}
# Every workflow that guards main. A renamed or missing workflow blocks a release.
REQUIRED = {"audit.yml", "ci.yml", "email.yml", "evidence.yml", "postgres.yml", "realm-persistence.yml",
            "recovery.yml", "reproducibility.yml", "sdk.yml"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def commit_id(value):
    require(re.fullmatch("[0-9a-f]{40}", value) and value.strip("0"), "invalid commit")
    return value


def preflight(runs, commit, build):
    """Require the newest run of each workflow at this commit on main to have passed."""
    commit_id(commit)
    latest = {}
    for run in runs["workflow_runs"]:
        if run["head_sha"] != commit or run["head_branch"] != "main" \
                or run["event"] not in {"push", "workflow_dispatch"}:
            continue
        name = run["path"].removeprefix(".github/workflows/")
        if name not in latest or run["id"] > latest[name]["id"]:
            latest[name] = run
    require(len(runs["workflow_runs"]) == runs["total_count"], "incomplete run list")
    for name in sorted(REQUIRED):
        require(name in latest, f"{name} has no run on main at this commit")
        require(latest[name]["conclusion"] == "success", f"{name} did not succeed")
    chosen = [run for run in runs["workflow_runs"] if run["id"] == build]
    require(len(chosen) == 1 and chosen[0] == latest["reproducibility.yml"]
            and chosen[0]["event"] == "workflow_dispatch",
            "build run must be the newest manual reproducibility run")


def checksums(path):
    result = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", line)
        require(match and match[2] not in result, f"invalid checksum list in {path.name}")
        result[match[2]] = match[1]
    return result


def exact_files(directory, names):
    entries = list(directory.iterdir())
    require({e.name for e in entries} == names and
            all(e.is_file() and not e.is_symlink() for e in entries),
            f"{directory.name} has missing or unexpected files")


def candidate(directory, arch, commit, lock):
    """Validate one directory archived by the reproducibility workflow."""
    exact_files(directory, CANDIDATE | {"SHA256SUMS"})
    sums = checksums(directory / "SHA256SUMS")
    require(set(sums) == CANDIDATE, f"{arch} checksum list is incomplete")
    for name, expected in sums.items():
        require(digest(directory / name) == expected, f"{arch} {name} was altered")
    source = (directory / "source-commit.txt").read_text(encoding="utf-8").strip()
    require(source == commit, f"{arch} was built from another commit")
    image = (directory / "image-id.txt").read_text(encoding="utf-8").strip()
    require(re.fullmatch("sha256:[0-9a-f]{64}", image), f"{arch} image ID is invalid")
    header = (directory / "authika-server").read_bytes()[:20]
    require(len(header) == 20 and header[:6] == b"\x7fELF\x02\x01"
            and struct.unpack_from("<H", header, 18)[0] == MACHINES[arch],
            f"{arch} binary has the wrong architecture")
    root = json.loads((directory / "server.cdx.json").read_text(encoding="utf-8"))["metadata"]["component"]
    hashes = {h["content"] for h in root["hashes"] if h["alg"] == "SHA-256"}
    require(hashes == {sums["authika-server"]}, f"{arch} inventory describes another binary")
    require(len(root["properties"]) == 2, f"{arch} inventory has unexpected properties")
    properties = {item["name"]: item["value"] for item in root["properties"]}
    require(properties["authika:Cargo.lock:sha256"] == lock,
            f"{arch} inventory uses another lockfile")
    require(properties["authika:target"].startswith(TARGETS[arch]),
            f"{arch} inventory names another target")
    return image


def assemble(version, commit, inputs, provenance, output, root=ROOT):
    commit_id(commit)
    workspace = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    require(re.fullmatch(r"(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}", version)
            and workspace["workspace"]["package"]["version"] == version,
            "version must match the workspace")
    lock = digest(root / "Cargo.lock")
    record = json.loads(provenance.read_text(encoding="utf-8"))
    require(record["lock_sha256"] == lock and record["target"] is None and not record["excluded"],
            "provenance does not cover this lockfile")
    images = {arch: candidate(inputs[arch], arch, commit, lock) for arch in MACHINES}
    output.mkdir()  # Existing output is never reused or overwritten.
    for arch, directory in inputs.items():
        shutil.copyfile(directory / "authika-server", output / f"authika-server-linux-{arch}")
        shutil.copyfile(directory / "server.cdx.json", output / f"authika-server-linux-{arch}.cdx.json")
    shutil.copyfile(provenance, output / "provenance.json")
    files = {path.name: digest(path) for path in sorted(output.iterdir())}
    manifest = {"version": version, "commit": commit, "signed": False, "images": images,
                "files": files}
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                                          encoding="utf-8")
    files["manifest.json"] = digest(output / "manifest.json")
    (output / "SHA256SUMS").write_text(
        "".join(f"{value}  {name}\n" for name, value in sorted(files.items())), encoding="utf-8")
    verify(output, version, commit)


def verify(directory, version, commit):
    commit_id(commit)
    names = {"provenance.json"} | {f"authika-server-linux-{arch}{suffix}"
                                   for arch in MACHINES for suffix in ("", ".cdx.json")}
    exact_files(directory, names | {"manifest.json", "SHA256SUMS"})
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    require(manifest["version"] == version and manifest["commit"] == commit,
            "bundle belongs to another candidate")
    require(set(manifest["files"]) == names, "manifest is incomplete")
    sums = checksums(directory / "SHA256SUMS")
    require(set(sums) == names | {"manifest.json"}, "checksum list is incomplete")
    for name, expected in sums.items():
        require(digest(directory / name) == expected
                and manifest["files"].get(name, expected) == expected, f"{name} was altered")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    gate = commands.add_parser("preflight")
    gate.add_argument("runs", type=Path)
    gate.add_argument("commit")
    gate.add_argument("build", type=int)
    make = commands.add_parser("assemble")
    make.add_argument("version")
    make.add_argument("commit")
    for name in ("amd64", "arm64", "provenance", "output"):
        make.add_argument(name, type=Path)
    recheck = commands.add_parser("verify")
    recheck.add_argument("directory", type=Path)
    recheck.add_argument("version")
    recheck.add_argument("commit")
    args = parser.parse_args()
    try:
        if args.command == "preflight":
            preflight(json.loads(args.runs.read_text(encoding="utf-8")), args.commit, args.build)
        elif args.command == "assemble":
            assemble(args.version, args.commit, {"amd64": args.amd64, "arm64": args.arm64},
                     args.provenance, args.output)
        else:
            verify(args.directory, args.version, args.commit)
    except (OSError, ValueError, KeyError, TypeError) as error:
        sys.exit(f"Release bundle rejected: {error}")
    print(f"Release {args.command} passed. Unsigned. Human approval required.")


if __name__ == "__main__":
    main()
