"""Check an offline v1 evidence bundle. Never authorize a release."""
import hashlib
import json
from pathlib import Path
import re
import stat
import sys

from .check import check, fields, require, unique_object


def digest(value):
    require(isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", value)
            and value[7:].strip("0"), "invalid content reference")
    return value[7:]


def regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_size > 0, "missing or invalid file")


def verify(directory, pin, commit, image, sbom):
    """The operator supplies a private, immutable directory and independent pins."""
    path = directory / "candidate.json"
    regular(path)
    with path.open("rb") as stream:
        raw = stream.read(65537)
    require(len(raw) <= 65536 and hashlib.sha256(raw).hexdigest() == digest(pin),
            "candidate manifest mismatch")
    manifest = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    fields(manifest, {"version", "review", "notes", "risks", "signoffs"}, "manifest")
    require(manifest["version"] == "1.0.0", "unexpected version")
    review = manifest["review"]
    check(review, dict(commit=commit, image=image, sbom=sbom))
    signoffs = manifest["signoffs"]
    fields(signoffs, {"security", "release", "maintainer"}, "signoffs")

    refs = [image, sbom, manifest["notes"], manifest["risks"], review["remediation_record"],
            *signoffs.values()]
    for gate in review["gates"].values():
        refs.extend(gate["evidence"].values())
    keys = {digest(ref) for ref in refs}
    artifacts = review["gates"]["artifacts"]["evidence"]
    require(artifacts["amd64"] != artifacts["arm64"], "identical architecture binaries")
    for key in sorted(keys):
        path = directory / key
        regular(path)
        with path.open("rb") as stream:
            require(hashlib.file_digest(stream, "sha256").hexdigest() == key,
                    "evidence content mismatch")


def main(args):
    try:
        folder, pin, commit, image, sbom = args
        verify(Path(folder), pin, commit, image, sbom)
    except (OSError, ValueError, RecursionError):
        print("Candidate evidence incomplete or inconsistent.", file=sys.stderr)
        return 1
    print("Referenced bytes match. Claims and signatures unverified. Human review required.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
