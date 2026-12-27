"""Check private exception decisions against complete local supply-chain evidence."""
from datetime import date, datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import tomllib

from tools.release.check import fields, require, text, unique_object
from tools.supply_chain import ALLOWED, licenses, permitted, ROOT


def required(lock, provenance, sbom, audit):
    packages = tomllib.loads(lock.decode())["package"]
    expected = {(p["name"], p["version"]): p["checksum"] for p in packages if "source" in p}
    require(hashlib.sha256(lock).hexdigest() == provenance["lock_sha256"], "wrong lockfile")
    problems, _ = licenses(provenance, sbom)
    require(not problems, "license violation")
    needed = set()
    for item in provenance["packages"]:
        name, version = item["name"], item["version"]
        require(expected.pop((name, version)) == item["sha256"], "different archive")
        require(type(item["reviewed_exception"]) is bool, "missing metadata classification")
        if item["reviewed_exception"]:
            needed.add(("metadata", name, version))
        if not permitted(item["license"], ALLOWED):
            needed.add(("license", name, version))
    require(not expected, "incomplete provenance")
    text(audit["database"]["last-commit"], "audit database revision")
    require(audit["lockfile"]["dependency-count"] == len(packages), "wrong audit scope")
    settings = audit["settings"]
    require(settings["ignore"] == settings["target_arch"] == settings["target_os"] == []
            and settings["severity"] is None
            and set(settings["informational_warnings"]) == {"unmaintained", "unsound", "notice"},
            "filtered audit")
    require(audit["vulnerabilities"] == {"found": False, "count": 0, "list": []},
            "unresolved vulnerabilities")
    for warnings in audit["warnings"].values():
        require(isinstance(warnings, list), "invalid warnings")
        for warning in warnings:
            package = warning["package"]
            require(any(p["name"] == package["name"] and p["version"] == package["version"]
                        and p.get("checksum") == package["checksum"] for p in packages),
                    "unrelated advisory")
            needed.add((warning["advisory"]["id"], package["name"], package["version"]))
    return needed


def verify(needed, decisions, today):
    remaining = needed.copy()
    require(isinstance(decisions, list), "expected decisions")
    for row in decisions:
        fields(row, {"reason", "package", "version", "owner", "reviewer", "control",
                     "remediation", "expires"}, "exception")
        for value in row.values():
            text(value, "decision")
        require(row["owner"].strip().casefold() != row["reviewer"].strip().casefold(),
                "independent review required")
        expires = date.fromisoformat(row["expires"])
        require(expires.isoformat() == row["expires"] and today < expires, "expired decision")
        key = row["reason"], row["package"], row["version"]
        require(key in remaining, "duplicate or stale decision")
        remaining.remove(key)
    require(not remaining, "missing decision")


def main(paths):
    try:
        if len(paths) != 4:
            raise ValueError
        provenance, sbom, audit, decisions = (
            json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=unique_object)
            for path in paths
        )
        needed = required((ROOT / "Cargo.lock").read_bytes(), provenance, sbom, audit)
        verify(needed, decisions, datetime.now(timezone.utc).date())
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        print("Supply-chain evidence incomplete or blocked.", file=sys.stderr)
        return 1
    print("Exception fields complete. Human verification required.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
