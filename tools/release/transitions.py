"""Compare trusted previous and candidate checkouts without running their code."""
import json
from pathlib import Path
import re
import sys

from tools.api import contract
from tools.release import deprecation, support
from tools.release.check import fields, require, unique_object


def read(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)


def inventory(root):
    api = root / "api"
    lock = read(api / "versions.json")
    require(isinstance(lock, dict) and lock and not contract.problems(api), "invalid API inventory")
    for paths in contract.published(api).values():
        for path in paths:
            read(path)  # Reject duplicate fields anywhere in a specification.
    table = read(root / "docs/support-lines.json")
    require(isinstance(table, list), "invalid support table")
    support.load(table)
    return lock, {row["line"]: row for row in table}


def check_history(previous, candidate):
    old_lock, old_lines = inventory(previous)
    new_lock, new_lines = inventory(candidate)
    require(old_lock.items() <= new_lock.items(), "published API changed or disappeared")
    for line, old in old_lines.items():
        new = new_lines[line]
        require(old["released"] == new["released"] and old["lts"] == new["lts"],
                "published support commitment changed")
        require(new["end_of_support"] >= old["end_of_support"], "coverage shortened")
    return old_lock, new_lock


def check_notice(row, source, target, old_lock, new_lock, changes):
    fields(row, {"previous", "candidate", "deprecated", "reference", "notes",
                 "replacement", "removal", "changes", "evidence"}, "notice")
    require(row["previous"] == old_lock[source] and row["candidate"] == new_lock[target],
            "notice references different contracts")
    require(row["changes"] == sorted(changes), "notice omits or changes a removal")
    name, before = source.rsplit("/", 1)
    after = target.rsplit("/", 1)[1]
    first = row["deprecated"]
    require(f"{name}/{first}" in old_lock and deprecation.major(first) == deprecation.major(before)
            and contract.number(first) <= contract.number(before), "unknown deprecated release")
    notice = max(support.day(row["reference"]), support.day(row["notes"]))
    deprecation.check(first, notice.isoformat(), row["replacement"], after, row["removal"])
    evidence = row["evidence"]
    fields(evidence, {"reference", "notes", "migration", "realm_checks", "rollback"}, "evidence")
    for digest in evidence.values():
        require(re.fullmatch(r"sha256:[0-9a-f]{64}", digest) and digest[7:].strip("0"),
                "missing evidence digest")


def check(previous, candidate, notices):
    old_lock, new_lock = check_history(previous, candidate)
    require(isinstance(notices, dict), "expected notice mapping")
    used = set()
    for name, paths in contract.published(candidate / "api").items():
        for prior, current in zip(paths, paths[1:]):
            source, target = f"{name}/{prior.stem}", f"{name}/{current.stem}"
            if target in old_lock:
                # A maintained older major may ship a patch after a new major.
                if source not in old_lock and contract.number(prior.stem)[0] == contract.number(current.stem)[0]:
                    raise ValueError("backfilled version")
                continue
            if contract.number(prior.stem)[0] == 0:
                continue
            before, after = read(prior), read(current)
            changes = contract.breaking(before, after)
            if before.get("security") != after.get("security") or (
                    before.get("components", {}).get("securitySchemes")
                    != after.get("components", {}).get("securitySchemes")):
                changes.append("global authentication changed")
            if changes:
                check_notice(notices[target], source, target, old_lock, new_lock, changes)
                used.add(target)
    require(used == set(notices), "stale notice")


def main(args):
    try:
        previous, candidate, notices = map(Path, args)
        check(previous, candidate, read(notices))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, IndexError):
        print("API transition evidence incomplete or incompatible.", file=sys.stderr)
        return 1
    print("API history and schedules checked. Human review required.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
