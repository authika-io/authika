"""Read-only operator review of a scoped synthetic conflict projection."""
import hashlib
import json
import sys

from .conflicts import resolve
from .preview import REALM, load, require, rows


def review(realm, revision, source, target, decisions):
    require(isinstance(realm, str) and REALM.fullmatch(realm))
    require(type(revision) is int and 0 <= revision < 2**63)
    for document in (source, target, decisions):
        require(isinstance(document, dict) and type(document.get("version")) is int
                and document["version"] == 1 and type(document.get("snapshot")) is int
                and document["snapshot"] == revision)
    require(set(source) == {"version", "snapshot", "rows"})
    require(set(target) == {"version", "snapshot", "clients", "observed"})
    for records in (source["rows"], target["clients"], target["observed"]):
        require(all(scope == realm for scope, *_ in rows(records)))
    result = resolve(source, target, decisions)
    report = {"snapshot": revision, "counts": result["counts"], "apply": False,
              "status": "blocked" if result["blocked"] else "review_required"}
    if not result["blocked"]:
        raw = json.dumps(["review-v1", realm, source, target, decisions], sort_keys=True)
        report["plan_id"] = hashlib.sha256(raw.encode()).hexdigest()
    return report


def main(args):
    try:
        action, realm, snapshot, source, target, decisions = args
        require(action in ("show", "confirm"))
        require(snapshot.isascii() and snapshot.isdecimal() and len(snapshot) <= 19)
        approved = None
        if action == "confirm":
            approved = sys.stdin.buffer.readline(66).removesuffix(b"\n")
            require(len(approved) == 64)
        report = review(realm, int(snapshot), load(source), load(target), load(decisions))
        if approved is not None:
            require(report["status"] == "review_required")
            require(approved == report.pop("plan_id").encode())
            report["status"] = "confirmed_offline"
    except (ValueError, RecursionError, OSError):
        print('{"status":"refused"}', file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True))
    return int(report["status"] == "blocked")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
