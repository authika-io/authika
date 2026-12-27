"""Offline completeness check. Never approves, fetches or publishes evidence."""
import argparse
from datetime import date
import json
from pathlib import Path
import re
import sys

# Main push workflows only. Manual and path-filtered runs have separate evidence.
CI = {"audit", "ci", "email", "evidence", "postgres", "realm-persistence",
      "recovery", "reproducibility", "sdk"}
GATES = {
    "ci": CI,
    "assessment": {"signed_scope", "coverage", "report", "independent_retest",
                   "architecture", "tenant_isolation", "crypto_review", "oauth_review"},
    "oidc": {"suite_version", "plan", "results", "exclusions"},
    "recovery": {"objectives", "timings", "integrity", "disabled_users", "rollback"},
    "upgrade": {"schema", "tenant_counts", "replay", "compatibility", "fallback", "clean_install", "interoperability", "regression"},
    "artifacts": {"amd64", "arm64", "scans", "signatures", "provenance", "verification", "dependency_decisions"},
}
SCOPE = {"commit", "image", "sbom"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON field")
    return result


def fields(obj, names, context):
    require(isinstance(obj, dict) and set(obj) == names,
            f"{context} has missing or unexpected fields")


def text(value, context):
    require(isinstance(value, str) and value.strip().casefold() not in
            {"", "pending", "unknown", "todo", "tbd", "n/a", "none"},
            f"{context} needs a non-placeholder value")


def check(record, scope):
    fields(record, {"gates", "open_blockers", "remediation_record"}, "record")
    require(record["open_blockers"] == [], "blocker list must be empty")
    text(record["remediation_record"], "remediation record")
    fields(scope, SCOPE, "candidate")
    for key, value in scope.items():
        pattern = r"[0-9a-f]{40}" if key == "commit" else r"sha256:[0-9a-f]{64}"
        require(isinstance(value, str) and re.fullmatch(pattern, value)
                and value.split(":")[-1].strip("0"), f"invalid {key}")

    fields(record["gates"], set(GATES), "gate list")
    for name, items in GATES.items():
        gate = record["gates"][name]
        names = SCOPE | {"owner", "reviewer", "date", "environment", "toolchain",
                         "result", "evidence"}
        if name == "oidc":
            names.add("mandatory_failures")
        if name == "ci":
            names.add("runs")
        fields(gate, names, name)
        if name == "ci":
            fields(gate["runs"], CI, "main workflow runs")
            seen = set()
            for workflow, run in gate["runs"].items():
                fields(run, {"id", "conclusion", "head_sha"}, "workflow run")
                number = run["id"]
                require(type(number) is int and number > 0 and number not in seen,
                        "expected unique positive workflow run IDs")
                seen.add(number)
                require(run["head_sha"] == scope["commit"] and run["conclusion"] == "success",
                        f"{workflow} needs a successful run on this candidate")
        require(all(gate[k] == scope[k] for k in SCOPE), f"{name} candidate mismatch")
        require(gate["result"] == "pass", f"{name} did not pass")
        if name == "oidc":
            count = gate["mandatory_failures"]
            require(type(count) is int and count == 0, "OIDC needs zero mandatory failures")
        for key in ("owner", "reviewer", "environment", "toolchain", "date"):
            text(gate[key], f"{name}.{key}")
        require(gate["owner"].strip().casefold() != gate["reviewer"].strip().casefold(),
                f"{name} needs a separate reviewer")
        try:
            tested = date.fromisoformat(gate["date"])
        except ValueError:
            raise ValueError(f"{name} invalid test date") from None
        require(tested.isoformat() == gate["date"] and tested <= date.today(),
                f"{name} invalid or future test date")
        fields(gate["evidence"], items, f"{name} evidence")
        for key in sorted(items):
            text(gate["evidence"][key], f"{name}.{key}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    for key in sorted(SCOPE):
        parser.add_argument("--" + key, required=True)
    args = parser.parse_args()
    try:
        record = json.loads(args.record.read_text(encoding="utf-8"),
                            object_pairs_hook=unique_object)
        check(record, {key: getattr(args, key) for key in SCOPE})
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError):
        sys.exit("Cannot read evidence record as UTF-8 JSON")
    except ValueError as exc:
        sys.exit(f"Incomplete evidence record: {exc}")
    print("Record fields complete. Evidence unverified. Human release approval required.")


if __name__ == "__main__":
    main()
