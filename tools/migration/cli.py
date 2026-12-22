"""Offline synthetic Keycloak discovery and checkpointed counting."""
import argparse
import json
from pathlib import Path
import sys

from . import checkpoints
from .preview import UnsupportedExport, discover, load_object, rows


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments. Use --help for usage.\n")


def parse(argv):
    parser = Parser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("discover", "dry-run", "start", "resume"):
        cmd = commands.add_parser(name, allow_abbrev=False)
        cmd.add_argument("realm")
        cmd.add_argument("source", type=Path)
        if name != "discover":
            cmd.add_argument("target", type=Path)
            cmd.add_argument("--snapshot", type=int, required=True)
        if name in ("start", "resume"):
            cmd.add_argument("--ledger", type=Path, required=True)
        if name == "start":
            cmd.add_argument("--approve", required=True, metavar="PLAN_ID")
        if name == "resume":
            cmd.add_argument("--expected", type=int, required=True)
            cmd.add_argument("--batch-size", type=int, default=100)
    return parser.parse_args(argv)


def execute(args):
    if args.action == "discover":
        export = load_object(args.source)
        if export.get("realm") != args.realm:
            raise ValueError("foreign scope")
        projection = discover(export, 0)
        return {"records": sum(1 for _ in rows(projection["rows"]))}

    inputs = (args.source, args.target, args.realm)
    if args.action == "dry-run":
        digest, items = checkpoints.validated_projection(*inputs, args.snapshot)
        counts = {"user": 0, "client": 0}
        for item in items:
            counts[item["kind"]] += 1
        return {
            "operation": "count-v1",
            "snapshot": args.snapshot,
            "by_kind": counts,
            "plan_id": digest.hex(),
            "records": len(items),
        }

    if args.ledger.is_symlink():
        raise ValueError("invalid ledger")
    if args.action == "start":
        progress = checkpoints.start(args.ledger, *inputs, snapshot=args.snapshot,
                                     approval=args.approve)
    else:
        progress = checkpoints.resume(args.ledger, *inputs, args.expected,
                                      args.batch_size, snapshot=args.snapshot)
    return {"committed": progress.committed, "total": progress.total}


def main(argv):
    args = parse(argv)
    try:
        result = execute(args)
    except (ValueError, UnsupportedExport, RecursionError, OSError):
        print('{"error":"preview refused"}', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
