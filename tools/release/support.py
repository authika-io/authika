"""Decide whether a release line receives fixes on a date. Offline, read-only."""
import argparse
from datetime import date
import json
from pathlib import Path
import re
import sys

FIELDS = {"line", "released", "lts", "end_of_support", "announced"}
MINIMUM_DAYS = {False: 365, True: 1095}
NOTICE_DAYS = 180


def day(value):
    parsed = date.fromisoformat(value)
    if parsed.isoformat() != value:
        raise ValueError("use YYYY-MM-DD dates")
    return parsed


def load(entries):
    """Validate the whole table, so one bad row cannot hide behind a good query."""
    lines = {}
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != FIELDS or type(entry["lts"]) is not bool:
            raise ValueError("each line needs exactly the documented fields")
        name = entry["line"]
        if not isinstance(name, str) or not re.fullmatch(r"[1-9][0-9]*", name) or name in lines:
            raise ValueError("release lines are unique major versions from 1")
        start, end, notice = (day(entry[k]) for k in ("released", "end_of_support", "announced"))
        if (end - start).days < MINIMUM_DAYS[entry["lts"]]:
            raise ValueError(f"line {name} is supported for less than the minimum period")
        if (end - notice).days < NOTICE_DAYS:
            raise ValueError(f"line {name} needs {NOTICE_DAYS} days of notice")
        lines[name] = (start, end)
    return lines


def supported(entries, version, today):
    lines = load(entries)
    match = re.fullmatch(r"([1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", version)
    if not match:
        raise ValueError("use a stable X.Y.Z version")
    period = lines.get(match[1])
    # The end date itself is still covered.
    return period is not None and period[0] <= today <= period[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("table", type=Path)
    parser.add_argument("version")
    parser.add_argument("date")
    args = parser.parse_args()
    try:
        entries = json.loads(args.table.read_text(encoding="utf-8"))
        if not isinstance(entries, list):
            raise ValueError("expected a list of release lines")
        result = supported(entries, args.version, day(args.date))
    except (OSError, ValueError, TypeError) as error:
        parser.error(str(error))
    print("supported" if result else "unsupported")
    return 0 if result else 1


if __name__ == "__main__":
    sys.exit(main())
