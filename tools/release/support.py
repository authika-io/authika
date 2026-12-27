"""Decide whether a release line receives fixes on a date. Offline, read-only."""
import argparse
from datetime import date
import json
from pathlib import Path
import re
import sys

FIELDS = {"line", "released", "lts", "end_of_support", "announced"}
MINIMUM_YEARS = {False: 1, True: 3}
NOTICE_DAYS = 180


def day(value):
    if not isinstance(value, str):
        raise ValueError("use YYYY-MM-DD dates")
    try:
        parsed = date.fromisoformat(value)
    except ValueError:
        raise ValueError("use YYYY-MM-DD dates") from None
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
        # Coverage includes the end day. Use March 1 for an anniversary
        # following a February 29 start in a non-leap year.
        year = start.year + MINIMUM_YEARS[entry["lts"]]
        anniversary = (date(year, 3, 1) if (start.month, start.day) == (2, 29)
                       else date(year, start.month, start.day))
        if (anniversary - end).days > 1:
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


def unique_fields(pairs):
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError("duplicate table field")
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("table", type=Path)
    parser.add_argument("version")
    parser.add_argument("date")
    args = parser.parse_args()
    try:
        entries = json.loads(args.table.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
        if not isinstance(entries, list):
            raise ValueError("expected a list of release lines")
        result = supported(entries, args.version, day(args.date))
    except (OSError, ValueError, TypeError, RecursionError):
        parser.error("invalid support table, version or date")
    print("supported" if result else "unsupported")
    return 0 if result else 1


if __name__ == "__main__":
    sys.exit(main())
