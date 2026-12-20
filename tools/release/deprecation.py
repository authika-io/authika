"""Check an ordinary stable API removal schedule without network access."""
import argparse
from datetime import date
import re


def major(version):
    if not re.fullmatch(r"[1-9][0-9]*(?:\.(?:0|[1-9][0-9]*)){2}", version):
        raise ValueError
    return int(version.split(".")[0])


def day(value):
    parsed = date.fromisoformat(value)
    if parsed.isoformat() != value:
        raise ValueError
    return parsed


def check(deprecated, notice, replacement, removal, when):
    try:
        old, new = major(deprecated), major(removal)
        start = max(day(notice), day(replacement))
        elapsed = (day(when) - start).days
    except ValueError:
        raise ValueError("use stable X.Y.Z versions and YYYY-MM-DD dates") from None
    if new <= old or removal != f"{new}.0.0":
        raise ValueError("removal requires a new major release boundary")
    if elapsed < 180:
        raise ValueError("migration window shorter than 180 days")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("deprecated", "notice", "replacement", "removal", "when"):
        parser.add_argument(name)
    try:
        check(**vars(parser.parse_args()))
    except ValueError as error:
        parser.error(str(error))
