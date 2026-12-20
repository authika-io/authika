"""Offline v1 user projections only. The caller supplies authorized scope."""
import csv
import io
import json
import sys

from .preview import IDENTIFIER, LIMIT, REALM, unique_object


HEADER = ["realm", "snapshot", "id", "username"]


class Rejected(ValueError):
    """Fixed diagnostic and logical record number, never cell contents."""

    def __init__(self, code, record=0):
        self.report = {"error": code, "record": record}
        super().__init__(code)


def _scope(realm, snapshot):
    if not isinstance(realm, str) or not REALM.fullmatch(realm):
        raise Rejected("invalid scope")
    if type(snapshot) is not int or not 0 <= snapshot < 2**63:
        raise Rejected("invalid snapshot")


def _validated(records, realm, snapshot):
    sources, logins = set(), set()
    for number, row in enumerate(records, 1):
        if number > 10000:
            raise Rejected("too many users")
        if len(row) != len(HEADER):
            raise Rejected("invalid columns", number)
        tenant, revision, source, login = row
        if tenant != realm or revision != str(snapshot):
            raise Rejected("scope or snapshot mismatch", number)
        if not all(isinstance(v, str) and IDENTIFIER.fullmatch(v) for v in (source, login)):
            raise Rejected("invalid identifier", number)
        if source in sources or login.lower() in logins:
            raise Rejected("duplicate user", number)
        sources.add(source)
        logins.add(login.lower())
        yield dict(realm=realm, kind="user", id=source, value=login)
    if not sources:
        raise Rejected("empty projection")


def import_users(data, realm, snapshot):
    _scope(realm, snapshot)
    if not isinstance(data, bytes) or len(data) > LIMIT:
        raise Rejected("invalid input size")
    try:
        reader = csv.reader(io.StringIO(data.decode("utf-8"), newline=""), strict=True)
        if next(reader, None) != HEADER:
            raise Rejected("invalid header")
        users = list(_validated(reader, realm, snapshot))
    except (UnicodeDecodeError, csv.Error):
        raise Rejected("invalid encoding or CSV") from None
    projection = dict(version=1, snapshot=snapshot, rows=users)
    if len(json.dumps(projection).encode()) > LIMIT:
        raise Rejected("projection too large")
    return projection


def export_users(projection, realm, snapshot):
    _scope(realm, snapshot)
    if (not isinstance(projection, dict) or set(projection) != {"version", "snapshot", "rows"}
            or type(projection["version"]) is not int or projection["version"] != 1
            or type(projection["snapshot"]) is not int or projection["snapshot"] != snapshot
            or not isinstance(projection["rows"], list)):
        raise Rejected("invalid projection")

    def records():
        for number, item in enumerate(projection["rows"], 1):
            if (not isinstance(item, dict) or set(item) != {"realm", "kind", "id", "value"}
                    or item["kind"] != "user"):
                raise Rejected("invalid user", number)
            yield item["realm"], str(snapshot), item["id"], item["value"]

    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(HEADER)
    for user in _validated(records(), realm, snapshot):
        writer.writerow([realm, snapshot, user["id"], user["value"]])
        if output.tell() > LIMIT:  # Every accepted field is ASCII.
            raise Rejected("CSV too large")
    return output.getvalue().encode()


def main(args):
    try:
        mode, realm, revision = args
        if (mode not in ("import", "export") or not revision.isascii()
                or not revision.isdecimal() or len(revision) > 19 or str(int(revision)) != revision):
            raise Rejected("invalid arguments")
        snapshot = int(revision)
        _scope(realm, snapshot)
        raw = sys.stdin.buffer.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise Rejected("invalid input size")
        if mode == "import":
            result = json.dumps(import_users(raw, realm, snapshot)).encode()
        else:
            projection = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
            result = export_users(projection, realm, snapshot)
        sys.stdout.buffer.write(result)
        sys.stdout.buffer.flush()
        return 0
    except Rejected as error:
        report = error.report
    except (OSError, ValueError, RecursionError):
        report = {"error": "conversion failed", "record": 0}
    print(json.dumps(report), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
