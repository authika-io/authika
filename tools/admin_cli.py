"""Manage synthetic records in the local administration exercise.

Results are JSON on stdout. Errors are JSON on stderr with a distinct exit code.
"""
import argparse
import http.client
import json
import os
import re
import stat
import sys
from urllib.parse import urlencode
import uuid

HOST, PORT = "127.0.0.1", 8082  # Fixed, so a credential never leaves this machine.
TIMEOUT, MAX_REPLY, MAX_FILE = 5, 4096, 4096
SLUG = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
DESTRUCTIVE = ("disable", "delete")
EXITS = {"unexpected_response": 1, "invalid": 2, "unauthorized": 3, "forbidden": 4,
         "not_found": 5, "conflict": 6, "unavailable": 7, "confirmation_required": 8,
         "outcome_unknown": 9}
STATUSES = {400: "invalid", 401: "unauthorized", 403: "forbidden", 404: "not_found",
            409: "conflict", 503: "unavailable"}
MESSAGES = {
    "unexpected_response": "The server sent an unexpected response.",
    "invalid": "Check the arguments. Use --help for usage.",
    "unauthorized": "Check the credential name and that you own its private (0600) file.",
    "forbidden": "This credential does not allow the operation, or the realm is disabled.",
    "not_found": "Record not found.",
    "conflict": "Read the record again and use its current version.",
    "unavailable": "The administration service is unavailable. No change was made.",
    "outcome_unknown": "The change may have been applied. Read the record before retrying.",
}


class Refused(Exception):
    def __init__(self, error, message=None):
        super().__init__(error)
        self.error, self.message = error, message or MESSAGES[error]


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Refused("invalid")  # The default message repeats the input.


def slug(value):
    if not SLUG.fullmatch(value):
        raise ValueError
    return value


def version(value):
    if str(uuid.UUID(value)) != value:
        raise ValueError
    return value


def parse(argv):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--credential-file", required=True)
    parser.add_argument("--as", dest="name", type=slug, required=True,
                        help="credential to use, for example east-admin")
    commands = parser.add_subparsers(dest="operation", required=True)
    for name in ("read", "create", "update", "enable", *DESTRUCTIVE):
        cmd = commands.add_parser(name, allow_abbrev=False)
        cmd.add_argument("realm", type=slug)
        cmd.add_argument("kind", choices=("realm", "user", "client"))
        cmd.add_argument("id", type=slug)
        if name in ("create", "update"):
            cmd.add_argument("--label", type=slug, required=True)
        if name not in ("read", "create"):
            cmd.add_argument("--version", type=version, required=True)
        if name in DESTRUCTIVE:
            cmd.add_argument("--confirm", metavar="REALM/KIND/ID",
                             help="repeat the exact target")
    args = parser.parse_args(argv)
    if args.kind == "realm" and args.realm != args.id:
        raise Refused("invalid")
    return args


def credential(path, name):
    """Read one line from a regular file that only the current user can access."""
    try:
        handle = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(handle, "rb") as source:
            info = os.fstat(handle)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077):
                raise Refused("unauthorized")
            lines = source.read(MAX_FILE).decode("ascii").splitlines()
    except (OSError, ValueError):
        raise Refused("unauthorized") from None
    matches = [line for line in lines if line.startswith(name + ":")]
    if len(matches) != 1:
        raise Refused("unauthorized")
    return matches[0]


def record(body, deleting):
    """Accept only the documented reply, so nothing else reaches the terminal."""
    try:
        value = json.loads(body)
    except (ValueError, RecursionError):
        raise Refused("unexpected_response") from None
    if deleting and value is None:
        return None
    if (deleting or not isinstance(value, dict)
            or {key: type(item) for key, item in value.items()}
            != {"label": str, "enabled": bool, "version": str}):
        raise Refused("unexpected_response")
    return value


def execute(args):
    target = f"{args.realm}/{args.kind}/{args.id}"
    if args.operation in DESTRUCTIVE and args.confirm != target:
        raise Refused("confirmation_required",
                      f"To {args.operation} this record, add --confirm {target}")
    fields = {"credential": credential(args.credential_file, args.name),
              "realm": args.realm, "kind": args.kind, "id": args.id,
              "operation": args.operation}
    for name in ("label", "version"):
        if hasattr(args, name):
            fields[name] = getattr(args, name)
    connection = http.client.HTTPConnection(HOST, PORT, timeout=TIMEOUT)
    try:
        try:
            connection.connect()
        except OSError:
            raise Refused("unavailable") from None
        try:
            # http.client neither follows redirects nor uses a configured proxy.
            connection.request("POST", "/api", urlencode(fields),
                               {"content-type": "application/x-www-form-urlencoded"})
            response = connection.getresponse()
            body = response.read(MAX_REPLY + 1)
        except (OSError, http.client.HTTPException):
            raise Refused("unavailable" if args.operation == "read"
                          else "outcome_unknown") from None
    finally:
        connection.close()
    if response.status != 200:
        raise Refused(STATUSES.get(response.status, "unexpected_response"))
    if len(body) > MAX_REPLY:
        raise Refused("unexpected_response")
    return record(body, args.operation == "delete")


def main(argv):
    try:
        result = execute(parse(argv))
    except Refused as refused:
        print(json.dumps({"error": refused.error, "message": refused.message}),
              file=sys.stderr)
        return EXITS[refused.error]
    print(json.dumps({"result": result}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
