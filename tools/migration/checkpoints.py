"""Resumable counting of validated, synthetic projection rows. No target writes."""
from contextlib import closing, contextmanager
from dataclasses import dataclass
import hashlib
import json
import sqlite3

from .preview import discover, load, load_object, preview, rows


@dataclass(frozen=True)
class Progress:
    committed: int
    total: int


def validated_projection(source, target, realm, snapshot=None):
    target = load(target)
    if snapshot is None:
        source = load(source)
        inputs = ["count-v1", realm, source, target]
    else:
        if type(snapshot) is not int or not 0 <= snapshot < 2**63:
            raise ValueError("invalid snapshot")
        export = load_object(source)
        source = discover(export, snapshot)
        inputs = ["keycloak-count-v1", realm, snapshot, export, target]
    if preview(source, target)["errors"]:
        raise ValueError("blocked preview")
    for group in (source["rows"], target["clients"], target.get("observed", [])):
        if any(scope != realm for scope, *_ in rows(group)):
            raise ValueError("outside authorized realm")
    data = json.dumps(inputs, sort_keys=True)
    return hashlib.sha256(data.encode()).digest(), source["rows"]


@contextmanager
def _transaction(path):
    # A missing ledger must never implicitly start a new job on resume.
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True)) as db:
        with db:
            db.execute("BEGIN IMMEDIATE")
            yield db


def start(path, source, target, realm, *, snapshot=None, approval=None):
    """Provision one new ledger under a trusted private directory."""
    try:
        fingerprint, items = validated_projection(source, target, realm, snapshot)
        if snapshot is not None and approval != fingerprint.hex():
            raise ValueError("review required")
        path.touch(mode=0o600, exist_ok=False)
        with _transaction(path) as db:
            db.execute("CREATE TABLE job (fingerprint BLOB NOT NULL, cursor INTEGER NOT NULL)")
            db.execute("INSERT INTO job VALUES (?, 0)", (fingerprint,))
            db.execute("""CREATE TABLE batches (
                start INTEGER PRIMARY KEY, users INTEGER, clients INTEGER, roles INTEGER
            )""")
            # One private ledger per scoped fingerprint. Never copy identifiers
            # or approval material into the event stream.
            db.execute("""CREATE TABLE events (
                cursor INTEGER PRIMARY KEY, action TEXT NOT NULL, outcome TEXT NOT NULL,
                recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )""")
            approval_state = "confirmed" if snapshot is not None else "not_requested"
            db.execute("INSERT INTO events(cursor, action, outcome) VALUES (0, 'start', ?)",
                       (approval_state,))
        return Progress(0, len(items))
    except (ValueError, RecursionError, OSError, sqlite3.Error):
        raise ValueError("cannot start preview") from None


def resume(path, source, target, realm, expected, batch_size=100, *, snapshot=None):
    """Commit one count batch or return the current cursor on a replay."""
    if (type(expected) is not int or expected < 0 or type(batch_size) is not int
            or not 1 <= batch_size <= 10000):
        raise ValueError("invalid batch")
    try:
        fingerprint, items = validated_projection(source, target, realm, snapshot)
        with _transaction(path) as db:
            jobs = db.execute("SELECT fingerprint, cursor FROM job").fetchmany(2)
            if len(jobs) != 1 or jobs[0][0] != fingerprint:
                raise ValueError("invalid job")
            cursor = jobs[0][1]
            if type(cursor) is not int or not expected <= cursor <= len(items):
                raise ValueError("invalid cursor")
            latest = db.execute("SELECT MAX(cursor) FROM events").fetchone()
            if latest != (cursor,):
                raise ValueError("missing checkpoint event")
            if expected == cursor and cursor < len(items):
                batch = items[cursor:cursor + batch_size]
                kinds = [row["kind"] for row in batch]
                db.execute("INSERT INTO batches VALUES (?, ?, ?, ?)",
                           (cursor, kinds.count("user"), kinds.count("client"), kinds.count("role")))
                cursor += len(batch)
                db.execute("UPDATE job SET cursor = ?", (cursor,))
                outcome = "complete" if cursor == len(items) else "committed"
                db.execute("INSERT INTO events(cursor, action, outcome) VALUES (?, 'count', ?)",
                           (cursor, outcome))
        return Progress(cursor, len(items))
    except (ValueError, RecursionError, OSError, sqlite3.Error):
        raise ValueError("cannot resume preview") from None
