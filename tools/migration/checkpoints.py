"""Resumable counting of validated, synthetic projection rows. No target writes."""
from contextlib import closing, contextmanager
from dataclasses import dataclass
import hashlib
import json
import sqlite3

from .preview import load, preview, rows


@dataclass(frozen=True)
class Progress:
    committed: int
    total: int


def _projection(source, target, realm):
    source, target = load(source), load(target)
    if preview(source, target)["errors"]:
        raise ValueError("blocked preview")
    for group in (source["rows"], target["clients"], target.get("observed", [])):
        if any(scope != realm for scope, *_ in rows(group)):
            raise ValueError("outside authorized realm")
    data = json.dumps(["count-v1", realm, source, target], sort_keys=True)
    return hashlib.sha256(data.encode()).digest(), source["rows"]


@contextmanager
def _transaction(path):
    # A missing ledger must never implicitly start a new job on resume.
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True)) as db:
        with db:
            db.execute("BEGIN IMMEDIATE")
            yield db


def start(path, source, target, realm):
    """Provision one new ledger under a trusted private directory."""
    try:
        fingerprint, items = _projection(source, target, realm)
        path.touch(mode=0o600, exist_ok=False)
        with _transaction(path) as db:
            db.execute("CREATE TABLE job (fingerprint BLOB NOT NULL, cursor INTEGER NOT NULL)")
            db.execute("INSERT INTO job VALUES (?, 0)", (fingerprint,))
            db.execute("""CREATE TABLE batches (
                start INTEGER PRIMARY KEY, users INTEGER, clients INTEGER, roles INTEGER
            )""")
        return Progress(0, len(items))
    except (ValueError, RecursionError, OSError, sqlite3.Error):
        raise ValueError("cannot start preview") from None


def resume(path, source, target, realm, expected, batch_size=100):
    """Commit one count batch or return the current cursor on a replay."""
    if (type(expected) is not int or expected < 0 or type(batch_size) is not int
            or not 1 <= batch_size <= 10000):
        raise ValueError("invalid batch")
    try:
        fingerprint, items = _projection(source, target, realm)
        with _transaction(path) as db:
            jobs = db.execute("SELECT fingerprint, cursor FROM job").fetchmany(2)
            if len(jobs) != 1 or jobs[0][0] != fingerprint:
                raise ValueError("invalid job")
            cursor = jobs[0][1]
            if type(cursor) is not int or not expected <= cursor <= len(items):
                raise ValueError("invalid cursor")
            if expected == cursor and cursor < len(items):
                batch = items[cursor:cursor + batch_size]
                kinds = [row["kind"] for row in batch]
                db.execute("INSERT INTO batches VALUES (?, ?, ?, ?)",
                           (cursor, kinds.count("user"), kinds.count("client"), kinds.count("role")))
                cursor += len(batch)
                db.execute("UPDATE job SET cursor = ?", (cursor,))
        return Progress(cursor, len(items))
    except (ValueError, RecursionError, OSError, sqlite3.Error):
        raise ValueError("cannot resume preview") from None
