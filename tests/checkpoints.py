"""Synthetic interruption and replay checks for offline migration counts."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
from tools.migration.checkpoints import Progress, resume, start


class Checkpoints(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        directory = Path(temp.name)
        fixtures = ROOT / "tests/fixtures/migration"
        self.path = directory / "preview.db"
        self.source = directory / "source.json"
        self.target = directory / "target.json"
        self.source.write_bytes((fixtures / "projection-rollback.json").read_bytes())
        target = json.loads((fixtures / "target-east.json").read_bytes())
        del target["observed"]
        self.target.write_text(json.dumps(target))
        self.args = (self.path, self.source, self.target)
        self.assertEqual(start(*self.args, "east"), Progress(0, 3))

    def test_audit_outage_blocks_progress(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("""CREATE TRIGGER stop BEFORE INSERT ON events
                          BEGIN SELECT RAISE(ABORT, 'private marker'); END""")
            with self.assertRaisesRegex(ValueError, "^cannot resume preview$"):
                resume(*self.args, "east", 0)
            self.assertEqual(db.execute("SELECT cursor FROM job").fetchone(), (0,))
            self.assertEqual(db.execute("SELECT * FROM batches").fetchall(), [])
            db.execute("DROP TRIGGER stop")
            self.assertEqual(resume(*self.args, "east", 0), Progress(3, 3))
            with db:
                db.execute("DELETE FROM events WHERE cursor=3")
            with self.assertRaisesRegex(ValueError, "^cannot resume preview$"):
                resume(*self.args, "east", 0)

    def test_interruption_rolls_back_both_effects(self):
        self.assertEqual(resume(*self.args, "east", 0, 1), Progress(1, 3))
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("""CREATE TRIGGER stop BEFORE UPDATE ON job
                          BEGIN SELECT RAISE(ABORT, 'private marker'); END""")
            with self.assertRaisesRegex(ValueError, "^cannot resume preview$"):
                resume(*self.args, "east", 1)
            self.assertEqual(db.execute("SELECT cursor FROM job").fetchall(), [(1,)])
            self.assertEqual(db.execute("SELECT * FROM batches").fetchall(), [(0, 1, 0, 0)])
            db.execute("DROP TRIGGER stop")
        self.assertEqual(resume(*self.args, "east", 1), Progress(3, 3))

    def test_concurrent_replay_and_completion(self):
        with ThreadPoolExecutor(max_workers=4) as pool:
            jobs = [pool.submit(resume, *self.args, "east", 0, 2) for _ in range(4)]
            for job in jobs:
                self.assertEqual(job.result(), Progress(2, 3))
        for cursor in (2, 2, 3):
            self.assertEqual(resume(*self.args, "east", cursor), Progress(3, 3))
        with closing(sqlite3.connect(self.path)) as db:
            events = db.execute("SELECT cursor, action, outcome FROM events ORDER BY cursor")
            self.assertEqual(events.fetchall(), [(0, "start", "not_requested"),
                                                 (2, "count", "committed"),
                                                 (3, "count", "complete")])
            self.assertEqual(db.execute("SELECT * FROM batches ORDER BY start").fetchall(),
                             [(0, 1, 1, 0), (2, 0, 0, 1)])
        with self.assertRaises(ValueError):
            start(*self.args, "east")
        self.assertEqual(resume(*self.args, "east", 0), Progress(3, 3))

    def test_changed_registration_and_mixed_scope(self):
        target = json.loads(self.target.read_text())
        extra = dict(target["clients"][0], id="c2")
        target["clients"].append(extra)
        self.target.write_text(json.dumps(target))
        with self.assertRaises(ValueError):
            resume(*self.args, "east", 0)
        extra["realm"] = "west"
        self.target.write_text(json.dumps(target))
        new_path = self.path.with_name("another.db")
        with self.assertRaises(ValueError):
            start(new_path, self.source, self.target, "east")
        self.assertFalse(new_path.exists())

    def test_changed_invalid_and_unavailable_inputs(self):
        original = self.source.read_text()
        for changed in (original.replace("Aster", "Private"), '{"secret":', None):
            if changed is None:
                self.source.unlink()
            else:
                self.source.write_text(changed)
            with self.assertRaisesRegex(ValueError, "^cannot resume preview$"):
                resume(*self.args, "east", 0)
        self.source.write_text(original)
        for realm, cursor in (("west", 0), ("east", 2), ("east", True)):
            with self.assertRaises(ValueError):
                resume(*self.args, realm, cursor)
        self.assertEqual(resume(*self.args, "east", 0, 1), Progress(1, 3))
        self.path.unlink()
        with self.assertRaises(ValueError):
            resume(*self.args, "east", 1)
        self.assertFalse(self.path.exists())


if __name__ == "__main__":
    unittest.main()
