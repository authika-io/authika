"""Measure the maximum supported synthetic export via fresh Linux CLI processes."""
from contextlib import closing
import json
from pathlib import Path
import resource
import sqlite3
import tempfile
import time
import unittest

import migration_cli


class MigrationVolume(unittest.TestCase):
    call = migration_cli.MigrationCLI.call

    def test_limit_and_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, target, ledger = (root / name for name in ("source", "target", "job"))
            count = 10_000
            users = [dict(id=f"u{i}", username=f"user{i}", enabled=True)
                     for i in range(count)]
            export = dict(id="east", realm="east", enabled=True, users=users, clients=[])
            original = b'{"version":1,"snapshot":7,"clients":[]}'
            target.write_bytes(original)
            inputs = ["east", source, target, "--snapshot", "7"]
            job = [*inputs, "--ledger", ledger]
            users.append(dict(id="extra", username="overflow", enabled=True))
            source.write_text(json.dumps(export))
            self.call("dry-run", *inputs, status=1)
            users.pop()
            source.write_text(json.dumps(export))
            self.call("dry-run", "west", *inputs[1:], status=1)
            plan = self.call("dry-run", *inputs)
            self.assertEqual(plan["records"], count)
            self.call("start", *job, "--approve", plan["plan_id"])

            def resume(cursor, status=0):
                return self.call("resume", *job, "--expected", str(cursor),
                                 "--batch-size", "3000", status=status)

            start = time.monotonic()
            self.assertEqual(resume(0)["committed"], 3000)
            # Lose the first response, then retry after a transient input outage.
            backup = target.rename(root / "offline")
            resume(0, status=1)
            backup.rename(target)
            recovery = time.monotonic()
            self.assertEqual(resume(0)["committed"], 3000)
            recovery_ms = (time.monotonic() - recovery) * 1000
            for cursor in (3000, 6000, 9000):
                self.assertEqual(resume(cursor)["committed"], min(cursor + 3000, count))
            elapsed = time.monotonic() - start
            with closing(sqlite3.connect(ledger)) as db:
                self.assertEqual(db.execute("SELECT COUNT(*), SUM(users) FROM batches").fetchone(),
                                 (4, count))
            self.assertEqual(target.read_bytes(), original)
            peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
            print(json.dumps(dict(records=count, peak_child_kib=peak,
                                  records_per_second=round(count / elapsed),
                                  replay_ms=round(recovery_ms))))
            self.assertGreater(peak, 0)
            self.assertLessEqual(peak, 128 * 1024)


if __name__ == "__main__":
    unittest.main()
