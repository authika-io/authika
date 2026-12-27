"""Plan checks on a seeded disposable cluster. Counts, not timings, decide."""
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import query_plans


class Plans(unittest.TestCase):
    def test_representative_queries(self):
        queries = query_plans.report()["queries"]
        for name, result in queries.items():
            with self.subTest(name):
                # Tiny parent tables may be scanned. Growing tables may not.
                for table in ("users", "auth_sessions"):
                    self.assertNotIn("Seq Scan:" + table, result["after"]["scans"])
                self.assertLessEqual(result["after"]["buffers"], result["before"]["buffers"] * 1.1 + 5)
        for name in ("authorize", "eligible", "lock_session"):
            self.assertLess(queries[name]["after"]["buffers"], 30)
        # Without the index, one user's sign-out reads every session of the realm.
        revoke = queries["revoke_user"]
        self.assertGreater(revoke["before"]["buffers"], revoke["after"]["buffers"] * 10)


if __name__ == "__main__":
    unittest.main()
