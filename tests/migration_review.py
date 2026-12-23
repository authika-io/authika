from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class Review(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        fixtures = Path("tests/fixtures/migration")
        self.src, self.dst, self.choices = (root / file for file in ("source", "target", "choices"))
        self.src.write_bytes((fixtures / "projection-rollback.json").read_bytes())
        self.dst.write_bytes((fixtures / "target-east.json").read_bytes())
        self.data = dict(version=1, snapshot=7, choices=[])
        self.save()

    def save(self):
        self.choices.write_text(json.dumps(self.data))

    def call(self, action="show", digest="", realm="east", code=0):
        result = subprocess.run([sys.executable, "-B", "-m", "tools.migration.review", action,
                                 realm, "7", self.src, self.dst, self.choices],
                                input=digest + "\n", text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, code)
        if code == 2:
            self.assertEqual((result.stdout, result.stderr), ("", '{"status":"refused"}\n'))
            return
        self.assertEqual(result.stderr, "")
        for private in ("Aster", "portal", "east", "u1"):
            self.assertNotIn(private, result.stdout)
        return json.loads(result.stdout)

    def test_decisions_and_stale_review(self):
        blocked = self.call(code=1)
        self.assertEqual(blocked["counts"]["unresolved"], 2)
        self.assertNotIn("plan_id", blocked)
        self.call("confirm", "0" * 64, code=2)
        self.data["choices"] = [dict(realm="east", kind=kind, id=key, action="map", target=key)
                                for kind, key in (("user", "u1"), ("client", "c1"))]
        self.save()
        digest = self.call()["plan_id"]
        before = self.dst.read_bytes()
        with ThreadPoolExecutor(2) as pool:
            calls = [pool.submit(self.call, "confirm", digest) for _ in range(2)]
            for job in calls:
                result = job.result()
                self.assertEqual(result["status"], "confirmed_offline")
                self.assertFalse(result["apply"])
                self.assertNotIn("plan_id", result)
        self.assertEqual(before, self.dst.read_bytes())
        self.call("apply", digest, code=2)
        self.data["choices"][0] = dict(realm="east", kind="user", id="u1", action="skip")
        self.save()
        self.call("confirm", digest, code=2)
        self.assertNotEqual(self.call()["plan_id"], digest)

    def test_refusal_and_recovery(self):
        self.call(realm="west", code=2)
        self.data["snapshot"] = 6
        self.save()
        self.call(code=2)
        self.choices.write_text("private")
        self.call(code=2)
        self.choices.unlink()
        self.call(code=2)
        self.data["snapshot"] = 7
        self.save()
        self.assertEqual(self.call(code=1)["status"], "blocked")


if __name__ == "__main__":
    unittest.main()
