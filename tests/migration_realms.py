import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.migration.realms import plan

SOURCE = dict(version=1, snapshot=3, id="private", realm="east", enabled=False,
              ssoSessionIdleTimeout=600, ssoSessionMaxLifespan=900)
TARGET = dict(version=1, snapshot=3, source="private", realm="east", target=str(UUID(int=1)),
              passwordMinimum=18, existing=[dict(id=str(UUID(int=2)), realm="west")])


class Realms(unittest.TestCase):
    def test_scoped_replay(self):
        item = plan("east", SOURCE, TARGET)
        self.assertEqual(item, plan("east", SOURCE, TARGET))
        self.assertEqual((item.target, item.enabled, item.password_minimum, item.idle,
                          item.absolute), (UUID(int=1), False, 18, 600, 900))
        self.assertNotIn("private", repr(item))
        with self.assertRaises(ValueError):
            plan("west", SOURCE, TARGET)

    def test_refusals(self):
        for delta in [dict(enabled=1), dict(ssoSessionIdleTimeout=True),
                      dict(ssoSessionIdleTimeout=901), dict(ssoSessionMaxLifespan=2**31),
                      dict(realm="East"), dict(snapshot=4), dict(credentials=[])]:
            with self.assertRaises(ValueError):
                plan("east", SOURCE | delta, TARGET)
        for delta in [dict(source="foreign"), dict(target=str(UUID(int=0))),
                      dict(passwordMinimum=14), dict(existing=TARGET["existing"] * 2),
                      dict(existing=[dict(id=str(UUID(int=2)), realm="east")]),
                      dict(existing=[dict(id=TARGET["target"], realm="west")])]:
            with self.assertRaises(ValueError):
                plan("east", SOURCE, TARGET | delta)

    def test_offline(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp) / "private", Path(tmp) / "target"
            src.write_text(json.dumps(SOURCE))
            args = [sys.executable, "-B", "-m", "tools.migration.realms", "east", src, dst]
            for data in [None, "{", json.dumps(TARGET | {"secret": "private"})]:
                if data:
                    dst.write_text(data)
                result = subprocess.run(args, capture_output=True)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (1, b"", b'{"error":"realm refused"}\n'))
            dst.write_text(json.dumps(TARGET))
            self.assertEqual(json.loads(subprocess.check_output(args)),
                             {"realms": 1, "status": "review_required"})


if __name__ == "__main__":
    unittest.main()
