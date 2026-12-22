import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.migration.attributes import map_attributes


def source(attrs):
    return dict(version=1, snapshot=3, realm="east",
                users=[{"id": "u1", "attributes": attrs}, {"id": "u2"}])


class Attributes(unittest.TestCase):
    def test_scoped_profile(self):
        data = source({"displayName": [" Aster "], "department": ["é" * 32],
                       "supportReference": ["REF-3"]})
        for _ in range(2):
            self.assertEqual(map_attributes("east", 3, data), {
                ("east", "u1"): dict(display_label="Aster", department="é" * 32,
                                       support_reference="REF-3"),
                ("east", "u2"): {}})
        self.assertEqual(data["users"][0]["attributes"]["displayName"], [" Aster "])
        for realm, revision in (("west", 3), ("east", 4), ("east", True)):
            with self.assertRaises(ValueError):
                map_attributes(realm, revision, data)
        data["users"].append({"id": "u1"})
        with self.assertRaises(ValueError):
            map_attributes("east", 3, data)

    def test_reject_entire_export(self):
        for attrs in [None, {"roles": ["admin"]}, {"sub": ["u1"]}, {"credentials": []},
                      {"department": ["é" * 33]}, {"supportReference": ["A B"]},
                      {"supportReference": ["a" * 33]}, {"department": [" bad"]},
                      *({"displayName": item} for item in
                        (None, [], [1], ["a", "b"], [" "], ["a\n"], ["x" * 129]))]:
            with self.assertRaises(ValueError):
                map_attributes("east", 3, source(attrs))

    def test_redacted_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "private"
            args = [sys.executable, "-B", "-m", "tools.migration.attributes", "east", "3", path]
            for content in [None, '{"private":', '{"version":1,"version":1}',
                            json.dumps(source({"secret": ["private"]}))]:
                if content:
                    path.write_text(content)
                run = subprocess.run(args, capture_output=True)
                self.assertEqual((run.returncode, run.stdout, run.stderr),
                                 (1, b"", b'{"error":"mapping refused"}\n'))
            path.write_text(json.dumps(source({"displayName": ["private"]})))
            self.assertEqual(json.loads(subprocess.check_output(args)), {"users": 2, "fields": 1})


if __name__ == "__main__":
    unittest.main()
