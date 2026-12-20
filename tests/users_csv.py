"""Synthetic offline CSV adapter checks."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True
from tools.migration.preview import LIMIT, preview
from tools.migration.users_csv import Rejected, export_users, import_users


HEADER = b"realm,snapshot,id,username\r\n"
CSV = HEADER + b"east,3,01,Alice\r\n"


def convert(mode, raw):
    return subprocess.run(
        [sys.executable, "-B", "-m", "tools.migration.users_csv", mode, "east", "3"],
        cwd=ROOT, input=raw, capture_output=True, check=False,
    )


class Users(unittest.TestCase):
    def test_roundtrip_preview(self):
        result = convert("import", CSV.replace(b"Alice", b'"Alice"'))
        self.assertEqual(result.returncode, 0)
        source = json.loads(result.stdout)
        self.assertEqual(preview(source, dict(version=1, snapshot=3, clients=[])),
                         {"records": 1, "errors": []})
        self.assertEqual(convert("export", result.stdout).stdout, CSV)

    def test_invalid_input(self):
        for raw in [HEADER, b"\xef\xbb\xbf" + CSV, CSV + b"\xff", CSV + b'"open',
                    CSV + b"\n", CSV + b"west,3,2,Bob", CSV + b"east,4,2,Bob",
                    CSV + b"east,3,2,Bob,extra", CSV + b"east,3,2,alice",
                    CSV + b"east,3,01,Bob", b"x" * (LIMIT + 1)]:
            with self.subTest(raw=raw[:40]), self.assertRaises(Rejected):
                import_users(raw, "east", 3)
        with self.assertRaises(Rejected):
            import_users(CSV, "east", True)

    def test_formula_defense_both_directions(self):
        for marker in ["=1", "+1", "-1", "@test", " =1", "\t=1", "\r=1", "\n=1",
                       "＝1", "x;=1", "x\x00", "x" * 129]:
            for key, cell in [("id", b"01"), ("value", b"Alice")]:
                with self.subTest(marker=marker, key=key):
                    with self.assertRaises(Rejected):
                        import_users(CSV.replace(cell, f'"{marker}"'.encode()), "east", 3)
                    source = import_users(CSV, "east", 3)
                    source["rows"][0][key] = marker
                    with self.assertRaises(Rejected):
                        export_users(source, "east", 3)

    def test_redacted_no_partial_output(self):
        result = convert("import", CSV + b"east,3,private,ALICE")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(json.loads(result.stderr), {"error": "duplicate user", "record": 2})
        for raw in [b'{"private":1,"private":2}', b'{"private":', b"[" * 2000]:
            result = convert("export", raw)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, b"")
            self.assertNotIn(b"private", result.stderr)

    def test_export_scope_and_schema(self):
        source = import_users(CSV, "east", 3)
        for realm, revision in [("west", 3), ("east", 2), ("@east", 3)]:
            with self.assertRaises(Rejected):
                export_users(source, realm, revision)
        for change in [dict(kind="role"), dict(realm="west"), dict(password="secret"), {}]:
            item = source["rows"][0] | change
            with self.assertRaises(Rejected):
                export_users(source | {"rows": source["rows"] + [item]}, "east", 3)

    def test_concurrent_independent_realms(self):
        def roundtrip(realm):
            raw = CSV.replace(b"east", realm.encode())
            return export_users(import_users(raw, realm, 3), realm, 3) == raw

        with ThreadPoolExecutor(4) as pool:
            self.assertTrue(all(pool.map(roundtrip, ["east", "west"] * 8)))

    def test_record_and_output_limits(self):
        for count, suffix in [(10001, ""), (6000, "x" * 120)]:
            raw = HEADER + "".join(f"east,3,{i},u{i}{suffix}\n" for i in range(count)).encode()
            self.assertLess(len(raw), LIMIT)
            with self.assertRaises(Rejected):
                import_users(raw, "east", 3)


if __name__ == "__main__":
    unittest.main()
