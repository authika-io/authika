"""Synthetic group relationships for the read-only migration planner."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True
from tools.migration.groups import map_groups


def ref(key, realm="east"):
    return dict(realm=realm, id=key)


def mapping(key):
    return dict(realm="east", source=key, target="new-" + key)


class Groups(unittest.TestCase):
    def setUp(self):
        scope = dict(version=1, snapshot=7, realm="east")
        self.child = dict(id="g2", name="private-name", parent=ref("g1"),
                          members=[ref("u2"), ref("u1")])
        self.root = dict(id="g1", name="root", parent=None, members=[])
        self.source = dict(scope, groups=[self.child, self.root])
        self.target = dict(scope, groups=[mapping("g1"), mapping("g2")],
                           users=[mapping("u1"), mapping("u2")])

    def plan(self):
        return map_groups("east", self.source, self.target)

    def test_scoped_plan_and_replay(self):
        before = json.dumps([self.source, self.target])
        with ThreadPoolExecutor(2) as pool:
            first, second = [job.result() for job in [pool.submit(self.plan) for _ in range(2)]]
        self.assertEqual(first, second)
        self.assertEqual(before, json.dumps([self.source, self.target]))
        root, child = first
        self.assertEqual((root.parent, root.members), (None, ()))
        self.assertEqual((child.realm, child.source, child.target), ("east", "g2", "new-g2"))
        self.assertEqual(child.parent, root.target)
        self.assertEqual(child.members, ("new-u1", "new-u2"))
        self.assertNotIn("private-name", repr(child))
        self.source["groups"].reverse()
        self.child["members"].reverse()
        self.assertEqual(first, self.plan())

    def test_invalid_edges_and_duplicate_names(self):
        for changes in (dict(parent=ref("g2")), dict(parent=ref("missing")),
                        dict(parent=ref("g1", "west")), dict(members=[ref("u1", "west")]),
                        dict(members=[ref("absent")]), dict(members=[ref("u1")] * 2),
                        dict(parent=None, name="ROOT"), dict(id="g1"), dict(name="../x"),
                        dict(members=[{}]), dict(secret="private")):
            self.source["groups"] = [self.root, self.child | changes]
            with self.assertRaises(ValueError):
                self.plan()
        self.source["groups"] = [self.child, self.root | dict(parent=ref("g2"))]
        with self.assertRaises(ValueError):
            self.plan()

    def test_reject_ambiguous_stale_or_foreign_targets(self):
        for changes in (dict(snapshot=8), dict(snapshot=True), dict(version=True),
                        dict(realm="west"), dict(groups=[mapping("g1")] * 2),
                        dict(users=[mapping("u1"), mapping("u2") | {"target": "new-u1"}]),
                        dict(users=[mapping("u1") | {"realm": "west"}, mapping("u2")])):
            with self.assertRaises(ValueError):
                map_groups("east", self.source, self.target | changes)

    def test_long_chain_and_unreachable_cycle(self):
        rows = [dict(id=str(i), name="name", parent=ref(str(i-1)) if i else None, members=[])
                for i in range(1500)]
        self.source["groups"] = rows
        self.target["groups"] = [mapping(row["id"]) for row in rows]
        self.assertEqual(len(self.plan()), len(rows))
        rows[100]["parent"] = ref("1499")
        with self.assertRaises(ValueError):
            self.plan()

    def test_redacted_command_and_missing_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp) / "source", Path(tmp) / "target"
            src.write_text(json.dumps(self.source))
            dst.write_text(json.dumps(self.target))

            def run(scope):
                return subprocess.run([sys.executable, "-B", "-m", "tools.migration.groups",
                                       scope, src, dst], cwd=ROOT, timeout=10,
                                      capture_output=True, text=True)

            result = run("east")
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stderr, "")
            self.assertEqual(json.loads(result.stdout), dict(status="review_required",
                                                             groups=2, nested=1, memberships=2))
            denied = run("west")
            dst.unlink()
            unavailable = run("east")
            src.write_text('{"realm":"east","realm":"private-name"}')
            dst.write_text(json.dumps(self.target))
            for result in (denied, unavailable, run("east")):
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr, '{"status":"blocked"}\n')


if __name__ == "__main__":
    unittest.main()
