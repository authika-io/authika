"""Offline checks for the exact Grafana file provider and bounded HTTP queries."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1] / "deploy/grafana"
PROVIDER = Path("provisioning/dashboards/authika.yaml")
DASHBOARD = Path("dashboards/http.json")
DATASOURCE = {"type": "prometheus", "uid": "authika-prometheus"}
TOTAL = 'sum(rate(authika_http_requests_total{job="authika"}[5m]))'
SUCCESS = 'sum(rate(authika_http_requests_total{job="authika",outcome="success"}[5m]))'
BUCKETS = 'sum by (le) (rate(authika_http_duration_seconds_bucket{job="authika"}[5m]))'
PANELS = {
    1: ("percentunit", [f'{SUCCESS} / ({TOTAL} > 0)']),
    2: ("percentunit", ['avg(up{job="authika"})']),
    3: ("s", [f'histogram_quantile(0.{q}, {BUCKETS})' for q in (50, 95, 99)]),
    4: ("short", ['sum(authika_http_in_flight{job="authika"})',
                  'max(authika_http_peak_in_flight{job="authika"})']),
    5: ("reqps", [TOTAL, 'sum(rate(authika_http_requests_total{job="authika",outcome="failure"}[5m]))']),
    6: ("short", ['count(up{job="authika"})', 'sum(up{job="authika"})']),
    7: ("percentunit", ['sum(authika_http_in_flight{job="authika"}) / sum(authika_http_capacity{job="authika"})',
                        'max(authika_http_in_flight{job="authika"} / authika_http_capacity{job="authika"})']),
    8: ("reqps", ['sum(rate(authika_http_shed_total{job="authika"}[5m]))']),
}


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("Duplicate setting")
    return dict(pairs)


def load(root):
    # The provider uses the JSON subset of YAML to avoid a YAML parser dependency.
    return tuple(json.loads((root / path).read_text(encoding="utf-8"), object_pairs_hook=unique)
                 for path in (PROVIDER, DASHBOARD))


class Grafana(unittest.TestCase):
    def validate(self, provider, board):
        self.assertEqual(provider, {"apiVersion": 1, "providers": [{
            "name": "authika-http", "orgId": 1, "folder": "Authika operations",
            "folderUid": "authika-operations", "type": "file", "disableDeletion": True,
            "allowUiUpdates": False, "updateIntervalSeconds": 60,
            "options": {"path": "/var/lib/grafana/dashboards/authika"},
        }]})
        self.assertIs(provider["providers"][0]["allowUiUpdates"], False)
        self.assertIs(provider["providers"][0]["disableDeletion"], True)
        self.assertEqual(board["uid"], "authika-http")
        self.assertIs(board["editable"], False)
        self.assertEqual(board["version"], 2)
        self.assertEqual(board["schemaVersion"], 39)
        self.assertEqual(board["links"], [])
        self.assertEqual(board["templating"], {"list": []})
        self.assertNotIn("annotations", board)
        self.assertEqual([panel["id"] for panel in board["panels"]], list(PANELS))
        occupied = set()
        for panel in board["panels"]:
            self.assertEqual(panel["type"], "timeseries")
            self.assertEqual(panel["datasource"], DATASOURCE)
            self.assertNotIn("links", panel)
            pos = panel["gridPos"]
            self.assertTrue(0 <= pos["x"] < pos["x"] + pos["w"] <= 24)
            self.assertTrue(0 <= pos["y"] < pos["y"] + pos["h"] <= 60)
            cells = {(x, y) for x in range(pos["x"], pos["x"] + pos["w"])
                     for y in range(pos["y"], pos["y"] + pos["h"])}
            self.assertTrue(cells.isdisjoint(occupied))
            occupied.update(cells)
            unit, expressions = PANELS[panel["id"]]
            defaults = panel["fieldConfig"]["defaults"]
            self.assertEqual(defaults["unit"], unit)
            self.assertEqual(defaults["noValue"], "No data")
            self.assertIs(defaults["custom"]["spanNulls"], False)
            self.assertEqual(panel["fieldConfig"]["overrides"], [])
            self.assertEqual([t["expr"] for t in panel["targets"]], expressions)
            for i, target in enumerate(panel["targets"]):
                self.assertEqual(target["datasource"], DATASOURCE)
                self.assertEqual(target["refId"], chr(65 + i))
                self.assertRegex(target["legendFormat"], r"^[A-Za-z0-9 ]+$")
                self.assertIs(target["range"], True)
                self.assertIs(target["instant"], False)

    def test_provisioned_files(self):
        self.assertEqual(set((ROOT / "dashboards").iterdir()), {ROOT / DASHBOARD})
        self.assertEqual(set((ROOT / PROVIDER.parent).iterdir()), {ROOT / PROVIDER})
        with ThreadPoolExecutor(4) as pool:
            copies = list(pool.map(load, [ROOT] * 4))
        for config in copies:
            self.validate(*config)
            self.assertEqual(config, copies[0])

    def test_reject_unsafe_configuration(self):
        for setting, value in (("allowUiUpdates", True), ("orgId", 2),
                               ("options", {"path": "/tmp"})):
            provider, board = load(ROOT)
            provider["providers"][0][setting] = value
            with self.assertRaises(AssertionError):
                self.validate(provider, board)
        for setting, value in (("datasource", {"uid": "other"}), ("expr", "up"),
                               ("expr", "vector(1)"), ("legendFormat", "{{instance}}")):
            provider, board = load(ROOT)
            board["panels"][0]["targets"][0][setting] = value
            with self.assertRaises(AssertionError):
                self.validate(provider, board)

    def test_missing_corrupt_and_restored_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for path in (PROVIDER, DASHBOARD):
                (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / PROVIDER).write_bytes((ROOT / PROVIDER).read_bytes())
            with self.assertRaises(FileNotFoundError):
                load(root)
            (root / DASHBOARD).write_text('{"uid": "first", "uid": "other"}')
            with self.assertRaises(ValueError):
                load(root)
            (root / DASHBOARD).write_bytes((ROOT / DASHBOARD).read_bytes())
            self.validate(*load(root))


if __name__ == "__main__":
    unittest.main()
