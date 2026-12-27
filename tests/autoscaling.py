"""The chart's autoscaler under load, cooldown and database saturation.

Needs AUTHIKA_KIND_CONTEXT, the images named in tests/kube.py and a working
metrics API (metrics-server). The windows are shortened to finish in minutes.
"""
import json
from pathlib import Path
import sys
import time
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tests.helm import CHART, flags
from tests.kube import Lab, run, until

MAXIMUM = 4
SLOTS = 12


def saturate(slots):
    """Shell script that evicts other clients until its own sessions hold every slot.

    The evicting session connects first, while slots are still free. It prints
    the number of slots held. All sessions end by themselves after a minute.
    """
    held = "SELECT count(*) FROM pg_stat_activity WHERE application_name = 'holder'"
    evict = ("DO 'BEGIN FOR n IN 1..200 LOOP PERFORM pg_stat_clear_snapshot(); "
             f"EXIT WHEN ({held}) = {slots}; "
             "PERFORM pg_terminate_backend(pid) FROM pg_stat_activity "
             "WHERE backend_type = 'client backend' AND application_name <> 'holder'; "
             "PERFORM pg_sleep(0.05); END LOOP; END'")
    # Double the quotes inside the DO body, but not the ones around it.
    evict = "DO '" + evict[4:-1].replace("'", "''") + "'"
    return f"""export PGAPPNAME=holder PGUSER=postgres PGDATABASE=authika
rm -f /tmp/held
until [ -s /tmp/held ]; do
  psql -qAt -c "SELECT 'connected'" -c "{evict}" -c "{held}" -c 'SELECT pg_sleep(60)' > /tmp/held 2>/dev/null &
  sleep 0.5
done
for n in $(seq {slots - 1}); do
  (until psql -qc 'SELECT pg_sleep(60)'; do sleep 0.02; done) > /dev/null 2>&1 &
done
for n in $(seq 150); do
  [ "$(wc -l < /tmp/held)" -ge 2 ] && break
  sleep 0.1
done
sed -n 2p /tmp/held
"""


class Autoscaling(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Three of the slots are reserved for superusers, the role used here.
        cls.lab = Lab(settings=(f"max_connections={SLOTS}",))
        cls.addClassCleanup(cls.lab.close)
        run("helm", "install", "authika", CHART, "--kube-context", cls.lab.context,
            "-n", cls.lab.namespace, "--wait", "--timeout", "90s", *flags((
                "image.repository=authika-server", "image.tag=one", "image.pullPolicy=Never",
                "database.existingSecret=db", "database.caConfigMap=db-ca",
                "server.drainSeconds=2",
                # A tiny request lets health traffic stand for real load.
                "resources.requests.cpu=10m",
                "autoscaling.enabled=true", f"autoscaling.maxReplicas={MAXIMUM}",
                "autoscaling.minReplicas=2", "autoscaling.scaleUpPods=1",
                "autoscaling.scaleUpPeriodSeconds=15",
                "autoscaling.scaleDownStabilizationSeconds=30",
                "autoscaling.scaleDownPeriodSeconds=15")))

    def desired(self):
        return self.lab.get("deployment", "authika")["spec"]["replicas"]

    def utilization(self):
        for metric in self.lab.get("hpa", "authika")["status"].get("currentMetrics") or []:
            current = metric.get("containerResource", {}).get("current", {})
            if "averageUtilization" in current:
                return current["averageUtilization"]
        return None

    def watch(self, seconds, done):
        """Every distinct replica count with the time it first appeared."""
        start, seen = time.monotonic(), []
        while time.monotonic() - start < seconds:
            count = self.desired()
            if not seen or seen[-1][1] != count:
                seen.append((round(time.monotonic() - start), count))
            if done(count):
                break
            time.sleep(1)
        return seen

    def test_load_and_cooldown(self):
        lab = self.lab
        until(lambda: self.utilization() is not None, 90, "CPU samples")
        self.assertEqual(self.desired(), 2)

        burst = ("for n in 1 2 3 4; do while :; do wget -q -T 3 -O /dev/null "
                 "http://authika/health/ready || echo fail; done & done; echo started; wait")
        lab.client("load", burst)
        up = self.watch(120, lambda count: count == MAXIMUM)
        peak = self.utilization()
        with self.subTest("scales one pod at a time up to the bound"):
            self.assertEqual([count for _, count in up], [2, 3, 4])
            until(lambda: len(lab.ready("authika")) == MAXIMUM, 30, "every replica")
            # Load is still running and above target, yet the bound holds.
            time.sleep(16)
            self.assertEqual(self.desired(), MAXIMUM)

        lab.k("delete", "pod", "load", "--now")
        down = self.watch(150, lambda count: count == 2)
        with self.subTest("waits, then releases one pod at a time"):
            self.assertEqual([count for _, count in down], [4, 3, 2])
            self.assertGreaterEqual(down[1][0], 25)
        print(json.dumps({"scale_up": up, "peak_cpu_percent": peak, "scale_down": down}))

    def test_database_saturation(self):
        lab = self.lab
        until(lambda: self.desired() == len(lab.ready("authika")) == 2, 90, "two replicas")
        restarts = lab.restarts("authika")
        # Own every slot before replacing pods. Otherwise a replacement can win
        # the slot that an old pod gives back and become ready.
        held = lab.k("exec", "deployment/db", "--", "sh", "-c", saturate(SLOTS)).stdout
        self.assertEqual(held.strip(), str(SLOTS))
        for pod in lab.pods("authika"):
            lab.k("delete", "pod", pod["metadata"]["name"], "--wait=false")
        with self.subTest("saturation does not add pods"):
            until(lambda: not lab.ready("authika"), 30, "failed readiness")
            during = self.watch(15, lambda _: False)
            self.assertEqual([count for _, count in during], [2])
            # Replacements stayed out of service for the whole window.
            self.assertEqual(len(lab.ready("authika")), 0)
        with self.subTest("recovers once slots return"):
            until(lambda: len(lab.ready("authika")) == 2, 90, "recovery")
            self.assertLessEqual(lab.restarts("authika"), restarts)


if __name__ == "__main__":
    unittest.main()
