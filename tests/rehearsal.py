"""Scaling, outage and failover rehearsals over real local processes.

Needs PostgreSQL 16 or newer server programs, redis-server, openssl and the
replica example. Each class owns its cluster, so classes can run in parallel.
"""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import threading
import time
import unittest
import uuid

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.rehearsal import Balancer, Cluster, journey, session_path, wait


def record(name, **evidence):
    print(json.dumps({"rehearsal": name, **evidence}, sort_keys=True), flush=True)


class Rehearsal(unittest.TestCase):
    delay = 0.0

    @classmethod
    def setUpClass(cls):
        cls.cluster = Cluster(delay=cls.delay)
        cls.addClassCleanup(cls.cluster.close)
        cls.tenant = cls.cluster.tenant()

    def setUp(self):
        self.nodes = self.cluster.replicas

    def everywhere(self, method, path):
        with ThreadPoolExecutor(len(self.nodes)) as pool:
            return [r[:2] for r in pool.map(lambda n: n.call(method, path), self.nodes)]

    def statuses(self, method, path):
        return [status for status, _ in self.everywhere(method, path)]

    def issue(self, node=0):
        path = session_path(self.tenant)
        self.assertEqual(self.nodes[node].call("POST", path)[0], 200)
        return path


class Scaling(Rehearsal):
    """#249 and #250."""

    def test_rolling_restart_drops_nothing(self):
        balancer = Balancer(self.nodes)
        self.addCleanup(balancer.close)
        stop, served, failures, lock = threading.Event(), Counter(), Counter(), threading.Lock()
        survivor = self.issue()

        def call(method, path):
            result = balancer.call(method, path)
            with lock:
                served[result[2]] += 1
            return result

        def load():
            while not stop.is_set():
                failed = journey(call, session_path(self.tenant))
                if failed:
                    with lock:
                        failures[failed] += 1
        with ThreadPoolExecutor(6) as pool:
            for _ in range(6):
                pool.submit(load)
            try:
                time.sleep(2)
                steady = dict(served)
                for node in self.nodes:
                    self.assertEqual(node.stop(), 0)
                    node.start()
                    wait(lambda: node in balancer.ready, 5, "rejoin")
            finally:
                stop.set()
        self.assertEqual(failures, {})
        fair = sum(steady.values()) / 3
        for node in self.nodes:
            self.assertGreater(steady[node.name], fair * 0.7, steady)
            self.assertLess(steady[node.name], fair * 1.3, steady)
        # Every process that knew this session has been replaced.
        self.assertEqual(self.statuses("GET", survivor), [200] * 3)
        record("rolling_restart", requests=sum(served.values()), failures=0, steady=steady)

    def test_one_winner_across_nodes(self):
        for version in range(10):
            if version == 0:
                path = self.issue()
            race = self.statuses("PUT", f"{path}/{version}")
            self.assertEqual(sorted(race), [200, 401, 401])
            self.assertEqual(self.everywhere("GET", path), [(200, str(version + 1))] * 3)
        with ThreadPoolExecutor(2) as pool:
            pool.submit(self.nodes[0].call, "PUT", f"{path}/10")
            self.assertEqual(pool.submit(self.nodes[1].call, "DELETE", path).result()[0], 200)
        self.assertEqual(self.statuses("GET", path), [401] * 3)
        self.assertEqual(self.statuses("PUT", f"{path}/11"), [401] * 3)

    def test_user_revocation_reaches_all_nodes_and_one_realm(self):
        other = session_path(self.cluster.tenant())
        self.assertEqual(self.nodes[0].call("POST", other)[0], 200)
        realm, user = self.cluster.tenant()
        paths = [f"/sessions/{realm}/{uuid.uuid4()}/{user}" for _ in range(5)]
        for path in paths:
            self.assertEqual(self.nodes[0].call("POST", path)[0], 200)
        self.assertEqual(self.nodes[1].call("DELETE", f"/users/{realm}/{user}")[:2], (200, "5"))
        for path in paths:
            self.assertEqual(self.statuses("GET", path), [401] * 3)
        self.assertEqual(self.statuses("GET", other), [200] * 3)
        # A valid session identifier under another realm or user is refused.
        session = other.split("/")[3]
        self.assertEqual(self.statuses("GET", f"/sessions/{realm}/{session}/{user}"), [401] * 3)

    def test_policy_publication(self):
        path = f"/policies/{self.tenant[0]}/{uuid.uuid4()}"
        self.assertEqual(self.nodes[0].call("PUT", f"{path}/-1/18")[0], 200)
        self.assertEqual(self.everywhere("GET", path), [(200, "0 18")] * 3)
        for revision in range(5):
            race = self.statuses("PUT", f"{path}/{revision}/{20 + revision}")
            self.assertEqual(sorted(race), [200, 409, 409])
            self.assertEqual(self.everywhere("GET", path), [(200, f"{revision + 1} {20 + revision}")] * 3)


class Outages(Rehearsal):
    """#245 and #280."""

    def outage(self, mode):
        path, lost = self.issue(), self.issue(1)
        self.cluster.endpoint.switch(mode)
        start = time.monotonic()
        self.assertEqual(self.statuses("GET", path), [503] * 3)
        self.assertEqual(self.statuses("PUT", f"{path}/0"), [503] * 3)
        self.assertEqual(self.statuses("DELETE", path), [503] * 3)
        self.assertEqual(self.statuses("GET", "/health/ready"), [503] * 3)
        self.assertEqual(self.statuses("GET", "/health/live"), [200] * 3)
        # Four bounded steps. No request may hang on a silent network.
        refused = time.monotonic() - start
        self.assertLess(refused, 10)
        # An operator revokes through another route during the outage.
        realm, session, user = lost.split("/")[2:]
        self.assertEqual(self.cluster.sql(
            f"SELECT change_session('{realm}','{session}','{user}','web',0,true)"), "t")
        self.cluster.endpoint.switch("pass")
        recovered = wait(lambda: self.statuses("GET", path) == [200] * 3, 10, "recovery")
        self.assertEqual(self.statuses("GET", lost), [401] * 3)
        wait(lambda: self.statuses("GET", "/health/ready") == [200] * 3, 10, "readiness")
        record("database_" + mode, four_refusals_seconds=round(refused, 2),
               recovery_seconds=round(recovered, 2))

    def test_database_resets(self):
        self.outage("refuse")

    def test_database_goes_silent(self):
        self.outage("stall")

    def test_cache_loss_stops_policy_reads_only(self):
        policy, path = f"/policies/{self.tenant[0]}/{uuid.uuid4()}", self.issue()
        self.nodes[0].call("PUT", f"{policy}/-1/18")
        self.assertEqual(self.everywhere("GET", policy), [(200, "0 18")] * 3)
        self.cluster.stop_cache()
        self.assertEqual(self.statuses("GET", policy), [503] * 3)
        self.assertEqual(self.statuses("GET", path), [200] * 3)
        # Publication commits in PostgreSQL. Only the eviction is lost.
        self.assertEqual(self.nodes[0].call("PUT", f"{policy}/0/22")[0], 200)
        self.cluster.start_cache()
        recovered = wait(lambda: self.statuses("GET", policy) == [200] * 3, 5, "cache recovery")
        self.assertEqual(self.everywhere("GET", policy), [(200, "1 22")] * 3)
        record("cache_loss", recovery_seconds=round(recovered, 2))

    def test_node_crash_keeps_sessions(self):
        path = self.issue(2)
        self.nodes[2].stop(kill=True)
        for node in self.nodes[:2]:
            self.assertEqual(node.call("GET", path)[0], 200)
        self.assertEqual(self.nodes[2].call("GET", path)[0], 0)
        self.assertEqual(self.nodes[0].call("DELETE", path)[0], 200)
        self.nodes[2].start()
        self.assertEqual(self.nodes[2].call("GET", path)[0], 401)


class Failover(Rehearsal):
    """#248 and #293. The primary's host disappears under write load."""

    def test_acknowledged_changes_survive(self):
        stop, lock = threading.Event(), threading.Lock()
        live, revoked, wrong = set(), set(), []

        def load(node):
            while not stop.is_set():
                kept, ended = session_path(self.tenant), session_path(self.tenant)
                # Record a change only after its success response.
                if node.call("POST", kept)[0] == 200:
                    with lock:
                        live.add(kept)
                if node.call("POST", ended)[0] == 200 and node.call("DELETE", ended)[0] == 200:
                    with lock:
                        revoked.add(ended)
                    if node.call("GET", ended)[0] == 200:
                        wrong.append(ended)
        with ThreadPoolExecutor(6) as pool:
            for i in range(6):
                pool.submit(load, self.nodes[i % 3])
            try:
                time.sleep(2)
                start = time.monotonic()
                self.cluster.endpoint.switch("stall")
                self.cluster.kill_database("a")
                standby = self.cluster.databases["b"][0]
                # Routing to a standby too early must not serve anything.
                self.cluster.endpoint.switch("pass", standby)
                sample = next(iter(live))
                early = self.statuses("GET", sample) + self.statuses("GET", "/health/ready")
                self.assertEqual(set(early), {503})
                self.cluster.promote("b")
                wait(lambda: self.statuses("GET", "/health/ready") == [200] * 3, 20, "failover")
                recovery = time.monotonic() - start
                before = len(revoked)
                time.sleep(1)
            finally:
                stop.set()
        self.assertGreater(len(revoked), before, "writes did not resume")
        self.assertEqual(wrong, [])

        def check(item):
            path, node = item
            return node.call("GET", path)[0]
        for paths, expected in ((live, 200), (revoked, 401)):
            with ThreadPoolExecutor(8) as pool:
                answers = Counter(pool.map(check, zip(sorted(paths), self.nodes * len(paths))))
            self.assertEqual(answers, {expected: len(paths)})
        record("failover", acknowledged_issued=len(live), acknowledged_revoked=len(revoked), lost=0,
               outage_seconds=round(recovery, 2))


class SessionPromotion(unittest.TestCase):
    """#293. Reuse user, client and session identifiers in two independent realms."""

    def test_consumed_versions_and_revocations_survive_promotion(self):
        with Cluster(replicas=0) as cluster:
            east, user = cluster.tenant()
            west, session = uuid.uuid4(), uuid.uuid4()
            cluster.sql(f"""
                INSERT INTO realms(id,slug) VALUES ('{west}','{west}');
                INSERT INTO users(realm_id,id,login) VALUES ('{west}','{user}','synthetic');
                INSERT INTO public_clients(realm_id,client_id) VALUES ('{west}','web');
                INSERT INTO auth_sessions
                    (realm_id,session_id,user_id,client_id,issued_at,last_activity,idle_seconds,expires_at)
                SELECT realm_id,'{session}',id,'web',now(),now(),300,now()+interval '1 hour'
                  FROM users WHERE realm_id IN ('{east}','{west}') AND id='{user}';
            """)

            def refresh(realm, version, database="b"):
                return cluster.sql(
                    f"SELECT change_session('{realm}','{session}','{user}','web',{version},false)",
                    database)

            def state(realm):
                # Checking the stored row as well as eligibility distinguishes
                # a durable denial from a session that was simply lost.
                return cluster.sql(f"""
                    SELECT s.version, s.revoked, a.session_id IS NOT NULL
                      FROM auth_sessions s LEFT JOIN active_sessions a
                        USING (realm_id, session_id, user_id, client_id)
                     WHERE s.realm_id='{realm}' AND s.session_id='{session}' AND s.user_id='{user}'
                """, "b")

            self.assertEqual(refresh(east, 0, "a"), "t")
            revoke = f"SELECT change_session('{west}','{session}','{user}','web',0,true)"
            self.assertEqual(cluster.sql(revoke), "t")
            cluster.kill_database("a")
            self.assertEqual(cluster.sql("SELECT pg_is_in_recovery()", "b"), "t")
            cluster.promote("b")
            self.assertEqual(cluster.sql("SELECT pg_is_in_recovery()", "b"), "f")
            self.assertEqual(state(east), "1|f|t")
            self.assertEqual(state(west), "1|t|f")
            self.assertEqual(refresh(east, 0), "f")
            self.assertEqual(refresh(west, 1), "f")
            # Retry a revocation whose result a client might not have received.
            self.assertEqual(cluster.sql(revoke, "b"), "t")
            with ThreadPoolExecutor(3) as pool:
                results = list(pool.map(lambda _: refresh(east, 1), range(3)))
            self.assertCountEqual(results, ["t", "f", "f"])
            self.assertEqual(state(east), "2|f|t")
            self.assertEqual(state(west), "1|t|f")
            record("session_promotion", realms=2, refresh_winners=results.count("t"),
                   stale_refresh_accepted=False, revoked_session_active=False)


class Regions(Rehearsal):
    """#251. A second region reads and writes across a slow link."""
    delay = 0.02

    def test_distance_and_replica_lag(self):
        self.cluster.add_standby("far")
        path = self.issue()
        far = f"SELECT count(*) FROM active_sessions WHERE session_id='{path.split('/')[3]}'"
        # Freeze the remote copy while it still shows the session as active.
        wait(lambda: self.cluster.sql(far, "far") == "1", 10, "replication")
        self.cluster.sql("SELECT pg_wal_replay_pause()", "far")
        samples = []
        for _ in range(20):
            start = time.monotonic()
            self.assertEqual(self.nodes[0].call("GET", path)[0], 200)
            samples.append(time.monotonic() - start)
        self.assertEqual(self.nodes[0].call("DELETE", path)[0], 200)
        self.assertEqual(self.cluster.sql(far, "far"), "1")
        # A local read in the far region could not know about the revocation,
        # so a node routed there refuses to answer instead.
        self.cluster.endpoint.switch("pass", self.cluster.databases["far"][0])
        self.assertEqual(self.statuses("GET", path), [503] * 3)
        self.cluster.endpoint.switch("pass", self.cluster.databases["a"][0])
        self.assertEqual(self.statuses("GET", path), [401] * 3)
        median = sorted(samples)[10] * 1000
        self.assertGreater(median, 80)
        record("cross_region", round_trip_ms=40, authorize_median_ms=round(median), stale_replica_served=False)


if __name__ == "__main__":
    unittest.main()
