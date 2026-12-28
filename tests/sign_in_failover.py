"""The real sign-in service while its database primary dies under load (#293).

Two servers share one address in front of a primary with a synchronous standby.
Needs the same programs and packages as sign_in.py. Everything is synthetic.
"""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import contextlib
import json
import secrets
import subprocess
import sys
import threading
import time
import unittest

sys.dont_write_bytecode = True
from sign_in import CALLBACK, CHANGED, PASSWORD, ROOT, SERVER, Browser, run
from tools.rehearsal import Cluster, free_port, wait

PEOPLE = 6


class Node:
    """One server process. A Browser talks to it as if it were the balancer."""

    def __init__(self, cluster, settings):
        self.port = free_port()
        self.log = open(cluster.root / f"node-{self.port}.log", "wb")
        self.child = subprocess.Popen([SERVER], stdin=subprocess.DEVNULL, stderr=self.log, env=settings | {
            "AUTHIKA_BIND": f"127.0.0.1:{self.port}", "AUTHIKA_PUBLIC_URL": "http://127.0.0.1:9100",
            "AUTHIKA_SIGNING_KEYS": str(cluster.root / "keys"), "AUTHIKA_DRAIN_SECONDS": "0"})
        wait(self.ready, 15, "server")

    def ready(self):
        with contextlib.suppress(OSError):
            return Browser(self).request("GET", "/health/ready").status == 200
        return False

    def close(self):
        self.child.kill()
        self.child.wait()
        self.log.close()


class SignInFailover(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cluster = cluster = Cluster(replicas=0, cache=False)
        cls.addClassCleanup(cluster.close)
        directory = cluster.root / "keys/east"
        directory.mkdir(parents=True)
        run("openssl", "genpkey", "-quiet", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
            "-out", directory / "active.pem")
        secret = secrets.token_hex(16)
        cluster.sql(f"CREATE ROLE authika_app LOGIN PASSWORD '{secret}'")
        run("psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-v", "app=authika_app", "-f",
            ROOT / "deploy/postgres/app-role.sql", env=cluster.env | cluster._client("a", "authika"))
        cls.settings = {"SSL_CERT_FILE": str(cluster.root / "ca.pem"), "AUTHIKA_DATABASE_URL":
                        f"postgres://authika_app:{secret}@localhost:{cluster.endpoint.port}/authika?sslmode=verify-full"}
        cls.provision("realm", "east")
        cls.provision("client", "east", "web", CALLBACK)
        for i in range(PEOPLE):
            cls.provision("password", "east", f"user-{i}", password=PASSWORD)
        cls.nodes = []
        for _ in range(2):
            cls.nodes.append(Node(cluster, cls.settings))
            cls.addClassCleanup(cls.nodes[-1].close)

    @classmethod
    def provision(cls, *args, password=""):
        return run(SERVER, "provision", *args, input=password + "\n", env=cls.settings)

    def attempt(self, call, *args, **options):
        """Any reply, or None when the connection failed."""
        try:
            reply = call(*args, **options)
        except OSError:
            return None
        self.seen[reply.status] += 1
        return reply

    def enter(self, index):
        browser = Browser(self.nodes[index % 2])
        page = browser.authorize()
        self.assertEqual(browser.submit(page, login=f"user-{index}").status, 303)
        return browser

    def person(self, index, browser):
        """Works in one signed-in browser and records only what was confirmed."""
        turn = 0
        while not self.stop.is_set():
            turn += 1
            browser.stack = self.nodes[(index + turn) % 2]
            reply = self.attempt(browser.authorize)
            if reply is None or reply.status != 303:
                # An outage must never look like a lost session.
                if reply is not None and reply.status < 500:
                    self.wrong.append(("authorize", reply.status))
                time.sleep(0.05)
                continue
            code, verifier = reply.query()["code"], browser.verifier
            reply = self.attempt(browser.redeem, code)
            if reply is None or reply.status != 200:
                continue
            self.codes.append((code, verifier))
            tokens = reply.json()
            reply = self.attempt(browser.token, grant_type="refresh_token", refresh_token=tokens["refresh_token"])
            if reply is None or reply.status != 200:
                continue
            self.spent.append(tokens)
            tokens = reply.json()
            if turn % 2:
                self.live.append(tokens)
                continue
            reply = self.attempt(browser.request, "POST", "/realms/east/revoke",
                                 dict(client_id="web", token=tokens["refresh_token"]))
            if reply is not None and reply.status == 200:
                self.revoked.append(tokens)

    def ask(self, access):
        """The answers of both servers to six requests at the same time."""
        with ThreadPoolExecutor(6) as pool:
            return set(pool.map(lambda i: Browser(self.nodes[i % 2]).userinfo(access).status, range(6)))

    def statuses(self, tokens):
        with ThreadPoolExecutor(8) as pool:
            return Counter(pool.map(lambda item: Browser(self.nodes[item[0] % 2]).userinfo(item[1]["access_token"]).status,
                                    enumerate(tokens)))

    def test_confirmed_changes_survive(self):
        self.stop, self.seen = threading.Event(), Counter()
        self.live, self.revoked, self.spent, self.codes, self.wrong = [], [], [], [], []
        cluster = self.cluster
        # One after the other, because a server checks two passwords at a time.
        browsers = [self.enter(i) for i in range(PEOPLE)]
        with ThreadPoolExecutor(PEOPLE) as pool:
            work = [pool.submit(self.person, i, browser) for i, browser in enumerate(browsers)]
            try:
                wait(lambda: len(self.revoked) >= 30, 60, "load")
                self.assertEqual(set(self.seen), {200, 303})
                before = len(self.live), len(self.revoked)
                start = time.monotonic()
                cluster.endpoint.switch("stall")
                cluster.kill_database("a")
                known = self.live[0]["access_token"]
                self.assertEqual(self.ask(known), {503})
                refusal = time.monotonic() - start
                # A standby is not promoted yet, so it must not answer.
                cluster.endpoint.switch("pass", cluster.databases["b"][0])
                self.assertEqual(self.ask(known), {503})
                self.assertFalse(any(node.ready() for node in self.nodes))
                promoted = time.monotonic()
                cluster.promote("b")
                wait(lambda: all(node.ready() for node in self.nodes), 20, "readiness")
                count = len(self.revoked)
                wait(lambda: len(self.revoked) > count + 5, 30, "writes")
                recovery = time.monotonic() - promoted
                self.assertLess(recovery, 30)
            finally:
                self.stop.set()
        for each in work:
            each.result()
        self.assertEqual(self.wrong, [])
        self.assertEqual(self.statuses(self.live), {200: len(self.live)})
        self.assertEqual(self.statuses(self.revoked), {401: len(self.revoked)})
        # Used codes and refresh tokens stay used. Trying one ends its session.
        browser = Browser(self.nodes[0])
        for code, browser.verifier in self.codes[:20] + self.codes[-20:]:
            self.assertEqual(browser.redeem(code).status, 400)
        for tokens in self.spent[:20] + self.spent[-20:]:
            reply = browser.token(grant_type="refresh_token", refresh_token=tokens["refresh_token"])
            self.assertEqual(reply.status, 400)
        # The password survived too, and a wrong one is still refused.
        for node in self.nodes:
            browser = Browser(node)
            page = browser.authorize()
            self.assertEqual(browser.submit(page, login="user-0", password=CHANGED).status, 400)
            self.assertEqual(browser.submit(page, login="user-0").status, 303)
        print(json.dumps({"rehearsal": "sign_in_failover", "live": len(self.live), "revoked": len(self.revoked),
                          "before": before, "lost": 0, "refusal_seconds": round(refusal, 2),
                          "recovery_seconds": round(recovery, 2), "replies": {str(k): v for k, v in sorted(self.seen.items())}}))


if __name__ == "__main__":
    unittest.main(verbosity=2)
