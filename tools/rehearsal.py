"""Disposable loopback cluster for failure rehearsals and capacity reports.

Runs a TLS PostgreSQL primary with one synchronous standby, a TLS cache, a
switchable database endpoint and several replica processes. Everything is
synthetic, lives in a private temporary directory and ends with the process.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import http.client
import itertools
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from .benchmark import quantiles

ROOT = Path(__file__).resolve().parents[1]


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def wait(check, seconds, what):
    """Poll until check is true and return the elapsed seconds."""
    start = time.monotonic()
    while not check():
        if time.monotonic() - start > seconds:
            raise TimeoutError(what)
        time.sleep(0.02)
    return time.monotonic() - start


def postgres_bin():
    installed = sorted(Path("/usr/lib/postgresql").glob("*/bin"), key=lambda p: int(p.parent.name))
    found = Path(os.environ.get("PG_BIN") or (installed[-1] if installed else "missing"))
    if not (found / "initdb").is_file():
        raise RuntimeError("Set PG_BIN to a directory with PostgreSQL server programs")
    return found


class Link:
    def __init__(self, near, far):
        self.ends, self.silent = (near, far), threading.Event()

    def reset(self):
        for end in self.ends:
            try:
                end.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class Endpoint:
    """A stable address in front of the current primary.

    pass forwards, refuse resets and stall keeps sockets open but silent, like
    a host that lost power. A delay in seconds holds each chunk to imitate the
    distance between regions.
    """

    def __init__(self, target, delay=0.0):
        self.target, self.mode, self.delay = target, "pass", delay
        self.listener = socket.create_server(("127.0.0.1", 0), backlog=128)
        self.port = self.listener.getsockname()[1]
        self.links, self.held, self.lock = set(), [], threading.Lock()
        threading.Thread(target=self._accept, daemon=True).start()

    def switch(self, mode, target=None):
        with self.lock:
            self.mode, self.target = mode, target or self.target
            links, self.links = self.links, set()
            for link in links:
                # Sockets from a dead host stay silent after the switch.
                link.silent.set() if mode == "stall" else link.reset()

    def _accept(self):
        while True:
            try:
                near, _ = self.listener.accept()
            except OSError:
                return
            with self.lock:
                if self.mode == "stall":
                    self.held.append(near)
                    continue
                if self.mode == "refuse":
                    near.close()
                    continue
                try:
                    far = socket.create_connection(("127.0.0.1", self.target), timeout=2)
                except OSError:
                    near.close()
                    continue
                far.settimeout(None)
                link = Link(near, far)
                self.links.add(link)
            for end in link.ends:
                end.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threading.Thread(target=self._pump, args=(link,), daemon=True).start()

    def _pump(self, link):
        near, far = link.ends
        try:
            while True:
                for source in select.select([near, far], [], [])[0]:
                    data = source.recv(65536)
                    if link.silent.is_set():
                        self.held.append(near)
                        return
                    if not data:
                        return
                    if self.delay:
                        time.sleep(self.delay)
                    (far if source is near else near).sendall(data)
        except (OSError, ValueError):
            pass
        finally:
            far.close()
            if not link.silent.is_set():
                near.close()
            with self.lock:
                self.links.discard(link)

    def close(self):
        self.listener.close()
        self.switch("refuse")
        for near in self.held:
            near.close()


def request(port, method, path, timeout=6):
    """Return status, body and serving replica. Status 0 is a transport failure."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        connection.request(method, path, headers={"Connection": "close"})
        with connection.getresponse() as response:
            body = response.read(256).decode()
            return response.status, body, response.getheader("x-replica")
    except (OSError, http.client.HTTPException):
        return 0, "", None
    finally:
        connection.close()


class Replica:
    def __init__(self, cluster, name):
        self.cluster, self.name, self.port, self.child = cluster, name, free_port(), None
        self.start()

    def start(self):
        cluster = self.cluster
        env = {
            "REPLICA_BIND": f"127.0.0.1:{self.port}", "REPLICA_NAME": self.name,
            "REPLICA_DATABASE_URL": cluster.url(cluster.endpoint.port),
            "REPLICA_CACHE_PORT": str(cluster.cache_port),
            "REPLICA_CACHE_CA": str(cluster.root / "ca.pem"),
            "REPLICA_CACHE_PASSWORD": cluster.password,
            "SSL_CERT_FILE": str(cluster.root / "ca.pem"), "AUTHIKA_DRAIN_SECONDS": "1",
        }
        self.child = subprocess.Popen([cluster.binary], env=env, stdin=subprocess.DEVNULL,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.startup = wait(lambda: self.call("GET", "/health/ready")[0] == 200, 15, "replica start")

    def call(self, method, path):
        return request(self.port, method, path)

    def stop(self, kill=False):
        if self.child.poll() is None:
            self.child.kill() if kill else self.child.terminate()
        return self.child.wait(timeout=15)


class Balancer:
    """Round robin over replicas that pass readiness, checked every 100 ms."""

    def __init__(self, replicas):
        self.replicas, self.ready = replicas, list(replicas)
        self.turn, self.stopped = itertools.count(), threading.Event()
        self.thread = threading.Thread(target=self._check, daemon=True)
        self.thread.start()

    def _check(self):
        while not self.stopped.wait(0.1):
            self.ready = [r for r in self.replicas if r.call("GET", "/health/ready")[0] == 200]

    def call(self, method, path):
        ready = self.ready
        if not ready:
            return 503, "", None
        return ready[next(self.turn) % len(ready)].call(method, path)

    def close(self):
        self.stopped.set()
        self.thread.join()


class Cluster:
    def __init__(self, replicas=3, delay=0.0, profile=None, cache=True):
        self.binary = ROOT / "target" / (profile or os.environ.get("REHEARSAL_PROFILE", "debug")) / "examples/replica"
        if replicas and not self.binary.is_file():
            raise RuntimeError("Build it first: cargo build --locked -p authika-server --example replica")
        self.bin, self.password = postgres_bin(), secrets.token_hex(16)
        # PostgreSQL refuses to run as root, so drop to its packaged account.
        self.account = {"user": "postgres", "group": "postgres", "extra_groups": []} if os.geteuid() == 0 else {}
        self.root = Path(tempfile.mkdtemp(prefix="authika-rehearsal-"))
        # Keep libpq away from the operator's own client certificates.
        self.env = {"PATH": os.environ["PATH"], "HOME": str(self.root / "pg"), "LC_ALL": "C"}
        self.databases, self.replicas, self.cache, self.endpoint = {}, [], None, None
        try:
            self.root.chmod(0o755)
            self._certificates()
            self._databases()
            self.cache_port = free_port()
            if cache:
                self.start_cache()
            self.endpoint = Endpoint(self.databases["a"][0], delay)
            with ThreadPoolExecutor(max(replicas, 1)) as pool:
                self.replicas = list(pool.map(lambda i: Replica(self, f"node-{i}"), range(replicas)))
        except BaseException:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        for replica in self.replicas:
            replica.stop(kill=True)
        if self.endpoint:
            self.endpoint.close()
        if self.cache:
            self.cache.kill()
            self.cache.wait()
        for name in list(self.databases):
            self.kill_database(name)
        shutil.rmtree(self.root, ignore_errors=True)

    def _run(self, *args, **options):
        result = subprocess.run([str(a) for a in args], capture_output=True, text=True,
                                timeout=60, cwd=self.root, **{"env": self.env, **options})
        if result.returncode:
            raise RuntimeError(f"{Path(str(args[0])).name} failed: {result.stderr.strip()[-300:]}")
        return result.stdout.strip()

    def _certificates(self):
        key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
        (self.root / "leaf.ext").write_text("subjectAltName=DNS:localhost\n")
        self._run("openssl", "req", "-x509", *key, "-keyout", "ca.key", "-out", "ca.pem",
                  "-days", "2", "-subj", "/CN=synthetic-ca")
        self._run("openssl", "req", *key, "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", "/CN=localhost")
        self._run("openssl", "x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                  "-out", "leaf.pem", "-days", "2", "-extfile", "leaf.ext")

    def url(self, port):
        return f"postgres://postgres:{self.password}@localhost:{port}/authika"

    def _databases(self):
        home = self.root / "pg"
        home.mkdir(mode=0o700)
        for name in ("leaf.pem", "leaf.key"):
            shutil.copy(self.root / name, home / name)
        (home / "leaf.key").chmod(0o600)
        (home / "pass").write_text(self.password)
        if self.account:
            for path in (home, *home.iterdir()):
                shutil.chown(path, "postgres", "postgres")
        self._run(self.bin / "initdb", "-D", home / "a", "-U", "postgres", "--auth=scram-sha-256",
                  "--pwfile", home / "pass", "--no-sync", "-E", "UTF8", "--locale=C", **self.account)
        (home / "a/pg_hba.conf").write_text("hostssl all all 127.0.0.1/32 scram-sha-256\n"
                                            "hostssl replication all 127.0.0.1/32 scram-sha-256\n")
        with (home / "a/postgresql.conf").open("a") as conf:
            conf.write(f"""
listen_addresses='127.0.0.1'
unix_socket_directories=''
ssl=on
ssl_cert_file='{home}/leaf.pem'
ssl_key_file='{home}/leaf.key'
shared_buffers=32MB
max_connections=60
wal_level=replica
hot_standby=on
""")
        self.start_database("a", free_port())
        self.sql("CREATE DATABASE authika", database="postgres")
        env = {**self.env, **self._client("a", "authika")}
        self._run("sh", ROOT / "tools/migrate.sh", env=env)
        self.sql((ROOT / "examples/authentication/client-policies.sql").read_text())
        self.add_standby("b")
        self.sql("ALTER SYSTEM SET synchronous_standby_names='b'")
        self.sql("SELECT pg_reload_conf()")
        wait(lambda: self.sql("SELECT sync_state FROM pg_stat_replication") == "sync", 10, "sync standby")

    def add_standby(self, name):
        source, home = self.databases["a"][0], self.root / "pg"
        target = f"host=localhost port={source} user=postgres password={self.password} " \
                 f"application_name={name} sslmode=verify-full sslrootcert={self.root}/ca.pem"
        self._run(self.bin / "pg_basebackup", "-D", home / name, "-R", "-X", "stream", "-c", "fast",
                  "--no-sync", "-d", target, **self.account)
        self.start_database(name, free_port())

    def start_database(self, name, port):
        child = subprocess.Popen([self.bin / "postgres", "-D", self.root / "pg" / name, "-p", str(port)],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, cwd=self.root / "pg", env=self.env,
                                 **self.account)
        self.databases[name] = port, child
        wait(lambda: self._sql(name, "SELECT 1", "postgres").returncode == 0, 20, "database start")

    def kill_database(self, name):
        """Lose the whole server at once, without a shutdown checkpoint."""
        _, child = self.databases.pop(name)
        listed = Path(f"/proc/{child.pid}/task/{child.pid}/children")
        backends = listed.read_text().split() if listed.exists() else []
        for pid in (child.pid, *map(int, backends)):
            try:
                os.kill(pid, 9)
            except ProcessLookupError:
                pass
        child.wait()

    def promote(self, name):
        self.sql("SELECT pg_promote()", name)
        # The lost peer cannot acknowledge. Run alone until it is rebuilt.
        self.sql("ALTER SYSTEM SET synchronous_standby_names=''", name)
        self.sql("SELECT pg_reload_conf()", name)

    def _client(self, name, database):
        return {"PGHOST": "localhost", "PGPORT": str(self.databases[name][0]), "PGUSER": "postgres",
                "PGPASSWORD": self.password, "PGDATABASE": database, "PGSSLMODE": "verify-full",
                "PGSSLROOTCERT": str(self.root / "ca.pem")}

    def _sql(self, name, statement, database):
        return subprocess.run(["psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-c", statement],
                              env={**self.env, **self._client(name, database)}, capture_output=True,
                              text=True, timeout=30)

    def sql(self, statement, name="a", database="authika"):
        result = self._sql(name, statement, database)
        if result.returncode:
            raise RuntimeError(result.stderr.strip()[-300:])
        return result.stdout.strip()

    def start_cache(self):
        rules = "on resetkeys resetchannels -@all +auth +eval +get +set +del +pttl +time"
        (self.root / "users.acl").write_text(
            f"user default off\nuser blue {rules} ~authika:blue:* >{self.password}\n")
        self.cache = subprocess.Popen(
            ["redis-server", "--port", "0", "--tls-port", str(self.cache_port), "--bind", "127.0.0.1",
             "--tls-cert-file", "leaf.pem", "--tls-key-file", "leaf.key", "--tls-ca-cert-file", "ca.pem",
             "--tls-auth-clients", "no", "--aclfile", "users.acl", "--save", "", "--appendonly", "no"],
            cwd=self.root, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def up():
            try:
                socket.create_connection(("127.0.0.1", self.cache_port), timeout=1).close()
                return True
            except OSError:
                return False
        wait(up, 10, "cache start")

    def stop_cache(self):
        self.cache.kill()
        self.cache.wait()

    def tenant(self, name="a"):
        realm, user = str(uuid.uuid4()), str(uuid.uuid4())
        self.sql(f"INSERT INTO realms(id,slug) VALUES ('{realm}','{realm}');"
                 f"INSERT INTO users(realm_id,id,login) VALUES ('{realm}','{user}','synthetic');"
                 f"INSERT INTO public_clients(realm_id,client_id) VALUES ('{realm}','web')", name)
        return realm, user


def session_path(tenant):
    realm, user = tenant
    return f"/sessions/{realm}/{uuid.uuid4()}/{user}"


# Capacity report (#257)

TICK = os.sysconf("SC_CLK_TCK")


def usage(pids):
    """CPU milliseconds and proportional memory in KiB, summed over processes."""
    cpu = memory = 0
    for pid in pids:
        try:
            fields = Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()
            rollup = Path(f"/proc/{pid}/smaps_rollup").read_text()
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
        # Include reaped children so that closed database sessions still count.
        cpu += sum(int(fields[i]) for i in (11, 12, 13, 14)) * 1000 / TICK
        memory += next(int(line.split()[1]) for line in rollup.splitlines() if line.startswith("Pss:"))
    return cpu, memory


def journey(call, path):
    """Issue, check, refresh and revoke one session. Return the failed step."""
    for step, (method, suffix, expected) in {
            "issue": ("POST", "", 200), "check": ("GET", "", 200), "refresh": ("PUT", "/0", 200),
            "stale": ("PUT", "/0", 401), "revoke": ("DELETE", "", 200), "denied": ("GET", "", 401)}.items():
        status = call(method, path + suffix)[0]
        if status != expected:
            return step
    return None


def report(samples, workers, profile):
    with Cluster(replicas=2, profile=profile) as cluster:
        tenant, balancer = cluster.tenant(), Balancer(cluster.replicas)
        try:
            _, primary = cluster.databases["a"]
            children = Path(f"/proc/{primary.pid}/task/{primary.pid}/children")

            def groups():
                return {"replicas": [r.child.pid for r in cluster.replicas], "cache": [cluster.cache.pid],
                        "postgres": [primary.pid, *map(int, children.read_text().split())]}
            before = {k: usage(v) for k, v in groups().items()}

            def run(_):
                start = time.perf_counter_ns()
                failed = journey(balancer.call, session_path(tenant))
                return failed, time.perf_counter_ns() - start
            start = time.monotonic()
            with ThreadPoolExecutor(workers) as pool:
                results = list(pool.map(run, range(samples)))
                elapsed = time.monotonic() - start
            connections = int(cluster.sql(
                "SELECT count(*) FROM pg_stat_activity WHERE datname='authika' AND pid<>pg_backend_pid()"))
            after = {k: usage(v) for k, v in groups().items()}
        finally:
            balancer.close()
        good = [ns for failed, ns in results if failed is None]
        return {
            "workload": "tls-session-journey-v1", "samples": samples, "workers": workers,
            "profile": cluster.binary.parts[-3], "replicas": 2, "synchronous_standbys": 1,
            "failures": Counter(failed for failed, _ in results if failed),
            "startup_ms": [round(r.startup * 1000) for r in cluster.replicas],
            "elapsed_ms": round(elapsed * 1000), "journeys_per_second": round(len(good) / elapsed, 1),
            "latency_us": quantiles(good), "database_connections": connections,
            "cpu_ms": {k: round(after[k][0] - before[k][0]) for k in after},
            "memory_kib": {k: after[k][1] for k in after},
        }


def main(args):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--samples", type=int, default=200)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--profile", choices=("debug", "release"), default="release")
    options = parser.parse_args(args)
    if not 1 <= options.workers <= 16 or not options.workers <= options.samples <= 5000:
        parser.error("use 1 to 16 workers and up to 5000 samples")
    try:
        result = report(options.samples, options.workers, options.profile)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        # Tool failures name the program. Requests and secrets never appear.
        print(json.dumps({"status": "unavailable", "kind": type(error).__name__}), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return int(bool(result["failures"]))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
