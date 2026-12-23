"""Linux-only resource baseline for an owned server and a disposable migration ledger."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import http.client
import json
from pathlib import Path
import resource
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

from .benchmark import probe
from .migration import checkpoints


ROOT = Path(__file__).resolve().parents[1]


def owns_listener(pid, port):
    """Do not probe a different service if another process wins the ephemeral port."""
    proc = Path("/proc") / str(pid)
    address = f"0100007F:{port:04X}"
    with (proc / "net/tcp").open() as sockets:
        for line in sockets:
            fields = line.split()
            if fields[1] == address and fields[3] == "0A":
                inode = int(fields[9])
                for fd in (proc / "fd").iterdir():
                    try:
                        if fd.stat().st_ino == inode and fd.is_socket():
                            return True
                    except FileNotFoundError:
                        continue
    return False


def peak_rss(pid):
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmHWM:") and line.endswith(" kB"):
            return int(line.split()[1])
    raise ValueError("peak memory unavailable")


def cpu_ms():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return (usage.ru_utime + usage.ru_stime) * 1000


def outage_ms(child, port):
    if not owns_listener(child.pid, port):
        raise ValueError("lost server")
    start = time.monotonic()
    with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as connection:
        connection.request("GET", "/health/ready", headers={"Connection": "close"})
        with connection.getresponse() as response:
            if response.status != 503:
                raise ValueError("expected unavailable readiness")
    elapsed = time.monotonic() - start
    if not owns_listener(child.pid, port) or probe(port) is not None:
        raise ValueError("lost liveness")
    return round(elapsed * 1000, 3)


def server(debug, samples, workers, outage):
    profile = "debug" if debug else "release"
    if not 1 <= workers <= 8 or not workers <= samples <= 1000:
        raise ValueError("invalid load")
    binary = ROOT / "target" / profile / "authika-server"
    with socket.socket() as offline:
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
            env = {"AUTHIKA_BIND": f"127.0.0.1:{port}"}
            if outage:
                # Reserve a distinct port without listening. No database or credentials exist.
                offline.bind(("127.0.0.1", 0))
                db_port = offline.getsockname()[1]
                env["AUTHIKA_DATABASE_URL"] = f"postgres://127.0.0.1:{db_port}/synthetic"
        return run_server(binary, env, port, profile, samples, workers, outage)


def run_server(binary, env, port, profile, samples, workers, outage):
    cpu = cpu_ms()
    start = time.monotonic()
    with subprocess.Popen([binary], env=env,
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as child:
        try:
            while time.monotonic() - start < 10:
                if child.poll() is not None:
                    raise ValueError("startup failed")
                if owns_listener(child.pid, port) and probe(port) is None:
                    break
                time.sleep(0.01)
            else:
                raise TimeoutError
            ready = time.monotonic()
            with ThreadPoolExecutor(workers) as pool:
                for offset in range(0, samples, workers):
                    if child.poll() is not None or not owns_listener(child.pid, port):
                        raise ValueError("lost server")
                    batch = min(samples - offset, workers)
                    if any(pool.map(probe, [port] * batch)):
                        raise ValueError("liveness failed")
            end = time.monotonic()
            unavailable = outage_ms(child, port) if outage else None
            rss = peak_rss(child.pid)
            if child.poll() is not None:
                raise ValueError("lost server")
        finally:
            child.kill()
            child.wait()
    return {"profile": profile, "samples": samples, "workers": workers,
            "startup_ms": round((ready - start) * 1000, 3),
            "load_ms": round((end - ready) * 1000, 3), "peak_rss_kib": rss,
            "readiness_503_ms": unavailable,
            "lifetime_cpu_ms": round(cpu_ms() - cpu, 3)}


def database():
    """Measure a real offline checkpoint workload, never a supplied database."""
    with tempfile.TemporaryDirectory() as directory:
        source, target, ledger = (Path(directory) / name for name in ("source", "target", "counts"))
        rows = [dict(realm="east", kind="user", id=f"u{i}", value=f"user{i}") for i in range(1000)]
        source.write_text(json.dumps(dict(version=1, snapshot=1, rows=rows)))
        target.write_text(json.dumps(dict(version=1, snapshot=1, clients=[])))
        args = ledger, source, target, "east"
        start = time.monotonic()
        checkpoints.start(*args)
        for offset in range(0, 1000, 100):
            checkpoints.resume(*args, offset, 100)
        elapsed = time.monotonic() - start
        with closing(sqlite3.connect(ledger.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            batches, users = db.execute("SELECT COUNT(*), SUM(users) FROM batches").fetchone()
            if (batches, users) != (10, 1000):
                raise ValueError("incomplete ledger")
        return {"batches": batches, "users": users, "ledger_bytes": ledger.stat().st_size,
                "checkpoint_ms": round(elapsed * 1000, 3)}


def main(args):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False, exit_on_error=False)
    parser.add_argument("--debug", action="store_true")
    parser.add_argument("--outage", action="store_true")
    parser.add_argument("--samples", type=int, default=100)
    parser.add_argument("--workers", type=int, default=4)
    try:
        options, extra = parser.parse_known_args(args)
        if extra:
            raise ValueError("unknown argument")
        result = {"server": server(**vars(options)), "sqlite_migration": database()}
    except (ValueError, OSError, sqlite3.Error, argparse.ArgumentError, http.client.HTTPException):
        print('{"status":"unavailable"}', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
