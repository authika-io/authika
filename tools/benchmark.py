"""Measure sequential HTTP liveness on IPv4 loopback only."""
import argparse
from collections import Counter
import http.client
import json
import os
import platform
import time


def probe(port):
    """One fresh TCP connection. HTTPConnection ignores proxies and redirects."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        connection.request("GET", "/health/live", headers={"Connection": "close"})
        with connection.getresponse() as response:
            if response.status != 200:
                return "status"
            if response.read(3) != b"ok":
                return "body"
    except TimeoutError:
        return "timeout"
    except (OSError, http.client.HTTPException):
        return "transport"
    finally:
        connection.close()
    return None


def quantiles(samples_ns):
    """Nearest rank percentiles in microseconds, excluding failed requests."""
    if not samples_ns:
        return None
    ordered = sorted(samples_ns)
    return {
        f"p{p}": ordered[(len(ordered) * p - 1) // 100] / 1000
        for p in (50, 95, 99)
    }


def measure(port, warmup, samples):
    if not (1 <= port <= 65535 and 0 <= warmup <= 100 and 1 <= samples <= 1000):
        raise ValueError("port 1..65535, warmup 0..100, samples 1..1000 required")
    warmup_errors = Counter()
    failures = Counter()
    latencies = []
    for _ in range(warmup):
        error = probe(port)
        if error:
            warmup_errors[error] += 1
    for _ in range(samples):
        start = time.perf_counter_ns()
        error = probe(port)
        elapsed = time.perf_counter_ns() - start
        if error:
            failures[error] += 1
        else:
            latencies.append(elapsed)
    return {
        "environment": {
            "os": platform.system(),
            "architecture": platform.machine(),
            "logical_cpus": os.cpu_count(),
            "python": platform.python_version(),
        },
        "workload": "loopback-get-health-live-fresh-connection-v1",
        "warmup": warmup,
        "warmup_failures": warmup_errors,
        "samples": samples,
        "successes": len(latencies),
        "failures": failures,
        "latency_us": quantiles(latencies),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--warmup", type=int, default=10)
    parser.add_argument("--samples", type=int, default=100)
    args = parser.parse_args()
    try:
        result = measure(args.port, args.warmup, args.samples)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(result, sort_keys=True))
    return int(bool(result["failures"] or result["warmup_failures"]))


if __name__ == "__main__":
    raise SystemExit(main())
