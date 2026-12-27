"""Paired, same-runner comparison using isolated child processes.

A control compares the base with itself first. When identical binaries appear
different, the runner is too noisy to judge the candidate.
"""
import argparse
import json
import math
from pathlib import Path
import socket
from statistics import median
import sys

from .auth_load import owned
from .resources import run_server

PAIRS = 7


def compare(pairs):
    if len(pairs) != PAIRS:
        raise ValueError("incomplete comparison")
    ratios = []
    for base, candidate in pairs:
        if not all(type(v) in (float, int) and math.isfinite(v) and v > 0
                   for v in (base, candidate)):
            raise ValueError("invalid duration")
        ratios.append(candidate / base)
    center = median(ratios)
    mad = median(abs(v - center) for v in ratios)
    threshold = 1 + max(0.20, 3 * mad)
    status = "regression" if center > threshold else "no_regression"
    if mad > 0.15:
        status = "inconclusive"
    return dict(status=status, median_ratio=round(center, 4), mad=round(mad, 4),
                threshold=round(threshold, 4), paired_ms=pairs)


def liveness(binary):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    result = run_server(binary, {"AUTHIKA_BIND": f"127.0.0.1:{port}"},
                        port, "comparison", 200, 4, False)
    return result["load_ms"]


def authentication(binary):
    """Complete synthetic code exchanges, including signing and logout."""
    result = owned(binary, 100, 4, 0)
    if result["failures"]:
        raise ValueError("failed sessions")
    return result["elapsed_ms"]


WORKLOADS = {"liveness": liveness, "authentication": authentication}


def paired(base, candidate, sample):
    sample(base)
    sample(candidate)
    pairs = []
    for index in range(PAIRS):
        if index % 2:
            new, old = sample(candidate), sample(base)
        else:
            old, new = sample(base), sample(candidate)
        pairs.append((old, new))
    return compare(pairs)


def measure(base, candidate, sample=liveness):
    control = paired(base, base, sample)
    result = paired(base, candidate, sample)
    # A control outside its own threshold, in either direction, voids the run.
    spread = abs(control["median_ratio"] - 1)
    if control["status"] != "no_regression" or spread > control["threshold"] - 1:
        result["status"] = "inconclusive"
    return {**result, "control": control}


def main(args):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--workload", choices=sorted(WORKLOADS), default="liveness")
    parser.add_argument("base", type=Path)
    parser.add_argument("candidate", type=Path)
    options = parser.parse_args(args)
    try:
        result = measure(options.base.resolve(), options.candidate.resolve(), WORKLOADS[options.workload])
    except (ValueError, OSError, RuntimeError):
        print('{"status":"measurement_failed"}')
        return 2
    print(json.dumps({"workload": options.workload, **result}, sort_keys=True))
    return int(result["status"] != "no_regression")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
