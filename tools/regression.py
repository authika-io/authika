"""Paired, same-runner liveness comparison using isolated child processes."""
import json
import math
from pathlib import Path
import socket
from statistics import median
import sys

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


def sample(binary):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    result = run_server(binary, {"AUTHIKA_BIND": f"127.0.0.1:{port}"},
                        port, "comparison", 200, 4, False)
    return result["load_ms"]


def measure(base, candidate):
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


def main(args):
    try:
        base, candidate = args
        result = measure(Path(base).resolve(), Path(candidate).resolve())
    except (ValueError, OSError, RuntimeError):
        print('{"status":"measurement_failed"}')
        return 2
    print(json.dumps(result, sort_keys=True))
    return int(result["status"] != "no_regression")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
