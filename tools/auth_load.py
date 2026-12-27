"""Measure complete synthetic sessions against Authika's fixed loopback demo."""
import argparse
import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
from http.client import HTTPConnection, HTTPException
import json
from pathlib import Path
import re
import resource
import secrets
import subprocess
import sys
import time
from urllib.parse import parse_qs, urlencode

from .benchmark import quantiles
from .resources import cpu_ms, owns_listener, peak_rss


CALLBACK = "http://127.0.0.1:9000/callback"
OPAQUE = re.compile(r"[A-Za-z0-9_-]{43}")


class Refused(Exception):
    """Report only a fixed stage, never response text, credentials or URLs."""


def _request(path, expected, form=None, bearer=None):
    connection = HTTPConnection("127.0.0.1", 8081, timeout=2)
    headers = {"Connection": "close"}
    if bearer is not None:
        headers["Authorization"] = "Bearer " + bearer
    if form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        connection.request("GET" if form is None else "POST", path,
                           None if form is None else urlencode(form), headers)
        with connection.getresponse() as response:
            if response.status != expected or response.getheader("Cache-Control") != "no-store":
                raise Refused
            if expected == 303:
                return response.getheader("Location", "")
            if expected == 200:
                data = response.read(8193)
                if len(data) > 8192:
                    raise Refused
                result = json.loads(data)
                if not isinstance(result, dict):
                    raise Refused
                return result
    finally:
        connection.close()


def _authorize(realm):
    verifier = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
    params = dict(client_id=realm + "-web", redirect_uri=CALLBACK, response_type="code",
                  scope="openid", nonce=secrets.token_urlsafe(32), state=secrets.token_urlsafe(32),
                  code_challenge_method="S256", code_challenge=challenge.decode().rstrip("="))
    location = _request(f"/{realm}/authorize?" + urlencode(params), 303)
    callback, _, query = location.partition("?")
    if callback != CALLBACK or "#" in query:
        raise Refused
    fields = parse_qs(query, keep_blank_values=True, strict_parsing=True, max_num_fields=3)
    codes = fields.get("code", [])
    if (fields.get("state") != [params["state"]]
            or fields.get("iss") != ["http://127.0.0.1:8081/" + realm]
            or len(codes) != 1 or not OPAQUE.fullmatch(codes[0])):
        raise Refused
    return dict(client_id=params["client_id"], grant_type="authorization_code",
                code=codes[0], code_verifier=verifier, redirect_uri=CALLBACK)


def _session(index):
    start = time.perf_counter_ns()
    realm, other = ("east", "west") if index % 2 == 0 else ("west", "east")
    stage = "authorize"
    try:
        form = _authorize(realm)
        stage = "token"
        tokens = _request(f"/{realm}/token", 200, form)
        token = tokens.get("access_token")
        if (tokens.get("token_type") != "Bearer" or not isinstance(token, str)
                or not OPAQUE.fullmatch(token)):
            raise Refused
        try:
            stage = "subject"
            if _request(f"/{realm}/userinfo", 200, bearer=token) != {"sub": realm + "-alice"}:
                raise Refused
            stage = "isolation"
            _request(f"/{other}/userinfo", 401, bearer=token)
            stage = "logout"
        finally:
            # Attempt cleanup even if a protected request failed.
            _request(f"/{realm}/logout", 204, {}, token)
        stage = "revocation"
        _request(f"/{realm}/userinfo", 401, bearer=token)
    except TimeoutError:
        return "timeout", None
    except (OSError, HTTPException):
        return "transport", None
    except (Refused, ValueError, RecursionError):
        return stage, None
    return None, time.perf_counter_ns() - start


def _refusal(index):
    """An invalid exchange, a spent code and an unknown bearer must all fail."""
    start = time.perf_counter_ns()
    realm = ("east", "west")[index % 2]
    stage = "authorize"
    try:
        form = _authorize(realm)
        stage = "verifier"
        _request(f"/{realm}/token", 400, {**form, "code_verifier": secrets.token_urlsafe(32)})
        stage = "spent_code"
        _request(f"/{realm}/token", 400, form)
        stage = "bearer"
        _request(f"/{realm}/userinfo", 401, bearer=secrets.token_urlsafe(32))
    except TimeoutError:
        return "timeout", None
    except (OSError, HTTPException):
        return "transport", None
    except (Refused, ValueError, RecursionError):
        return stage, None
    return None, time.perf_counter_ns() - start


def refusals(samples, workers):
    # Two spent attempts each, inside the demo's failure budget of 96 per realm.
    if type(samples) is not int or not 2 <= samples <= 40:
        raise ValueError("invalid workload")
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(_refusal, range(samples)))
    return {"samples": samples, "failures": Counter(error for error, _ in results if error),
            "latency_us": quantiles([duration for error, duration in results if error is None])}


def owned(binary, samples, workers, denied):
    """Start the demo, measure it as well as the client, then rehearse its loss."""
    cpu = cpu_ms()
    with subprocess.Popen([binary], env={"PATH": "/usr/bin:/bin"}, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as child:
        try:
            until = time.monotonic() + 10
            while not owns_listener(child.pid, 8081):
                if child.poll() is not None or time.monotonic() > until:
                    raise OSError("demo did not start")
                time.sleep(0.02)
            # The demo creates its signing keys after it starts to listen.
            if any(error for error, _ in map(_session, range(2))):
                raise OSError("demo is not serving")
            report = measure(samples, workers)
            if denied:
                report["refusals"] = refusals(denied, workers)
            rss = peak_rss(child.pid)
        finally:
            child.kill()
            child.wait()
    lost = [error for error, _ in map(_session, range(2))]
    if lost != ["transport"] * 2:
        raise OSError("another listener answered")
    report["server"] = {"cpu_ms": round(cpu_ms() - cpu, 3), "peak_rss_kib": rss}
    return report


def measure(samples, workers):
    if (type(samples) is not int or type(workers) is not int
            or not 2 <= samples <= 100 or not 1 <= workers <= min(8, samples)):
        raise ValueError("invalid workload")
    start = time.perf_counter_ns()
    cpu = time.process_time_ns()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(_session, range(samples)))
    elapsed = time.perf_counter_ns() - start
    cpu_ms = (time.process_time_ns() - cpu) / 1e6
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    latencies = [duration for error, duration in results if error is None]
    return {
        "workload": "loopback-pkce-session-v1", "workers": workers,
        "samples": samples, "successes": len(latencies),
        "failures": Counter(error for error, _ in results if error),
        "elapsed_ms": elapsed / 1e6,
        "sessions_per_second": len(latencies) * 1e9 / elapsed,
        "latency_us": quantiles(latencies),
        "client_cpu_ms": cpu_ms,
        "client_peak_rss_kib": peak // 1024 if sys.platform == "darwin" else peak,
    }


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid workload. Use --help for usage.\n")


def main(argv):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--samples", type=int, default=20)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--refusals", type=int, default=0)
    parser.add_argument("--start", choices=("debug", "release"))
    args = parser.parse_args(argv)
    try:
        if args.start:
            binary = Path(__file__).resolve().parents[1] / "target" / args.start / "examples/oidc"
            report = owned(binary, args.samples, args.workers, args.refusals)
        else:
            report = measure(args.samples, args.workers)
            if args.refusals:
                report["refusals"] = refusals(args.refusals, args.workers)
    except ValueError:
        parser.error("invalid workload")
    except OSError:
        parser.exit(1, "The demo could not be measured. Check the build and port 8081.\n")
    print(json.dumps(report, sort_keys=True))
    return int(bool(report["failures"] or report.get("refusals", {}).get("failures")))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
