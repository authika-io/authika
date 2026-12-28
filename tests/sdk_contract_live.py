"""Exercise signing key rollover and the admin clients of local SDK checkouts.

Run from the repository root with a directory that holds built checkouts named
node, python, go, php, java and optionally rust. See docs/sdk-contract.md.
"""
import json
import os
from pathlib import Path
import select
import subprocess
import sys

from admin_api import call, local_admin
from oidc import request
from sdk_live import exercise, local_issuer
from tools.api import contract


def java_command(root):
    java = root / "java/target"
    repo = Path(os.environ.get("MAVEN_REPO_LOCAL", Path.home() / ".m2/repository"))
    nimbus = repo / "com/nimbusds/nimbus-jose-jwt/10.11.1/nimbus-jose-jwt-10.11.1.jar"
    return ["java", "-cp", f"{java}/classes:{java}/test-classes:{nimbus}"]


def commands(root):
    """Map each SDK to its sign-in and administration runners."""
    classpath = java_command(root)
    result = {
        "node": (["node", root / "node/live.mjs"], ["node", root / "node/live-admin.mjs"]),
        "python": ([sys.executable, "-B", root / "python/live.py"],
                   [sys.executable, "-B", root / "python/live_admin.py"]),
        "go": ([root / "go/live"], [root / "go/live-admin"]),
        "php": (["php", root / "php/tests/live.php"], ["php", root / "php/tests/live-admin.php"]),
        "java": (classpath + ["io.authika.Live"], classpath + ["io.authika.LiveAdmin"]),
    }
    if (root / "rust").exists():
        examples = root / "rust/target/debug/examples"
        result["rust"] = [examples / "live"], [examples / "live_admin"]
    return result


def case_commands(root):
    """Map each SDK to the runner that reports the outcome of given sign-ins."""
    result = {
        "node": ["node", root / "node/cases.mjs"],
        "python": [sys.executable, "-B", root / "python/cases.py"],
        "go": [root / "go/cases"],
        "php": ["php", root / "php/tests/cases.php"],
        "java": java_command(root) + ["io.authika.Cases"],
    }
    if (root / "rust").exists():
        result["rust"] = [root / "rust/target/debug/examples/cases"]
    return result


def flow_commands(root):
    """Map each SDK to the runner that handles whole sign-ins and machine clients."""
    result = {
        "node": ["node", root / "node/flow-runner.mjs"],
        "python": [sys.executable, "-B", root / "python/flow_runner.py"],
        "go": [root / "go/flow"],
        "php": ["php", root / "php/tests/flow-runner.php"],
        "java": java_command(root) + ["io.authika.FlowRunner"],
    }
    if (root / "rust").exists():
        result["rust"] = [root / "rust/target/debug/examples/flow"]
    return result


def rollover(sdks):
    with local_issuer("target/debug/examples/oidc", "--console",
                      stdin=subprocess.PIPE, stderr=subprocess.PIPE) as issuer:
        for expected in (1, 2):
            assert len(request("/east/keys")["keys"]) == expected
            for signin, _ in sdks.values():
                exercise(signin, "east", False)
            if expected == 1:
                issuer.stdin.write(b"rotate east keys\n")
                issuer.stdin.flush()
                assert select.select([issuer.stderr], [], [], 10)[0]
                assert issuer.stderr.readline().strip() == b"Applied"


def administration(sdks):
    with local_admin() as users:
        # Another realm holds the same IDs and must stay untouched.
        west = {f"{name}-a": call(users["west-admin"], 200, realm="west", kind="user", operation="create",
                                  id=f"{name}-a", label="west") for name in sdks}
        data = json.dumps(dict(realm="east", admin=users["east-admin"], viewer=users["east-view"],
                               foreign=users["west-admin"])).encode()
        for name, (_, admin) in sdks.items():
            # Credentials travel on stdin. Suppress diagnostics that could repeat them.
            result = subprocess.run(admin, input=data, timeout=30,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if result.returncode:
                raise RuntimeError(f"{name} administration failed")
            print(name, "administration passed")
        for id, record in west.items():
            assert call(users["west-admin"], 200, realm="west", kind="user", operation="read", id=id) == record


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without Python optimization")
    checkouts = Path(sys.argv[1]).resolve()
    drift = contract.stale(checkouts)
    if not (checkouts / "rust").exists():
        drift.remove("rust/src/contract.rs")
    if drift:
        raise RuntimeError(f"Outdated generated contracts: {drift}")
    clients = commands(checkouts)
    rollover(clients)
    administration(clients)
