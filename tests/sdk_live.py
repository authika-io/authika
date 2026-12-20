"""Run from repository root with the synthetic issuer built locally."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from oidc import grant, request, test_flow


def exercise(command, realm):
    path = "/" + realm
    form, nonce = grant(realm)
    tokens = request(path + "/token", form)
    data = dict(issuer="http://127.0.0.1:8081" + path, audience=form["client_id"],
                nonce=nonce, jwks=request(path + "/keys"),
                access_token=tokens["access_token"], id_token=tokens["id_token"])
    # Keep grants off the command line and suppress child diagnostics containing tokens.
    result = subprocess.run(command, input=json.dumps(data).encode(), timeout=20,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if result.returncode:
        raise RuntimeError(f"{command[-1]} failed for {realm}")
    request(path + "/logout", {}, data["access_token"], 204)
    request(path + "/userinfo", bearer=data["access_token"], status=401)
    print(command[-1], realm, "passed")


@contextmanager
def local_issuer(binary="target/debug/examples/oidc"):
    with subprocess.Popen([binary]) as issuer:
        try:
            for _ in range(100):
                if issuer.poll() is not None:
                    raise RuntimeError("Issuer exited before startup")
                try:
                    request("/east/keys")
                    break
                except ConnectionRefusedError:
                    time.sleep(0.1)
            else:
                raise TimeoutError("Issuer unavailable")
            yield
        finally:
            issuer.terminate()


def run(root):
    if not __debug__:
        raise RuntimeError("Run without Python optimization")
    with local_issuer():
        test_flow()
        subprocess.run(["node", root / "js/live.mjs"], timeout=45, check=True)
        java = root / "java/target"
        repo = Path(os.environ.get("MAVEN_REPO_LOCAL", Path.home() / ".m2/repository"))
        nimbus = repo / "com/nimbusds/nimbus-jose-jwt/10.11.1/nimbus-jose-jwt-10.11.1.jar"
        for command in [
            ["node", root / "node/live.mjs"],
            [sys.executable, "-B", root / "python/live.py"],
            [root / "go/live"],
            ["php", root / "php/tests/live.php"],
            ["java", "-cp", f"{java}/classes:{java}/test-classes:{nimbus}", "io.authika.Live"],
        ]:
            for realm in ("east", "west"):
                exercise(command, realm)


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve())
