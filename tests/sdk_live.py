"""Run from repository root with the synthetic issuer built locally."""
import json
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


def run():
    if not __debug__:
        raise RuntimeError("Run without Python optimization")
    with subprocess.Popen(["target/debug/examples/oidc"]) as issuer:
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
            test_flow()
            subprocess.run(["node", "sdk/web/live.mjs"], timeout=45, check=True)
            for name, command in [
                ("node", ["node", "sdk/node/live.mjs"]),
                ("python", [sys.executable, "-B", "sdk/python/live.py"]),
            ]:
                if Path("sdk", name).is_dir():
                    for realm in ("east", "west"):
                        exercise(command, realm)
        finally:
            issuer.terminate()


if __name__ == "__main__":
    run()
