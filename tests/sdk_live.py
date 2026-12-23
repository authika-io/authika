"""Run from repository root with the synthetic issuer built locally."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from oidc import grant, request, test_flow, test_revocation


def exercise(command, realm, rotate):
    foreign = "/west" if realm == "east" else "/east"
    path = "/" + realm
    issuer = "http://127.0.0.1:8081" + path
    metadata = request(path + "/.well-known/openid-configuration")
    for field, suffix in (("issuer", ""), ("authorization_endpoint", "/authorize"),
                          ("token_endpoint", "/token"), ("jwks_uri", "/keys"),
                          ("userinfo_endpoint", "/userinfo")):
        assert metadata[field] == issuer + suffix, (realm, field)
    assert "S256" in metadata["code_challenge_methods_supported"]
    assert "refresh_token" in metadata["grant_types_supported"]
    form, nonce = grant(realm)
    tokens = request(path + "/token", form)
    refresh = dict(client_id=form["client_id"], grant_type="refresh_token",
                   refresh_token=tokens["refresh_token"])
    access = tokens["access_token"]
    if rotate:
        request(foreign + "/token", refresh | dict(client_id=foreign[1:] + "-web"),
                status=400, error="invalid_grant")
        rotated = request(path + "/token", refresh)
        assert rotated["refresh_token"] != refresh["refresh_token"]
        refresh["refresh_token"] = rotated["refresh_token"]
        request(path + "/userinfo", bearer=access, status=401)
        access = rotated["access_token"]
    request(foreign + "/userinfo", bearer=access, status=401)
    data = dict(issuer=issuer, audience=form["client_id"],
                nonce=nonce, jwks=request(path + "/keys"),
                access_token=access, id_token=tokens["id_token"])
    # Keep grants off the command line and suppress child diagnostics containing tokens.
    result = subprocess.run(command, input=json.dumps(data).encode(), timeout=20,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if result.returncode:
        raise RuntimeError(f"{command[-1]} failed for {realm}")
    request(path + "/logout", {}, data["access_token"], 204)
    request(path + "/userinfo", bearer=data["access_token"], status=401)
    request(path + "/token", refresh, status=400, error="invalid_grant")
    print(command[-1], realm, "rotated" if rotate else "initial", "passed")


@contextmanager
def local_issuer(binary="target/debug/examples/oidc", *args, **options):
    with subprocess.Popen([binary, *args], **options) as issuer:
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
            yield issuer
        finally:
            issuer.terminate()


def run(root):
    if not __debug__:
        raise RuntimeError("Run without Python optimization")
    with local_issuer():
        test_flow()
        test_revocation()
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
            with ThreadPoolExecutor(2) as pool:
                for rotate in (False, True):
                    checks = [pool.submit(exercise, command, realm, rotate)
                              for realm in ("east", "west")]
                    for check in checks:
                        check.result()


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve())
