"""Let every backend SDK act as a machine client and as an API that inspects tokens.

Run from the repository root with the directory that tests/build-sdks.sh
prepared, and optionally the names of the SDKs to check. Needs the synthetic
issuer. Add --expiry to also wait two minutes until a token expires.
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
import tempfile
import time

from oidc import grant, request
from sdk_contract_live import flow_commands
from sdk_flow import Application
from sdk_live import local_issuer

INACTIVE = dict(active=False, client_id=None, scopes=[])
DENIED, UNAVAILABLE = dict(error="denied"), dict(error="unavailable")


def connect(command, credentials, realm):
    """Start one SDK with both roles of a realm."""
    application = Application(command)
    issuer = f"http://127.0.0.1:8081/{realm}"
    for role, options in (("service", dict(scope="demo.read")), ("inspector", {})):
        client = f"{realm}-{role}"
        assert application.call(role, issuer=issuer, audience=client, client_secret=credentials[client],
                                **options) == {}
    return application


def exercise(application, credentials, realm):
    issuer, foreign = f"http://127.0.0.1:8081/{realm}", "west" if realm == "east" else "east"
    service = f"{realm}-service"
    first = application.call("get")
    assert first["shared"], "simultaneous callers"
    token = first["access_token"]
    assert application.call("get")["access_token"] == token, "reuse"
    live = dict(active=True, client_id=service, scopes=["demo.read"])
    assert application.call("inspect", token=token) == live
    for header in ("Bearer " + token, "bearer " + token):
        assert application.call("authorize", header=header, scope="demo.read") == live
    for header, scope in (("Bearer " + token, "demo.write"), ("Bearer " + token, "demo"), (token, "demo.read"),
                          ("Basic " + token, "demo.read"), ("Bearer  " + token, "demo.read"), ("", "demo.read"),
                          ("Bearer " + token + ", Bearer " + token, "demo.read")):
        assert application.call("authorize", header=header, scope=scope) == DENIED, scope

    # A person's token is active, but belongs to the web client.
    form, _ = grant(realm)
    person = request(f"/{realm}/token", form)
    assert application.call("inspect", token=person["access_token"]) == dict(
        active=True, client_id=f"{realm}-web", scopes=["openid"])
    form, _ = grant(foreign)
    other = request(f"/{foreign}/token", form)
    for unknown in ("unknown", "a b", "", person["refresh_token"], other["access_token"]):
        assert application.call("inspect", token=unknown) == INACTIVE
        assert application.call("authorize", header="Bearer " + unknown, scope="openid") == DENIED
    request(f"/{realm}/revoke", dict(token=person["access_token"], client_id=f"{realm}-web"))
    assert application.call("inspect", token=person["access_token"]) == INACTIVE, "revoked"

    # Wrong credentials say nothing about the token, so its state is unknown.
    wrong = dict(issuer=issuer, client_secret="A" * 43)
    application.call("service", audience=service, scope="demo.read", **wrong)
    assert application.call("get") == DENIED
    application.call("inspector", audience=f"{realm}-inspector", **wrong)
    assert application.call("inspect", token=token) == UNAVAILABLE
    application.call("service", issuer=issuer, audience=service, client_secret=credentials[service], scope="openid")
    assert application.call("get") == DENIED
    application.call("inspector", issuer=issuer, audience=f"{realm}-inspector",
                     client_secret=credentials[f"{realm}-inspector"])
    return token


def run(commands, credentials, expiry):
    applications = []
    try:
        def check(item):
            (sdk, command), realm = item
            application = connect(command, credentials, realm)
            applications.append((sdk, application))
            try:
                return application, exercise(application, credentials, realm)
            except (AssertionError, KeyError, ValueError, OSError) as error:
                raise RuntimeError(f"{sdk} failed in {realm}") from error

        # Few at a time, because the issuer limits simultaneous requests.
        with ThreadPoolExecutor(2) as pool:
            tokens = list(pool.map(check, [(item, realm) for item in commands.items() for realm in ("east", "west")]))
        if expiry:
            time.sleep(121)
            for application, token in tokens:
                assert application.call("inspect", token=token) == INACTIVE, "expired"
        yield
        for sdk, application in applications:
            assert application.call("inspect", token="unknown") == UNAVAILABLE, sdk
            assert application.call("authorize", header="Bearer unknown", scope="demo.read") == UNAVAILABLE, sdk
    finally:
        for _, application in applications:
            application.close()


def main(commands, expiry=False):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "clients"
        with local_issuer("target/debug/examples/oidc", "--service-file", path):
            credentials = dict(line.split(":") for line in path.read_text().splitlines())
            path.unlink()
            steps = run(commands, credentials, expiry)
            next(steps)
        # The issuer is gone now.
        next(steps, None)
    print(", ".join(commands), "machine clients and introspection passed")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without Python optimization")
    names = [name for name in sys.argv[2:] if name != "--expiry"]
    available = flow_commands(Path(sys.argv[1]).resolve())
    main({name: available[name] for name in names or available}, "--expiry" in sys.argv)
