"""Use every backend SDK with the real sign-in service.

Run from the repository root with the directory that tests/build-sdks.sh
prepared, and optionally the names of the SDKs to check. Needs the same programs
as tests/sign_in.py, which starts the server and a disposable PostgreSQL.
"""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys

from sdk_contract_live import case_commands
from sign_in import OTHER_CALLBACK, Browser, Stack


def login(browser, realm="east", **change):
    tokens = browser.tokens(realm, **change)
    return dict(nonce=browser.fields["nonce"], id_token=tokens["id_token"], access_token=tokens["access_token"])


def verify(sdk, command, issuer, logins, expected):
    data = json.dumps(dict(issuer=issuer, audience="web", pause=0, logins=logins))
    # Tokens travel on stdin. Suppress diagnostics that could repeat them.
    result = subprocess.run(command, input=data, capture_output=True, text=True, timeout=60)
    if result.returncode or json.loads(result.stdout) != expected:
        return f"{sdk} at {issuer}: expected {expected}, got {result.stdout.strip()!r}"
    return None


def check(stack, commands, step, cases):
    """Give every SDK the sign-ins of each realm and require the outcomes."""
    with ThreadPoolExecutor(4) as pool:
        found = list(pool.map(lambda job: verify(*job), [
            (sdk, command, f"{stack.origin}/realms/{realm}", [item for item, _ in items],
             [outcome for _, outcome in items])
            for sdk, command in commands.items() for realm, items in cases.items()]))
    problems = [problem for problem in found if problem]
    if problems:
        raise SystemExit("\n".join([step, *problems]))
    print(step, "passed for", ", ".join(commands))


def main(commands):
    stack = Stack()
    try:
        browser = Browser(stack)
        old, west = login(browser), login(browser, "west")
        profile = login(browser, scope="openid profile")
        code = browser.code(client_id="other", redirect_uri=OTHER_CALLBACK)
        other = browser.redeem(code, client_id="other", redirect_uri=OTHER_CALLBACK).json()
        other = dict(nonce=browser.fields["nonce"], id_token=other["id_token"], access_token=other["access_token"])
        check(stack, commands, "Sign-in", {
            "east": [(old, "ok"), (profile, "ok"), (west, "denied"), (other, "denied"),
                     (old | dict(nonce="other"), "denied"),
                     (old | dict(access_token=west["access_token"]), "denied")],
            "west": [(west, "ok"), (old, "denied")]})

        # The largest set of a rotation: the previous, the active and the next key.
        stack.stop()
        keys = stack.work / "keys/east"
        (keys / "active.pem").rename(keys / "previous.pem")
        stack.key("east")
        stack.key("east", "next")
        stack.start()
        new = login(browser)
        published = browser.request("GET", "/realms/east/keys").json()["keys"]
        assert len(published) == 3, len(published)
        check(stack, commands, "Key rotation", {"east": [(new, "ok"), (old, "ok")], "west": [(west, "ok")]})

        page = browser.request("GET", "/realms/east/logout")
        assert browser.submit(page).status == 200
        check(stack, commands, "Sign-out", {"east": [(new, "denied")], "west": [(west, "ok")]})

        stack._as_owner(stack.programs / "pg_ctl", "-D", stack.work / "data", "-m", "immediate", "stop")
        check(stack, commands, "Outage", {"west": [(west, "unavailable")]})
    finally:
        stack.close()


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without Python optimization")
    available = case_commands(Path(sys.argv[1]).resolve())
    main({name: available[name] for name in sys.argv[2:] or available})
