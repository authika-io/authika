"""Let every backend SDK handle whole sign-ins at the synthetic issuer and the
real sign-in service.

Run from the repository root with the directory that tests/build-sdks.sh
prepared, and optionally the names of the SDKs to check. Needs the synthetic issuer
and the programs of tests/sign_in.py.
"""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
from threading import Timer
from urllib.parse import parse_qsl, urlencode, urlsplit

from oidc import exchange, request
from sdk_contract_live import flow_commands
from sdk_live import local_issuer
from sign_in import CALLBACK, OTHER_CALLBACK, Browser, Stack


class Application:
    """One SDK behind the line protocol of its flow runner."""

    def __init__(self, command, **configuration):
        # Tokens travel on pipes. Suppress diagnostics that could repeat them.
        self.child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, text=True)
        self.limit = Timer(240, self.child.kill)
        self.limit.start()
        if configuration:
            assert self.call("configure", **configuration) == {}

    def call(self, command, **options):
        self.child.stdin.write(json.dumps(dict(command=command) | options) + "\n")
        self.child.stdin.flush()
        return json.loads(self.child.stdout.readline())

    def close(self):
        self.limit.cancel()
        self.child.kill()
        self.child.communicate()


class Service:
    """A signed-in browser at the real sign-in service."""

    def __init__(self, stack, realm):
        self.issuer, self.realm, self.browser = f"{stack.origin}/realms/{realm}", realm, Browser(stack)

    def approve(self, url):
        """Follow the address like a browser and return the address of the callback."""
        parts = urlsplit(url)
        reply = self.browser.request("GET", f"{parts.path}?{parts.query}")
        if reply.status == 200:
            reply = self.browser.submit(reply)
        assert reply.status == 303, reply.status
        return reply.location()

    def subject(self, access):
        """Return the subject of a live access token, or nothing."""
        reply = self.browser.userinfo(access, self.realm)
        assert reply.status in (200, 401), reply.status
        return reply.json()["sub"] if reply.status == 200 else None

    def sign_out(self, access):
        """End the session elsewhere."""
        page = self.browser.request("GET", f"/realms/{self.realm}/logout")
        assert self.browser.submit(page).status == 200


class Demo:
    """The synthetic issuer, which approves every sign-in."""

    def __init__(self, realm):
        self.issuer, self.realm = f"http://127.0.0.1:8081/{realm}", realm

    def approve(self, url):
        parts = urlsplit(url)
        return request(f"{parts.path}?{parts.query}", status=303).geturl()

    def subject(self, access):
        response, body = exchange(f"/{self.realm}/userinfo", None, access)
        assert response.status in (200, 401), response.status
        return json.loads(body)["sub"] if response.status == 200 else None

    def sign_out(self, access):
        request(f"/{self.realm}/logout", {}, access, 204)


def exercise(command, service, client, callback, secret=None):
    issuer = service.issuer
    application = Application(command, issuer=issuer, audience=client, redirect_uri=callback, client_secret=secret)
    try:
        started = application.call("start")
        address = service.approve(started["url"])
        assert address.startswith(callback + "?")
        query = urlsplit(address).query
        # Another browser does not hold the handle. The right one still can finish.
        assert application.call("finish", handle="A" * 43, query=query) == {"error": "denied"}
        first = application.call("finish", handle=started["handle"], query=query)
        assert first["issuer"] == issuer and first["sub"] == service.subject(first["access_token"])
        assert application.call("finish", handle=started["handle"], query=query) == {"error": "denied"}

        renewed = application.call("refresh")
        assert renewed["shared"] and renewed["access_token"] != first["access_token"], "refresh"
        assert service.subject(first["access_token"]) is None
        assert service.subject(renewed["access_token"]) == first["sub"]
        assert application.call("sign_out") == {}
        assert service.subject(renewed["access_token"]) is None
        assert application.call("refresh") == {"error": "denied"}

        for change in (dict(state="forged"), dict(iss=issuer + "x")):
            started = application.call("start")
            answer = dict(parse_qsl(urlsplit(service.approve(started["url"])).query)) | change
            assert application.call("finish", handle=started["handle"], query=urlencode(answer)) == {"error": "denied"}
        # The session ends elsewhere. The refresh fails once and for all.
        started = application.call("start")
        query = urlsplit(service.approve(started["url"])).query
        session = application.call("finish", handle=started["handle"], query=query)
        service.sign_out(session["access_token"])
        assert application.call("refresh") == {"error": "denied"}
    finally:
        application.close()


def attempt(sdk, command, service, client, *options):
    try:
        exercise(command, service, client, *options)
    except (AssertionError, KeyError, ValueError, OSError) as error:
        raise RuntimeError(f"{sdk} failed as {client} at {service.issuer}") from error


def main(commands):
    with local_issuer(), ThreadPoolExecutor(2) as pool:
        for sdk, command in commands.items():
            list(pool.map(lambda realm: attempt(sdk, command, Demo(realm), realm + "-web", CALLBACK),
                          ("east", "west")))
            print(sdk, "whole sign-in at the synthetic issuer passed")
    stack = Stack()
    try:
        secret = stack.provision("secret", "east", "backend").strip()
        for sdk, command in commands.items():
            for realm, *application in (("east", "web", CALLBACK), ("west", "web", CALLBACK),
                                        ("east", "backend", OTHER_CALLBACK, secret)):
                attempt(sdk, command, Service(stack, realm), *application)
            print(sdk, "whole sign-in at the sign-in service passed")
    finally:
        stack.close()


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without Python optimization")
    available = flow_commands(Path(sys.argv[1]).resolve())
    main({name: available[name] for name in sys.argv[2:] or available})
