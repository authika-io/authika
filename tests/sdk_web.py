"""Sign in at the example application of every framework integration.

Run from the repository root with the directory that tests/build-sdks.sh
prepared, and optionally the names of the examples to check. Needs the
synthetic issuer and the free port 9000.
"""
from http.client import HTTPConnection
from http.cookies import SimpleCookie
import os
import re
from pathlib import Path
import subprocess
import sys
import time
from urllib.parse import urlencode, urlsplit

from oidc import CALLBACK, request
from sdk_live import local_issuer


def examples(root):
    """Map each integration to the command that serves its example on port 9000."""
    return {
        "express": ["node", root / "node/examples/express.mjs"],
        "fastify": ["node", root / "node/examples/fastify.mjs"],
        "fastapi": [sys.executable, "-B", root / "python/examples/fastapi_app.py"],
        "django": [sys.executable, "-B", root / "python/examples/django_app.py"],
        "go": [root / "go/example-web"],
        "laravel": ["php", "-S", "127.0.0.1:9000", root / "php/examples/laravel.php"],
        "axum": [root / "rust/target/debug/examples/web"],
    }


class Browser:
    """Keeps the cookies of the application."""

    def __init__(self):
        self.cookies, self.form = {}, ""

    def send(self, path, method="GET", **headers):
        connection = HTTPConnection("127.0.0.1", 9000, timeout=10)
        headers = {name.replace("_", "-"): value for name, value in headers.items()}
        if self.cookies:
            headers["Cookie"] = "; ".join(f"{name}={value}" for name, value in self.cookies.items())
        form = None
        if method == "POST":
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            form = self.form
        connection.request(method, path, form, headers)
        response = connection.getresponse()
        body = response.read().decode()
        connection.close()
        # Django and Laravel protect their forms with a token.
        token = re.search(r'name="(csrfmiddlewaretoken|_token)" value="([^"]+)"', body)
        if token:
            self.form = urlencode([token.groups()])
        for line in response.headers.get_all("Set-Cookie") or []:
            for name, cookie in SimpleCookie(line).items():
                if not cookie.value or cookie["max-age"] == "0":
                    self.cookies.pop(name, None)
                    continue
                self.cookies[name] = cookie.value
                # Laravel lets scripts read this copy of its form token.
                assert (cookie["httponly"] or name == "XSRF-TOKEN") and not cookie["domain"], name
                assert cookie["samesite"].lower() == "lax", name
        return response.status, response.headers.get("Location"), body

    def approve(self):
        """Start a sign-in, let the issuer approve it and return the path of the callback."""
        status, location, _ = self.send("/login")
        assert status in (302, 303), status
        issuer = urlsplit(location)
        callback = request(f"{issuer.path}?{issuer.query}", status=303)
        assert callback._replace(query="").geturl() == CALLBACK
        return f"{callback.path}?{callback.query}"


def exercise(realm):
    page = dict(Accept="text/html")
    browser, stranger = Browser(), Browser()
    for visitor in (browser, stranger):
        status, location, _ = visitor.send("/", **page)
        assert status in (302, 303) and urlsplit(location).path == "/login", "guard"
        assert visitor.send("/", Accept="application/json")[0] == 401
    callback = browser.approve()
    assert stranger.send(callback)[0] == 403, "other browser"
    before = dict(browser.cookies)
    status, location, _ = browser.send(callback)
    assert status in (302, 303) and urlsplit(location).path == "/", (status, location)
    status, _, body = browser.send("/", **page)
    assert status == 200 and f"at http://127.0.0.1:8081/{realm}" in body, (status, body)
    replay = Browser()
    replay.cookies = before
    for visitor in (browser, replay):
        assert visitor.send(callback)[0] == 403, "replay"
    assert browser.send("/", **page)[0] == 200, "a refused callback keeps the session"
    assert stranger.send("/", Accept="application/json")[0] == 401
    # A guessed or fixed cookie gives nothing.
    fixed = Browser()
    fixed.cookies = {name: "A" * 43 for name in browser.cookies}
    assert fixed.send("/", Accept="application/json")[0] == 401
    copy = Browser()
    copy.cookies = dict(browser.cookies)
    assert browser.send("/logout")[0] == 405, "sign-out needs POST"
    assert browser.send("/logout", "POST")[0] in (302, 303)
    for visitor in (browser, copy):
        assert visitor.send("/", Accept="application/json")[0] == 401, "signed out"


def main(commands, python):
    with local_issuer():
        for name, command in commands.items():
            for realm in ("east", "west"):
                environment = os.environ | dict(AUTHIKA_ISSUER=f"http://127.0.0.1:8081/{realm}",
                                                AUTHIKA_CLIENT=f"{realm}-web", PYTHONPATH=python)
                # Suppress diagnostics that could repeat codes.
                server = subprocess.Popen(command, env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    for _ in range(100):
                        assert server.poll() is None, f"{name} exited"
                        try:
                            Browser().send("/")
                            break
                        except ConnectionRefusedError:
                            time.sleep(0.1)
                    exercise(realm)
                except (AssertionError, OSError) as error:
                    raise RuntimeError(f"{name} failed in {realm}") from error
                finally:
                    server.terminate()
                    server.wait()
            print(name, "web sign-in passed")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without Python optimization")
    root = Path(sys.argv[1]).resolve()
    available = examples(root)
    main({name: available[name] for name in sys.argv[2:] or available}, str(root / "python"))
