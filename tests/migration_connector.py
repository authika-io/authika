"""Loopback HTTP source with generated accounts. No external connections."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.migration.connector import Credential, Endpoint, Refused, collect
from tools.migration.discovery import PERMISSION, Grant, Scope

TOKEN = "synthetic-token-marker"
TOTAL = 205


class Source(ThreadingHTTPServer):
    """Speaks the native list and count shapes. Tests replace `fault` to misbehave."""
    daemon_threads = True

    def __init__(self, kind):
        super().__init__(("127.0.0.1", 0), Handler)
        self.kind = kind
        self.requests = []
        self.fault = lambda number, path, query: None
        self.users = [f"Private{n}" for n in range(TOTAL)]

    def handle_error(self, *_):
        pass  # A client that gives up on a slow reply is expected here.

    def body(self, path, query):
        if self.kind == "keycloak":
            if path == "/base/admin/realms/east/users/count":
                return len(self.users)
            if path != "/base/admin/realms/east/users" or query["briefRepresentation"] != "true":
                return None
            first, limit = int(query["first"]), int(query["max"])
            return [dict(id=f"u{n}", username=self.users[n], enabled=True, emailVerified=False,
                         email=f"{self.users[n]}@example.test", createdTimestamp=1,
                         access={"manage": False})
                    for n in range(len(self.users))[first:first + limit]]
        if path != "/base/v1/realms/east/users":
            return None
        offset, limit = int(query["offset"]), int(query["limit"])
        items = [dict(externalId=f"u{n}", login=self.users[n], active=True)
                 for n in range(len(self.users))[offset:offset + limit]]
        return dict(version=1, issuer="https://legacy.example.test", realm="east", snapshot=7,
                    offset=offset, total=len(self.users), items=items)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        source = self.server
        source.requests.append((url.path, query, self.headers.get("Accept")))
        fault = source.fault(len(source.requests), url.path, query)
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            fault = (401, {}, b"")
        if callable(fault):
            return fault(self)
        if fault is None:
            fault = (200, {}, json.dumps(source.body(url.path, query)).encode())
        status, headers, body = fault
        self.send_response(status)
        for key, value in ({"Content-Type": "application/json"} | headers).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Connector(unittest.TestCase):
    def open(self, kind):
        source = Source(kind)
        threading.Thread(target=source.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(source.server_close)
        self.addCleanup(source.shutdown)
        scope = Scope(kind, f"https://{kind}.example.test", "east", 7)
        endpoint = Endpoint(scope.issuer, f"http://127.0.0.1:{source.server_port}/base", deadline=5)
        credential = Credential(Grant(scope, PERMISSION[kind], int(time.time()) + 60), TOKEN)
        return source, scope, endpoint, credential

    def refuse(self, reason, scope, endpoint, credential, **options):
        with self.assertRaises(Refused) as caught:
            collect(scope, endpoint, credential, **options)
        self.assertEqual(caught.exception.reason, reason)
        # The whole chain is checked because tracebacks print suppressed causes' text.
        seen, error = [], caught.exception
        while error is not None:
            seen.append(repr(error) + str(error))
            error = error.__cause__
        for marker in (TOKEN, "Private", "127.0.0.1"):
            self.assertNotIn(marker, "".join(seen))
        return caught.exception

    def test_pages_are_read_twice_and_only_with_get(self):
        for kind in ("keycloak", "legacy"):
            source, *args = self.open(kind)
            accounts = collect(*args)
            self.assertEqual(len(accounts), TOTAL)
            self.assertEqual({a.source_id for a in accounts}, {f"u{n}" for n in range(TOTAL)})
            key = "first" if kind == "keycloak" else "offset"
            offsets = [int(q[key]) for _, q, _ in source.requests if key in q]
            self.assertEqual(offsets, [0, 100, 200] * 2)
            self.assertNotIn("Private", repr(accounts))

    def test_concurrent_reads_agree(self):
        _, *args = self.open("keycloak")
        with ThreadPoolExecutor(2) as pool:
            first, second = [pool.submit(collect, *args) for _ in range(2)]
            self.assertEqual(first.result(), second.result())

    def test_status_reasons_stop_at_the_first_failure(self):
        cases = {401: "expired", 403: "denied", 429: "throttled", 500: "unavailable",
                 503: "unavailable", 302: "malformed", 404: "malformed", 204: "malformed"}
        for kind in ("keycloak", "legacy"):
            for status, reason in cases.items():
                source, *args = self.open(kind)
                headers = {"Location": "http://127.0.0.1/" + TOKEN}
                source.fault = lambda n, *_: (status, headers, b"") if n == 3 else None
                self.refuse(reason, *args)
                self.assertEqual(len(source.requests), 3)

    def test_throttling_reports_a_bounded_delay_without_retrying(self):
        for value, expected in (("30", 30), ("999999", 3600), ("-1", None), ("soon", None),
                                ("9" * 5000, None)):
            source, *args = self.open("keycloak")
            source.fault = lambda *_: (429, {"Retry-After": value}, b"")
            self.assertEqual(self.refuse("throttled", *args).retry_after, expected)
            self.assertEqual(len(source.requests), 1)

    def test_expired_foreign_or_overprivileged_grant_sends_nothing(self):
        source, scope, endpoint, good = self.open("keycloak")
        grant = good.grant
        for bad in (replace(grant, expires_at=int(time.time())),
                    replace(grant, permission="manage-users"),
                    replace(grant, scope=replace(scope, realm="west"))):
            self.refuse("denied", scope, endpoint, Credential(bad, TOKEN))
        self.assertEqual(source.requests, [])

    def test_keycloak_count_is_a_separate_authorized_request(self):
        source, scope, endpoint, credential = self.open("keycloak")
        expires = credential.grant.expires_at
        self.refuse("denied", scope, endpoint, credential,
                    clock=lambda: expires if source.requests else expires - 1)
        self.assertEqual(len(source.requests), 1)
        self.assertTrue(source.requests[0][0].endswith("/count"))
        # Starting over with a valid grant must produce both complete passes.
        self.assertEqual(len(collect(scope, endpoint, credential)), TOTAL)

    def test_grant_expiring_while_connecting_sends_no_token(self):
        _, scope, endpoint, credential = self.open("keycloak")
        with patch("http.client.HTTPConnection", autospec=True) as connection:
            client = connection.return_value
            expires = credential.grant.expires_at
            self.refuse("denied", scope, endpoint, credential,
                        clock=lambda: expires if client.connect.called else expires - 1)
            client.connect.assert_called_once()
            client.request.assert_not_called()
            client.close.assert_called_once()

    def test_invalid_keycloak_count_never_reads_profiles(self):
        source, *args = self.open("keycloak")
        for count in (True, 0, -1, 10001, 1.0, "1"):
            source.requests.clear()
            source.fault = lambda *_: (200, {}, json.dumps(count).encode())
            self.refuse("malformed", *args)
            self.assertEqual(len(source.requests), 1)

    def test_grant_expiring_between_pages_stops(self):
        source, scope, endpoint, credential = self.open("keycloak")
        now = [credential.grant.expires_at - 1]

        def expire(number, *_):
            if number == 3:
                now[0] += 1

        source.fault = expire
        self.refuse("denied", scope, endpoint, credential, clock=lambda: now[0])
        self.assertEqual(len(source.requests), 3)

    def test_rejected_token_is_reported_as_expired(self):
        source, scope, endpoint, credential = self.open("legacy")
        self.refuse("expired", scope, endpoint, Credential(credential.grant, "revoked"))
        self.assertEqual(len(source.requests), 1)

    def test_duplicates_and_changes_discard_everything(self):
        for kind in ("keycloak", "legacy"):
            source, *args = self.open(kind)
            source.users[150] = source.users[3].upper()
            self.refuse("malformed", *args)

            # Same count and IDs, renamed login between the two passes.
            source, *args = self.open(kind)
            later = 5 if kind == "keycloak" else 4

            def rename(number, *_):
                if number == later:
                    source.users[7] = "Changed"

            source.fault = rename
            self.refuse("unstable", *args)

            source, *args = self.open(kind)

            def remove(number, *_):
                if number == 3:
                    source.users.pop()

            source.fault = remove
            self.refuse("malformed", *args)

    def test_malformed_and_unsupported_bodies(self):
        row = dict(id="u0", username="Private0", enabled=True)
        bodies = [b"", b"private", b"[" * 100000, b"[NaN]", b'{"a":1,"a":2}', b"\xff", b"true",
                  json.dumps([row | {"credentials": []}]).encode(),
                  json.dumps([row | {"federationLink": "ldap"}]).encode(),
                  json.dumps([row | {"totp": True}]).encode(),
                  json.dumps([row | {"enabled": False}]).encode(),
                  b" " * (1024 * 1024 + 1)]
        source, *args = self.open("keycloak")
        source.users = source.users[:1]
        for body in bodies:
            source.requests.clear()
            source.fault = lambda n, *_: (200, {}, body) if n == 2 else None
            self.refuse("malformed", *args)
        source.fault = lambda *_: (200, {"Content-Type": "text/html"}, b"1")
        self.refuse("malformed", *args)
        source.fault = lambda *_: None
        self.assertEqual(len(collect(*args)), 1)

    def test_legacy_contract_version_is_pinned(self):
        source, scope, endpoint, credential = self.open("legacy")
        for version in (2, True, 1.0, []):
            self.refuse("malformed", scope, endpoint, credential, version=version)
        self.refuse("denied", scope, endpoint, None)
        self.refuse("denied", scope, replace(endpoint, issuer="https://other.example.test"), credential)
        self.assertEqual(source.requests, [])
        for change in (dict(version=2), dict(version=True), dict(realm="west"),
                       dict(issuer="https://other.example.test"), dict(snapshot=8), dict(extra=1)):
            source.fault = lambda n, path, query: (
                200, {}, json.dumps(source.body(path, query) | change).encode())
            self.refuse("malformed", scope, endpoint, credential)
        self.assertEqual(source.requests[0][2], "application/json;version=1")

    def test_outage_slow_reply_and_recovery(self):
        def drip(handler):
            handler.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                                b"Content-Length: 1000\r\n\r\n")
            for _ in range(40):  # Every read succeeds, so only a total deadline helps.
                handler.wfile.write(b" ")
                handler.wfile.flush()
                time.sleep(0.05)

        def truncated(handler):
            handler.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                                b"Content-Length: 1000\r\n\r\n1")
            handler.close_connection = True

        source, scope, endpoint, credential = self.open("legacy")
        source.fault = lambda *_: drip
        started = time.monotonic()
        self.refuse("unavailable", scope, replace(endpoint, deadline=0.2), credential)
        self.assertLess(time.monotonic() - started, 1.5)
        source.fault = lambda *_: truncated
        self.refuse("unavailable", scope, endpoint, credential)
        source.fault = lambda *_: None
        self.assertEqual(len(collect(scope, endpoint, credential)), TOTAL)
        source.shutdown()
        source.server_close()
        self.refuse("unavailable", scope, endpoint, credential)

    def test_endpoint_and_credential_validation(self):
        issuer = "https://keycloak.example.test"
        for base in ("HTTPS://keycloak.example.test", "http://keycloak.example.test", "https://other.example.test",
                     "http://127.0.0.1.example.test:80", "http://user@127.0.0.1:80",
                     "http://127.0.0.1:80/a?b", "http://127.0.0.1:80/a#b", "http://127.0.0.1:80/../a",
                     "http://127.0.0.1", "http://127.0.0.1:0", "ftp://127.0.0.1:80", "", None,
                     "https://keycloak.example.test/a\r\nx"):
            with self.assertRaises(ValueError, msg=base):
                Endpoint(issuer, base)
        Endpoint(issuer, "https://keycloak.example.test/auth")
        for deadline in (0, -1, 31, True, float("nan"), None):
            with self.assertRaises(ValueError):
                Endpoint(issuer, "http://127.0.0.1:80", deadline=deadline)
        for token in ("", "a b", "a\r\nX: y", "é", None, "x" * 8193):
            with self.assertRaises(ValueError):
                Credential(None, token)
        self.assertNotIn(TOKEN, repr(Credential(None, TOKEN)))


if __name__ == "__main__":
    unittest.main()
