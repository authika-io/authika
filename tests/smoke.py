"""Check the local development stack without sending mail or writing data."""
from http.client import HTTPConnection
from smtplib import SMTP
from subprocess import check_output


def probe(port, path, expected=None):
    connection = HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        if response.status != 200 or (expected is not None and response.read(64) != expected):
            raise RuntimeError(f"Unexpected response from {port}{path}: HTTP {response.status}")
    finally:
        connection.close()


if __name__ == "__main__":
    probe(8080, "/health/live", b"ok")
    probe(8080, "/health/startup", b"ok")
    probe(8080, "/health/ready", b"ok")
    probe(8025, "/readyz")
    with SMTP("127.0.0.1", 1025, timeout=5) as smtp:
        if smtp.noop()[0] != 250:
            raise RuntimeError("Mailpit failed SMTP NOOP")
    result = check_output([
        "docker", "compose", "exec", "-T", "postgres", "psql", "-XAt",
        "-U", "authika", "-d", "authika", "-c", "SELECT 1",
    ])
    if result.strip() != b"1":
        raise RuntimeError("PostgreSQL probe failed")
    print("Server, Mailpit HTTP and SMTP, and PostgreSQL passed")
