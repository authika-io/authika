"""Check the contributor environment without starting services or installing tools."""
import errno
import os
from pathlib import Path
import socket
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[1]
PORTS = {8080: "server", 5432: "PostgreSQL", 8025: "Mailpit UI", 1025: "Mailpit SMTP"}


def probe(*command):
    """Discard diagnostics and never display subprocess output."""
    try:
        result = subprocess.run(
            command, cwd=ROOT, timeout=8, check=True,
            env={**os.environ, "RUSTUP_AUTO_INSTALL": "0"},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout.decode(errors="replace").strip()


def port_issue(port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", port))
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            return "occupied. Check for an existing stack before starting another."
        return "unavailable. Check local network permissions."
    return ""


def problems():
    with (ROOT / "rust-toolchain.toml").open("rb") as source:
        pin = tomllib.load(source)["toolchain"]["channel"]
    if probe("rustc", "--version").split()[:2] != ["rustc", pin]:
        yield f"Rust {pin} required. Check rustup overrides and install the pinned toolchain."
    if not probe("cargo", "--version"):
        yield "Cargo unavailable. Install Cargo and check PATH."
    for component in ("rustfmt", "clippy"):
        if not probe(component if component == "rustfmt" else "cargo-clippy", "--version"):
            yield f"Missing {component}. Run rustup component add {component} --toolchain {pin}."
    if not probe("docker", "--version"):
        yield "Docker CLI unavailable. Install Docker and check PATH."
    elif "--wait" not in probe("docker", "compose", "up", "--help").split():
        yield "Install or upgrade Docker Compose v2 with support for up --wait."
    for port, service in PORTS.items():
        issue = port_issue(port)
        if issue:
            yield f"{service} 127.0.0.1:{port} {issue}"


def main():
    issues = list(problems())
    for issue in issues:
        print(f"- {issue}")
    if not issues:
        print("Contributor tools and loopback ports passed preflight.")
    return int(bool(issues))


if __name__ == "__main__":
    raise SystemExit(main())
