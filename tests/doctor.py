"""Run with python3 tests/doctor.py from the repository root."""
import contextlib
import errno
import io
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import doctor


class DoctorTests(unittest.TestCase):
    def test_available(self):
        pin = doctor.tomllib.loads((doctor.ROOT / "rust-toolchain.toml").read_text())
        version = pin["toolchain"]["channel"]
        with patch.object(doctor, "probe", return_value=f"rustc {version} --wait"), \
                patch.object(doctor, "port_issue", return_value=""):
            self.assertEqual(list(doctor.problems()), [])

    def test_failures_hide_output(self):
        output = io.StringIO()
        with patch.object(doctor, "probe", return_value="rustc 0.1 private-info --wait-timeout"), \
                patch.object(doctor, "port_issue", return_value="occupied"), \
                contextlib.redirect_stdout(output):
            self.assertEqual(doctor.main(), 1)
        self.assertIn("Rust", output.getvalue())
        self.assertIn("Compose", output.getvalue())
        self.assertIn("127.0.0.1:8080", output.getvalue())
        self.assertNotIn("private-info", output.getvalue())

    def test_missing_and_hung_tools(self):
        for exc in (FileNotFoundError(), subprocess.TimeoutExpired("docker", 8)):
            with patch.object(subprocess, "run", side_effect=exc), \
                    patch.object(doctor, "port_issue", return_value=""):
                issues = list(doctor.problems())
            self.assertTrue(any("Docker CLI" in issue for issue in issues))
            self.assertTrue(any("Cargo" in issue for issue in issues))

    def test_port_errors(self):
        for code, message in [(errno.EADDRINUSE, "occupied"), (errno.EACCES, "permissions")]:
            with patch.object(doctor.socket, "socket") as socket:
                socket.return_value.__enter__.return_value.bind.side_effect = OSError(code, "error")
                self.assertIn(message, doctor.port_issue(8080))


if __name__ == "__main__":
    unittest.main()
