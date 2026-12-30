"""Compare a real local HTTPS request with the saved policy result."""

import json
import os
import ssl
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.helpers import ROOT


class LocalHTTPS(unittest.TestCase):
    @unittest.skipUnless(hasattr(ssl.SSLSocket, "group") or os.getenv("PEEK_NEED_SESSION"), "needs Python 3.15")
    def test_closed_connection(self):
        from example.https_test import Local, request

        class Close(Local):
            def do_GET(self):
                self.send_response(503)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()

        with tempfile.TemporaryDirectory() as tmp:
            data, port = request("X25519MLKEM768", Path(tmp), Close)
        self.assertEqual((data["status"], data["port"], data["verified"]), (503, port, True))
        self.assertEqual(data["group"].lower(), "x25519mlkem768")

    @unittest.skipUnless(hasattr(ssl.SSLSocket, "group") or os.getenv("PEEK_NEED_SESSION"), "needs Python 3.15")
    def test_no_reverse_lookup(self):
        from example.https_test import request

        with tempfile.TemporaryDirectory() as tmp, patch("socket.getfqdn", side_effect=AssertionError("unexpected DNS lookup")):
            data, port = request("X25519", Path(tmp))
            self.assertEqual((data["host"], data["port"], data["verified"]), ("127.0.0.1", port, True))

    @unittest.skipUnless(hasattr(ssl.SSLSocket, "group") or os.getenv("PEEK_NEED_SESSION"), "needs Python 3.15")
    def test_fresh(self):
        with tempfile.TemporaryDirectory() as tmp:
            for group, code, group_id in (("X25519", 1, "001d"), ("X25519MLKEM768", 0, "11ec")):
                report = Path(tmp) / f"{group}.json"
                result = subprocess.run(
                    [sys.executable, ROOT / "example/https_test.py", group, "--report", report],
                    cwd=tmp,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
                self.assertEqual(result.returncode, code, result.stdout + result.stderr)
                row = json.loads(report.read_text())
                self.assertIs(row["server_verified"], True)
                self.assertIs(row["resumed"], False)
                self.assertEqual(row["group_id"], group_id)
                self.assertIn("HTTPS 204", result.stdout)
