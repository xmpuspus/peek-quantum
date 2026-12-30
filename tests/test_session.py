"""Policy decisions need trusted application evidence. These examples use no network."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.helpers import ROOT

REQUEST = {
    "source": "https-response",
    "host": "billing.internal",
    "port": 443,
    "verified": True,
    "resumed": False,
    "group": "11ec",
    "protocol": "TLSv1.3",
    "status": 200,
    "signature": "rsa_pss_rsae_sha256",
}


class Session(unittest.TestCase):
    def run_policy(self, evidence, *flags):
        with tempfile.TemporaryDirectory() as tmp:
            args = [
                sys.executable,
                ROOT / "session.py",
                "--expect",
                "billing.internal:443",
                "--alias",
                "checkout",
                "--artifact",
                ROOT / "peek.sh",
                "--report",
                "result.json",
                *flags,
            ]
            result = subprocess.run(
                args,
                cwd=tmp,
                input=evidence if isinstance(evidence, str) else json.dumps(evidence),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotIn("billing.internal", result.stdout + result.stderr)
            path = Path(tmp) / "result.json"
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertNotIn("billing.internal", path.read_text())
            report = json.loads(path.read_text())
            self.assertEqual(result.returncode, {"GOOD": 0, "BAD": 1, "STOP": 2}[report["result"]])
            self.assertEqual(set(report), set(json.loads((ROOT / "policy/report.schema.json").read_text())["properties"]))
            if "--cbom" in flags:
                bom = json.loads((Path(tmp) / "inventory.json").read_text())
                self.assertEqual(bom["metadata"]["component"]["hashes"][0]["content"], report["artifact_sha256"])
                self.assertEqual(bom["components"][0]["name"], report["group"])
            return report

    def test_groups(self):
        for group in ("11ec", "11eb", "11ed", "X25519MLKEM768"):
            report = self.run_policy(dict(REQUEST, group=group), "--cbom", "inventory.json")
            self.assertEqual(report["result"], "GOOD")
            self.assertEqual(report["handshake_signature"], REQUEST["signature"])
        for group in ("001d", "0201", "11ef", "6399"):
            self.assertEqual(self.run_policy(dict(REQUEST, group=group))["result"], "BAD")

    def test_no_inference(self):
        for change in (
            {"group": "abcd"},
            {"host": "another"},
            {"port": 80},
            {"verified": False},
            {"verified": 1},
            {"source": "offer"},
            {"source": "replay"},
            {"resumed": True},
            {"status": None},
            {"protocol": "other"},
        ):
            with self.subTest(change=change):
                self.assertEqual(self.run_policy({**REQUEST, **change})["result"], "STOP")
        for bad in ({}, '{"verified":false,' + json.dumps(REQUEST)[1:], json.dumps(REQUEST) + " " * 16385, "not JSON"):
            self.assertEqual(self.run_policy(bad)["result"], "STOP")

    def test_missing_inputs_stop(self):
        with tempfile.TemporaryDirectory() as tmp:
            build = Path(tmp) / "artifact"
            path = Path(tmp) / "result.json"
            cmd = [
                sys.executable,
                ROOT / "session.py",
                "--expect",
                "billing.internal:443",
                "--alias",
                "checkout",
                "--artifact",
                build,
                "--report",
                path,
            ]
            os.mkfifo(build)
            done = subprocess.run(cmd, input=json.dumps(REQUEST), text=True, capture_output=True, timeout=5, check=False)
            self.assertEqual(done.returncode, 2)
            self.assertFalse(path.exists())
            build.unlink()
            build.write_bytes(b"test")
            done = subprocess.run(["sh", "-c", 'exec "$@" 0<&-', "sh", *cmd], capture_output=True, timeout=5, check=False)
            self.assertEqual(done.returncode, 2)
            self.assertEqual(json.loads(path.read_text())["result"], "STOP")

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report"
            out.write_text("keep")
            result = subprocess.run(
                [
                    sys.executable,
                    ROOT / "session.py",
                    "--expect",
                    "billing.internal:443",
                    "--alias",
                    "checkout",
                    "--artifact",
                    ROOT / "peek.sh",
                    "--report",
                    out,
                    "--cbom",
                    Path(tmp) / "inventory",
                ],
                input=json.dumps(REQUEST),
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual((result.returncode, out.read_text()), (2, "keep"))
            self.assertFalse((Path(tmp) / "inventory").exists())
