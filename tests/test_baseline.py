"""Use the optional report reader only with a known job receipt."""

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from session import report
from tests.helpers import ROOT
from tests.test_session import REQUEST


@unittest.skipUnless(importlib.util.find_spec("jsonschema") or os.getenv("PEEK_NEED_READER"), "needs jsonschema")
class Reader(unittest.TestCase):
    def test_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report"
            for group, code in (("11ec", 0), ("001d", 1), (None, 2)):
                data = report(dict(REQUEST, group=group), ("billing.internal", 443), "checkout", ROOT / "peek.sh")

                def read(row, digest=None, alias="checkout", artifact=data["artifact_sha256"]):
                    raw = json.dumps(row).encode()
                    path.write_bytes(raw)
                    cmd = [
                        sys.executable,
                        ROOT / "baseline.py",
                        path,
                        "--alias",
                        alias,
                        "--artifact-sha256",
                        artifact,
                        "--report-sha256",
                        digest or hashlib.sha256(raw).hexdigest(),
                    ]
                    result = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True, check=False)
                    self.assertNotIn("billing.internal", result.stdout + result.stderr)
                    return result.returncode

                self.assertEqual(read(data), code)
                if code == 0:
                    for field in ("group", "policy", "registry", "class", "reason"):
                        self.assertEqual(read({**data, field: "unknown"}), 2)
                    for stamp in ("2026-12-30 04:00:00+00:00", "2026-02-30T04:00:00+00:00"):
                        self.assertEqual(read({**data, "observed_at": stamp}), 2)
                    self.assertEqual(read(data, alias="another"), 2)
                    self.assertEqual(read(data, digest="a" * 64), 2)
                    self.assertEqual(read(data, artifact="b" * 64), 2)
