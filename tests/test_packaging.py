"""Compare the actual bundle bytes and the first-run script."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.helpers import ROOT


class Packaging(unittest.TestCase):
    def test_timestamps(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            for i, stamp in enumerate((1700000000, 1800000000)):
                folder = work / f"source {i}"
                (folder / "mcp").mkdir(parents=True)
                for name in ("mcp/pack.sh", "mcp/manifest.json", "mcp/server.pl", "LICENSE", "peek.sh"):
                    shutil.copyfile(ROOT / name, folder / name)
                    os.utime(folder / name, (stamp, stamp))
                subprocess.run(["sh", folder / "mcp/pack.sh", work / f"{i}.mcpb"], cwd=work, check=True)
            self.assertEqual((work / "0.mcpb").read_bytes(), (work / "1.mcpb").read_bytes())

    def test_first_use(self):
        readme = (ROOT / "README.md").read_text()
        commands = readme.split("## Check the download", 1)[1].split("```sh\n", 1)[1].split("```", 1)[0]
        self.assertIn(commands, (ROOT / "skills/peek-quantum/SKILL.md").read_text())
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("gh", "curl"):
                path = Path(tmp) / name
                path.write_text(
                    '#!/bin/sh\necho "$1" >>"$LOG"\n[ "$1" != "$FAIL" ] || exit 1\nif [ "$1" = api ]; then printf "%040d\\n" 1; fi\n'
                )
                path.chmod(0o755)
            for fail, expected in (("release", 1), ("attestation", 1), ("none", 0)):
                env = dict(os.environ, TMPDIR=tmp, PATH=f"{tmp}:{os.environ['PATH']}", LOG=f"{tmp}/{fail}", FAIL=fail)
                result = subprocess.run(["sh", "-c", commands], env=env, capture_output=True, text=True, check=False, cwd=tmp)
                self.assertEqual(result.returncode, expected)
                self.assertEqual(bool(result.stdout), not expected)
                calls = Path(env["LOG"]).read_text().splitlines()
                self.assertEqual(calls, ["-fsSLO", "release"] + ([] if fail == "release" else ["api", "attestation"]))
