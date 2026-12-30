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
            expected = (work / "0.mcpb").read_bytes()
            self.assertEqual(expected, (work / "1.mcpb").read_bytes())
            target = work / "1.mcpb"
            target.write_bytes(b"older build")
            subprocess.run(["sh", folder / "mcp/pack.sh", target], cwd=work, check=True)
            self.assertEqual(target.read_bytes(), expected)
            (folder / "LICENSE").unlink()
            failed = subprocess.run(["sh", folder / "mcp/pack.sh", target], cwd=work, capture_output=True, check=False)
            self.assertNotEqual(failed.returncode, 0)
            self.assertEqual(target.read_bytes(), expected)

    def test_first_use(self):
        readme = (ROOT / "README.md").read_text()
        commands = readme.split("## Check the download", 1)[1].split("```sh\n", 1)[1].split("```", 1)[0]
        self.assertIn(commands, (ROOT / "skills/peek-quantum/SKILL.md").read_text())
        upgrade = (ROOT / "docs/upgrade.md").read_text().split("```sh\n", 1)[1].split("```", 1)[0]
        version = (ROOT / "CHANGELOG.md").read_text().split("## ", 1)[1].split()[0]
        repo = "xmpuspus/peek-quantum"
        tag = f"v{version}"
        sha = "b" * 40
        for recipe, file, option in ((commands, "peek.sh", "--repo"), (upgrade, "peek-quantum.mcpb", "-R")):
            expected = [
                f"-fsSLO https://github.com/{repo}/releases/download/{tag}/{file}"
                if file == "peek.sh"
                else f"release download {tag} -R {repo} --pattern {file}",
                f"release verify-asset {tag} {file} {option} {repo}",
                f"api repos/{repo}/commits/{tag} --jq .sha",
                (
                    f"attestation verify {file} {option} {repo} --source-digest {sha} --source-ref refs/heads/main "
                    f"--limit 1000 --signer-workflow {repo}/.github/workflows/test.yml"
                ),
            ]
            with tempfile.TemporaryDirectory() as tmp:
                for name in ("gh", "curl"):
                    stub = Path(tmp) / name
                    stub.write_text(
                        '#!/bin/sh\necho "$*" >>"$LOG"\n[ "$*" != "$FAIL" ] || exit 1\nif [ "$1" = api ]; then echo "$SHA"; fi\n'
                    )
                    stub.chmod(0o755)
                for number, fail in enumerate([*expected, ""]):
                    log = Path(tmp) / str(number)
                    env = dict(os.environ, TMPDIR=tmp, PATH=f"{tmp}:{os.environ['PATH']}", LOG=str(log), FAIL=fail, SHA=sha)
                    result = subprocess.run(["sh", "-c", recipe], env=env, capture_output=True, text=True, check=False, cwd=tmp)
                    self.assertEqual(result.returncode, int(bool(fail)), result.stderr)
                    self.assertEqual(bool(result.stdout), not fail)
                    self.assertEqual(log.read_text().splitlines(), expected[: number + 1])
