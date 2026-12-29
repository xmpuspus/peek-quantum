"""The upgrade only exposes verified files. A local stand-in supplies the downloads."""

import hashlib
import os
import shutil
import subprocess

from tests.helpers import ROOT, Case


class Upgrade(Case):
    def test_stage(self):
        if not shutil.which("zip") or not (ROOT / ".git").exists():
            self.skipTest("needs a git checkout and zip")
        if subprocess.run(["git", "diff", "--quiet", "HEAD", "--", "peek.sh", "mcp", "LICENSE"], cwd=ROOT, check=False).returncode:
            self.skipTest("release assets differ from HEAD")
        draft = self.dir / "draft"
        subprocess.run(["sh", ROOT / "release.sh", draft], cwd=ROOT, check=True, capture_output=True)
        [sums] = draft.glob("*.sha256")
        entries = {name: digest for digest, name in (line.split() for line in sums.read_text().splitlines())}
        self.assertEqual(set(entries), {"peek.sh", "peek-quantum.mcpb"})
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((draft / name).read_bytes()).hexdigest(), digest)

    def test_invalid_version(self):
        dest = self.dir / "result"
        done = subprocess.run(
            ["sh", ROOT / "upgrade.sh", self.dir, "owner", "invalid", dest],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(done.returncode, 2)
        version = (ROOT / "CHANGELOG.md").read_text().split("## ", 1)[1].split()[0]
        self.assertIn(f"Give a release number such as {version}.", done.stderr)
        self.assertFalse(dest.exists())

    def test_output(self):
        self.write("check.sh", "exit 2")
        self.write(
            "sums.sh",
            'test "$1:$3" = "owner:peek-quantum-1.2.3.sha256" && test -f "$2.minisig2" && '
            'test "$(cat "$4")/$(cat "$5")" = peek.sh/peek-quantum.mcpb && exit "$RESULT"; exit 2',
        )
        base = "https://github.com/xmpuspus/peek-quantum/releases/download/v1.2.3"
        path = self.path("mv", "mktemp", curl=f'test "$2" = "{base}/${{2##*/}}" || exit 3\necho "${{2##*/}}" > "$4"')
        for code in (0, 1, 2):
            folder = self.dir / f"result-{code}"
            done = subprocess.run(
                ["sh", ROOT / "upgrade.sh", self.dir, "owner", "1.2.3", folder],
                cwd=self.dir,
                env={**os.environ, "PATH": path, "RESULT": str(code)},
                capture_output=True,
                check=False,
            )
            self.assertEqual(done.returncode, code, done.stderr)
            self.assertEqual(sorted(p.name for p in folder.iterdir()), [] if code else ["peek-quantum.mcpb", "peek.sh"])
