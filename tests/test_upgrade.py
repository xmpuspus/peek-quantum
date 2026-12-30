"""The upgrade only exposes verified files. A local stand-in supplies the downloads."""

import hashlib
import json
import os
import subprocess
import tarfile

from tests.helpers import ROOT, Case


class Upgrade(Case):
    def test_stage(self):
        if not (ROOT / ".git").exists():
            self.skipTest("needs a git checkout")
        from distribution import FILES

        inputs = ["mcp", "policy", "release.sh", "distribution.py", *FILES]
        if subprocess.run(["git", "diff", "--quiet", "HEAD", "--", *inputs], cwd=ROOT, check=False).returncode:
            self.skipTest("release assets differ from HEAD")
        draft = self.dir / "draft"
        subprocess.run(["sh", ROOT / "release.sh", draft], cwd=ROOT, check=True, capture_output=True)
        [sums] = draft.glob("*.sha256")
        (toolkit,) = draft.glob("*.tar")
        (inventory,) = draft.glob("*.cdx.json")
        rows = {c["name"]: c["hashes"][0]["content"] for c in json.loads(inventory.read_text())["components"]}
        for item in draft.iterdir():
            if item != inventory:
                self.assertEqual(rows[item.name], hashlib.sha256(item.read_bytes()).hexdigest())
        with tarfile.open(toolkit) as archive:
            self.assertEqual(archive.getnames(), [f"{toolkit.stem}/{p}" for p in FILES])
            for member in archive:
                self.assertTrue(member.isfile())
                digest = hashlib.sha256(archive.extractfile(member).read()).hexdigest()
                self.assertEqual(digest, rows[member.name.split("/", 1)[1]])
        entries = {name: digest for digest, name in (line.split() for line in sums.read_text().splitlines())}
        self.assertEqual(set(entries), {"peek.sh", "peek-quantum.mcpb"})
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((draft / name).read_bytes()).hexdigest(), digest)

    def test_interrupted(self):
        old = self.dir / "installed"
        old.write_text("old")
        self.write("check.sh", "exit 0")
        self.write("sums.sh", "exit 0")
        path = self.path("mv", "mktemp", curl='echo partial > "$4"\n[ "${2##*/}" != peek-quantum.mcpb ]')
        folder = self.dir / "upgrade"
        done = subprocess.run(
            ["sh", ROOT / "upgrade.sh", self.dir, "owner", "1.2.3", folder],
            cwd=self.dir,
            env={**os.environ, "PATH": path},
            capture_output=True,
            check=False,
        )
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(list(folder.iterdir()), [])
        self.assertEqual(old.read_text(), "old")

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
