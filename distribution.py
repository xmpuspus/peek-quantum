"""Build the optional session toolkit and the release file inventory after release.sh."""

import hashlib
import io
import json
import re
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FILES = (
    "LICENSE",
    "peek.sh",
    "session.py",
    "baseline.py",
    "example/https_test.py",
    "example/signed_demo.py",
    "policy/groups.json",
    "policy/report.schema.json",
    "docs/session.md",
    "docs/groups.md",
)


def release_version():
    match = re.search(r"^# Version ([0-9]+\.[0-9]+\.[0-9]+),", (ROOT / "peek.sh").read_text(), re.MULTILINE)
    if not match or any(json.loads((ROOT / file).read_text())["version"] != match[1] for file in ("mcp/manifest.json", "mcp/server.json")):
        raise SystemExit("Match the versions in peek.sh, mcp/manifest.json and mcp/server.json before building.")
    return match[1]


def build(dest):
    version = release_version()
    name = f"peek-quantum-{version}"
    if (dest / "peek.sh").read_bytes() != (ROOT / "peek.sh").read_bytes():
        raise ValueError("Run release.sh on this checkout first")
    with tarfile.open(dest / f"{name}.tar", "x", format=tarfile.USTAR_FORMAT) as archive:
        for path in FILES:
            data = (ROOT / path).read_bytes()
            member = tarfile.TarInfo(f"{name}/{path}")
            member.size = len(data)
            member.mode = 0o644
            archive.addfile(member, io.BytesIO(data))
    items = []
    for folder, files in (
        (dest, ("peek-quantum.mcpb", f"{name}.tar", f"{name}.sha256")),
        (ROOT, (*FILES, "mcp/server.pl", "mcp/manifest.json")),
    ):
        for path in files:
            sha = hashlib.sha256((folder / path).read_bytes()).hexdigest()
            items.append({"type": "file", "name": path, "hashes": [{"alg": "SHA-256", "content": sha}]})
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "peek-quantum", "version": version}},
        "components": items,
    }
    with (dest / f"{name}.cdx.json").open("xb") as out:
        out.write((json.dumps(bom, indent=2, sort_keys=True) + "\n").encode())


if __name__ == "__main__":
    if sys.argv[1] == "--version":
        print(release_version())
    else:
        build(Path(sys.argv[1]))
