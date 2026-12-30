#!/bin/sh
# Build a repeatable zip with Python 3. The installed bundle only needs Perl and sh.
set -eu
file=${1:-peek-quantum.mcpb}
case $file in *.mcpb) ;; *) echo "The name of the file must end with .mcpb" >&2; exit 2;; esac
python3 - "$(dirname "$0")/.." "$file" <<'PY'
import pathlib
import sys
import tempfile
import zipfile

root = pathlib.Path(sys.argv[1])
output = pathlib.Path(sys.argv[2]).absolute()
with tempfile.TemporaryDirectory(dir=output.parent) as work:
    built = pathlib.Path(work) / "bundle.mcpb"
    with zipfile.ZipFile(built, "x") as archive:
        for name in ("peek.sh", "LICENSE", "mcp/server.pl", "mcp/manifest.json"):
            source = root / name
            member = zipfile.ZipInfo(source.name, (1980, 1, 1, 0, 0, 0))
            member.create_system = 3
            member.external_attr = 0o100644 << 16
            archive.writestr(member, source.read_bytes(), compress_type=zipfile.ZIP_STORED)
    built.replace(output)
PY
echo "$file"
