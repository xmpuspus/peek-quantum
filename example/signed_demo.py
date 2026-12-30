"""Check each sample build with Paste, run it locally, then compare the Peek reports."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = """import json
from pathlib import Path
from https_test import request

data, port = request({group!r}, Path.cwd())
print(json.dumps([data, port]))
"""


def run(*cmd, **kwargs):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=60, **kwargs).stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paste", type=Path, help="trusted Paste checkout or release folder")
    parser.add_argument("output", type=Path, help="new folder for three private reports")
    args = parser.parse_args()
    checker = args.paste.resolve() / "check.sh"
    output = args.output.resolve()
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        tool = os.getenv("MINISIGN") or "minisign"
        run(tool, "-G", "-W", "-s", "test.key", "-p", "test.pub", cwd=folder)
        key = (folder / "test.pub").read_text().splitlines()[1]
        for name, group in [("before", "X25519"), ("after", "X25519MLKEM768")]:
            app = folder / f"{name}.py"
            app.write_text(APP.format(group=group))
            run(tool, "-S", "-W", "-s", "test.key", "-m", app.name, cwd=folder)
            run("sh", checker, key, app.name, cwd=folder)
            installed = folder / "installed.py"
            shutil.copyfile(app, installed)
            digest = hashlib.sha256(app.read_bytes()).hexdigest()
            if hashlib.sha256(installed.read_bytes()).hexdigest() != digest:
                raise ValueError("installed file differs from the checked file")
            print(f"Paste GOOD | {name} | {digest}", flush=True)
            env = dict(os.environ, PYTHONPATH=str(ROOT / "example"))
            result = run(sys.executable, installed, cwd=folder, env=env)
            data, port = json.loads(result)
            cases = [(name, data, 1 if name == "before" else 0)]
            if name == "after":
                cases.append(("incomplete", {}, 2))
            for label, evidence, code in cases:
                report = output / f"{label}.json"
                cmd = [
                    sys.executable,
                    ROOT / "session.py",
                    "--alias",
                    "checkout",
                    "--expect",
                    f"127.0.0.1:{port}",
                    "--artifact",
                    installed,
                    "--report",
                    report,
                ]
                done = subprocess.run(cmd, input=json.dumps(evidence), text=True, timeout=30, check=False)
                row = json.loads(report.read_text())
                if done.returncode != code or row["artifact_sha256"] != digest or row["result"] != ["GOOD", "BAD", "STOP"][code]:
                    raise ValueError("unexpected result in the upgrade rehearsal")


if __name__ == "__main__":
    main()
