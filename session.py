"""Check a fresh HTTPS response from a trusted test. No network or disk discovery."""

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TABLE = json.loads((ROOT / "policy/groups.json").read_text())
VERSION = re.search(r"^# Version ([0-9.]+),", (ROOT / "peek.sh").read_text(), re.MULTILINE)[1]
GROUPS = TABLE["tls"]
BY_NAME = {name.lower(): code for code, (name, _) in GROUPS.items()}
BY_NAME.update(TABLE["aliases"])


def fingerprint(path):
    if not path.is_file():
        raise OSError("expected a regular build file")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def evaluate(data, expected):
    """Keep arbitrary application output out of reports, including on STOP."""
    if not isinstance(data, dict) or data.get("source") != "https-response":
        return "STOP", "need an application response"
    if type(data.get("port")) is not int or not isinstance(data.get("host"), str):
        return "STOP", "missing destination"
    if (data["host"].lower(), data["port"]) != expected:
        return "STOP", "destination mismatch"
    if data.get("verified") is not True or data.get("resumed") is not False:
        return "STOP", "need a fresh connection with a verified server"
    if type(data.get("status")) is not int or not 200 <= data["status"] <= 599:
        return "STOP", "missing final HTTP response"
    if data.get("protocol") != "TLSv1.3":
        return "STOP", "need TLS 1.3 evidence"
    return decide_group(data.get("group"))


def decide_group(group):
    code = group.lower() if isinstance(group, str) else ""
    code = BY_NAME.get(code, code)
    if code not in GROUPS:
        return "STOP", "unknown group"
    return ("GOOD" if GROUPS[code][1] == "rfc10024" else "BAD"), code


def report(data, expected, alias, artifact):
    result, detail = evaluate(data, expected)
    complete = result != "STOP"
    code = detail if complete else None
    name, kind = GROUPS[code] if complete else (None, None)
    signature = data.get("signature") if complete else None
    if not isinstance(signature, str) or not re.fullmatch(r"[A-Za-z0-9_+-]{1,64}", signature):
        signature = None
    return {
        "schema": "peek-session-v1",
        "tool_version": VERSION,
        "policy": "fresh-rfc10024-v1",
        "registry": TABLE["version"],
        "observed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "service": alias,
        "artifact_sha256": fingerprint(artifact),
        "source": "https-response" if complete else None,
        "server_verified": True if complete else None,
        "resumed": False if complete else None,
        "protocol": "TLSv1.3" if complete else None,
        "handshake_signature": signature,
        "group_id": code,
        "group": name,
        "class": kind,
        "complete": complete,
        "result": result,
        "reason": detail if not complete else ("allowed hybrid" if result == "GOOD" else "outside RFC 10024"),
    }


def inventory(row):
    component = {
        "type": "application",
        "name": row["service"],
        "bom-ref": "tested-build",
        "hashes": [{"alg": "SHA-256", "content": row["artifact_sha256"]}],
    }
    group = {
        "type": "cryptographic-asset",
        "bom-ref": "negotiated-group",
        "name": row["group"],
        "cryptoProperties": {"assetType": "algorithm"},
        "properties": [{"name": "peek:tls-group-id", "value": row["group_id"]}, {"name": "peek:observation", "value": row["source"]}],
    }
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": component},
        "components": [group],
        "dependencies": [{"ref": "tested-build", "dependsOn": ["negotiated-group"]}],
    }


def write_private(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")


def unique_fields(pairs):
    if len(pairs) != len(dict(pairs)):
        raise ValueError("ambiguous application evidence")
    return dict(pairs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expect", required=True, help="DNS name and port, for example localhost:443")
    parser.add_argument("--alias", required=True, help="public service label")
    parser.add_argument("--artifact", type=Path, required=True, help="build file used by this test")
    parser.add_argument("--report", type=Path, required=True, help="new private JSON file")
    parser.add_argument("--cbom", type=Path, help="new CycloneDX file for complete results")
    args = parser.parse_args()
    host, _, port = args.expect.rpartition(":")
    labels = host.split(".")
    if len(host) > 253 or any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label) for label in labels):
        parser.error("use a DNS name and port")
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        parser.error("use a DNS name and port")
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,47}", args.alias):
        parser.error("use a short public alias")
    try:
        raw = sys.stdin.buffer.read(16385) if sys.stdin is not None else b""
        data = json.loads(raw, object_pairs_hook=unique_fields) if len(raw) <= 16384 else None
    except (ValueError, RecursionError, OSError):
        data = None
    os.umask(0o077)
    try:
        if args.cbom and args.cbom.resolve() == args.report.resolve():
            parser.error("use separate files for the report and inventory")
        if os.path.lexists(args.report):
            parser.error("use a new report file")
        row = report(data, (host.lower(), int(port)), args.alias, args.artifact)
        if args.cbom and row["complete"]:
            write_private(args.cbom, inventory(row))
        write_private(args.report, row)
    except OSError:
        print("STOP: check the build path and use new files in a private folder.", file=sys.stderr)
        return 2
    print(f"{row['result']}: {args.alias} | {row['group'] or 'unknown'} | {row['reason']}")
    return {"GOOD": 0, "BAD": 1, "STOP": 2}[row["result"]]


if __name__ == "__main__":
    sys.exit(main())
