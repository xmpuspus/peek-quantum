"""Check one saved report against a trusted receipt before using it as a baseline."""

import argparse
import hashlib
import json
import sys
from datetime import datetime
from pathlib import Path

from session import ROOT, unique_fields


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--alias", required=True)
    parser.add_argument("--artifact-sha256", required=True)
    parser.add_argument("--report-sha256", required=True)
    args = parser.parse_args()
    try:
        import jsonschema
    except ImportError:
        parser.error("the optional baseline check needs jsonschema 4.18 or later")
    try:
        if not args.report.is_file():
            parser.error("use a regular report file")
        with args.report.open("rb") as stream:
            raw = stream.read(16385)
        if len(raw) > 16384 or hashlib.sha256(raw).hexdigest() != args.report_sha256:
            parser.error("report digest or size differs from the approved report")
        schema = json.loads((ROOT / "policy/report.schema.json").read_text())
        row = json.loads(raw, object_pairs_hook=unique_fields)
        jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker()).validate(row)
        stamp = row["observed_at"]
        datetime.fromisoformat(stamp)
        if row["service"] != args.alias or row["artifact_sha256"] != args.artifact_sha256:
            parser.error("service or artifact differs from the approved build")
    except (ValueError, RecursionError, OSError, jsonschema.exceptions.ValidationError):
        parser.error("cannot read a valid report for this policy and registry")
    print(f"{row['result']}: {row['service']} | {row['group'] or 'unknown'} | {row['reason']}")
    return {"GOOD": 0, "BAD": 1, "STOP": 2}[row["result"]]


if __name__ == "__main__":
    sys.exit(main())
