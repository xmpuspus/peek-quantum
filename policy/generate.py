"""Refresh the name table and the data-dependent parts of the schema and guide."""

import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TABLE = json.loads((ROOT / "policy/groups.json").read_text())
GROUPS = TABLE["tls"]


def render():
    entries, choices, lines = [], [], []
    for code, (name, kind) in GROUPS.items():
        if not re.fullmatch("[0-9a-f]{4}", code) or not re.fullmatch("[A-Za-z0-9-]+", name):
            raise ValueError("expected a four-digit ID and a literal group name")
        display = f'"{name}, an old draft"' if kind == "retired" else name
        entries.append(f"    {code}) echo {display};;\n")
        allowed = kind == "rfc10024"
        props = {
            "group_id": code,
            "group": name,
            "class": kind,
            "result": "GOOD" if allowed else "BAD",
            "reason": "allowed hybrid" if allowed else "outside RFC 10024",
        }
        choices.append({"properties": {k: {"const": v} for k, v in props.items()}})
        lines.append(f"| `{code}` | {name} | {kind} | {props['result']} |")
    shell = ROOT / "peek.sh"
    prefix, tail = shell.read_text().split("lock_name() {\n  case $1 in\n")
    _, suffix = tail.split("    010[0-4])")
    yield shell, prefix + "lock_name() {\n  case $1 in\n" + "".join(entries) + "    010[0-4])" + suffix
    path = ROOT / "policy/report.schema.json"
    schema = json.loads(path.read_text())
    schema["properties"]["registry"] = {"const": TABLE["version"]}
    schema["properties"]["class"]["enum"] = list(dict.fromkeys(row[1] for row in GROUPS.values())) + [None]
    schema["oneOf"][1]["oneOf"] = choices
    yield path, json.dumps(schema, indent=2) + "\n"
    header = [
        "# Group decisions for fresh HTTPS requests",
        "",
        f"Registry review date {TABLE['version']}. See [the evidence rules](session.md) and [sources](../policy/groups.json).",
        "",
        "A missing or unknown group gives STOP. This table only applies to complete evidence.",
        "",
        "| TLS ID | Group | Class | Decision |",
        "|---|---|---|---|",
    ]
    aliases = [f"- `{name}` means `{code}`" for name, code in TABLE["aliases"].items()]
    ssh = [f"- `{name}`" for name in TABLE["ssh"]]
    yield (
        ROOT / "docs/groups.md",
        "\n".join(
            [
                *header,
                *lines,
                "",
                "## TLS aliases",
                "",
                *aliases,
                "",
                "## SSH names for reference",
                "",
                "These names do not count as HTTPS evidence.",
                "",
                *ssh,
                "",
            ]
        ),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    for file, content in render():
        if args.check:
            if content != file.read_text():
                parser.error(f"refresh {file.name} with python3 policy/generate.py")
        else:
            file.write_text(content)
