"""The MCP server: old and new clients get right answers, and no input can start a command."""

import json
import re
import shutil
import subprocess
import unittest

from tests.helpers import NEW, OLD, PEEK, ROOT, Case, picks, serve

SERVER = ROOT / "mcp/server.pl"
MODERN = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}
HAS_JSON = shutil.which("perl") and not subprocess.run(["perl", "-MJSON::PP", "-e", "1"], capture_output=True, check=False).returncode


@unittest.skipUnless(HAS_JSON, "needs the full Perl")
class Mcp(Case):
    def talk(self, *requests):
        """Send each request on a line of its own, and return the answers by their id."""
        lines = [r if isinstance(r, str) else json.dumps({"jsonrpc": "2.0", **r}) for r in requests]
        done = subprocess.run(["perl", SERVER], input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=90, check=False)
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        return [json.loads(line) for line in done.stdout.splitlines()]

    def call(self, name, **arguments):
        [answer] = self.talk({"id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}})
        return answer["result"]

    def test_a_client_with_a_handshake(self):
        for version, want in ("2024-11-05", "2024-11-05"), ("2025-11-25", "2025-11-25"), ("1999-01-01", "2025-11-25"):
            hello, tools = self.talk(
                {"id": 1, "method": "initialize", "params": {"protocolVersion": version, "capabilities": {}}},
                {"method": "notifications/initialized"},
                {"id": "two", "method": "tools/list"},
            )
            self.assertEqual((hello["id"], hello["result"]["protocolVersion"], tools["id"]), (1, want, "two"))
            self.assertNotIn("resultType", tools["result"])
        self.assertEqual(hello["result"]["serverInfo"]["version"], re.search(r"Version ([\d.]+),", PEEK.read_text())[1])
        self.assertEqual([t["name"] for t in tools["result"]["tools"]], ["check_servers", "check_ssh", "check_this_computer"])

    def test_a_client_without_a_handshake(self):
        found, tools, other = self.talk(
            {"id": 1, "method": "server/discover", "params": {"_meta": MODERN}},
            {"id": 2, "method": "tools/list", "params": {"_meta": MODERN}},
            {"id": 3, "method": "tools/list", "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "1900-01-01"}}},
        )
        self.assertIn("2026-07-28", found["result"]["supportedVersions"])
        for result in found["result"], tools["result"]:
            self.assertEqual((result["resultType"], result["cacheScope"]), ("complete", "public"))
        self.assertEqual((other["error"]["code"], other["error"]["data"]["requested"]), (-32022, "1900-01-01"))

    def test_answers(self):
        with serve(picks(NEW, OLD)) as new, serve(picks(OLD)) as old:
            for servers, word in ([new], "GOOD"), ([new, old], "BAD"), (["127.0.0.1:1"], "STOP"):
                result = self.call("check_servers", servers=servers)
                self.assertEqual((result["isError"], result["structuredContent"]["answer"]), (False, word))
                self.assertIn(f"{word}: ", result["content"][0]["text"])
                self.assertIn("GOOD does not mean that the service is safe", result["content"][0]["text"])

    def test_input_cannot_start_a_command(self):
        ran = self.dir / "ran"
        for name, arguments in (
            ("check_servers", {"servers": [f"$(touch {ran})"]}),
            ("check_servers", {"servers": [f"a.com;touch {ran}"]}),
            ("check_servers", {"servers": ["a.com until 2099-01-01"]}),
            ("check_servers", {"servers": []}),
            ("check_servers", {"servers": "a.com"}),
            ("check_servers", {"servers": [{"a": 1}]}),
            ("check_servers", {"servers": ["-h"]}),
            ("check_ssh", {"server": f"-oProxyCommand=touch {ran}"}),
            ("check_ssh", {"server": "a.com\n-v"}),
            ("check_ssh", {}),
        ):
            with self.subTest(arguments):
                result = self.call(name, **arguments)
                self.assertTrue(result["isError"])
                self.assertNotIn("structuredContent", result)
        self.assertFalse(ran.exists())

    def test_broken_requests(self):
        answers = self.talk(
            "not json",
            "[1]",
            '"x"',
            {"id": 1, "method": "nothing"},
            {"id": 2, "method": "tools/call", "params": {"name": "run"}},
            {"id": 3},
        )
        self.assertEqual([a["error"]["code"] for a in answers], [-32700, -32600, -32600, -32601, -32602])

    def test_the_bundle_says_the_same(self):
        manifest = json.loads((ROOT / "mcp/manifest.json").read_text())
        [tools] = self.talk({"id": 1, "method": "tools/list"})
        self.assertEqual([t["name"] for t in manifest["tools"]], [t["name"] for t in tools["result"]["tools"]])
        version = re.search(r"Version ([\d.]+),", PEEK.read_text())[1]
        entry = json.loads((ROOT / "mcp/server.json").read_text())
        self.assertEqual((manifest["version"], entry["version"]), (version, version))
        self.assertLessEqual(len(entry["description"]), 100, "the registry refuses a longer one")
        # Each fixed download address must give this version.
        for text in entry["packages"][0]["identifier"], (ROOT / "skills/peek-quantum/SKILL.md").read_text():
            self.assertEqual(re.findall(r"releases/download/v([\d.]+)/", text), [version])
