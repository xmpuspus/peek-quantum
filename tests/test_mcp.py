"""The MCP server: old and new clients get right answers, and no input can start a command."""

import json
import re
import shutil
import subprocess
import unittest
import zipfile

from tests.helpers import NEW, OLD, PEEK, ROOT, Case, picks, serve
from tests.test_databases import postgres

SERVER = ROOT / "mcp/server.pl"
MODERN = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}
HAS_JSON = shutil.which("perl") and not subprocess.run(["perl", "-MJSON::PP", "-e", "1"], capture_output=True, check=False).returncode


@unittest.skipUnless(HAS_JSON, "needs the full Perl")
class Mcp(Case):
    def talk(self, *requests, file=SERVER):
        """Send each request on a line of its own, and return the answers by their id."""
        lines = [r if isinstance(r, str) else json.dumps({"jsonrpc": "2.0", **r}) for r in requests]
        done = subprocess.run(["perl", file], input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=90, check=False)
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        return [json.loads(line) for line in done.stdout.splitlines()]

    def call(self, name, file=SERVER, **arguments):
        [answer] = self.talk({"id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}}, file=file)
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
                self.assertIn("GOOD covers key exchange only.", result["content"][0]["text"])
                self.assertIn(
                    "A sufficiently powerful quantum computer can break classical key exchange such as X25519.",
                    result["content"][0]["text"],
                )
                self.assertIn("Anyone on the network path can read unencrypted traffic.", result["content"][0]["text"])

    def test_a_database(self):
        with serve(postgres(picks(NEW, OLD))) as new, serve(postgres(word=b"N")) as none:
            for server, word, text in (
                (f"postgres://{new}", "GOOD", "Your app can still use an old lock, or no lock."),
                (f"postgresql+asyncpg://{none}", "BAD", "does not encrypt."),
                (f"mongodb://{new}", "STOP", "I do not know that kind of server."),
            ):
                result = self.call("check_servers", servers=[server])
                self.assertEqual((result["isError"], result["structuredContent"]["answer"]), (False, word))
                self.assertIn(text, result["content"][0]["text"])
            # An assistant can copy the whole address of an app. The answer must not repeat its password, and must not use it.
            for server in (
                f"postgres://me:Made-Up@{new}/app",
                f"postgres://me:Made/Up@{new}/app",
                f"postgres://{new}/app?password=Made-Up",
                f"postgres://{new}?password=Made-Up",
                f"me:Made-Up@{new}",
                "postgres://me:Made-Up",
                f"https://Made-Up@{new}",
            ):
                with self.subTest(server):
                    result = self.call("check_servers", servers=[new, server])
                    self.assertTrue(result["isError"])
                    self.assertNotRegex(json.dumps(result), "Made|Up@")
                    self.assertIn("Leave out the user, the password", result["content"][0]["text"])

    def test_the_words_and_the_end_of_the_script(self):
        # Another script takes the place of peek.sh, so that we see its words and decide how it ends.
        server = self.dir / "server.pl"
        shutil.copy(SERVER, server)

        def with_script(steps, name="check_this_computer", **arguments):
            self.write("peek.sh", "# Version 1.2.3,\n" + steps)
            result = self.call(name, file=server, **arguments)
            return result["structuredContent"]["answer"], result["content"][0]["text"]

        for name, arguments, words in (
            ("check_servers", {"servers": ["a.com", "b.com:8443"]}, "server a.com b.com:8443"),
            ("check_ssh", {"server": "a.com"}, "ssh a.com"),
            ("check_this_computer", {}, ""),
        ):
            answer, text = with_script('echo "GOOD: [$*]"', name, **arguments)
            self.assertEqual((answer, text.splitlines()[0]), ("GOOD", f"GOOD: [{words}]"))
            self.assertEqual("This app and your terminal may use different copies" in text, not words)
        for steps, want in (
            ("echo BAD: x; exit 1", "BAD"),
            ("echo STOP: x; exit 2", "STOP"),
            # An answer needs the right word and the right end. A script that something killed has neither.
            ("kill -9 $$", "STOP"),
            ("echo GOOD: x; kill -9 $$", "STOP"),
            ("exit 0", "STOP"),
            ("exit 1", "STOP"),
            ("echo GOOD: x; exit 1", "STOP"),
            ("echo BAD: x; exit 0", "STOP"),
        ):
            with self.subTest(steps):
                answer, text = with_script(steps)
                self.assertEqual(answer, want)
                self.assertIn(f"{want}: ", text)

    def test_input_cannot_start_a_command(self):
        ran = self.dir / "ran"
        for name, arguments in (
            ("check_servers", {"servers": [f"$(touch {ran})"]}),
            ("check_servers", {"servers": [f"a.com;touch {ran}"]}),
            ("check_servers", {"servers": ["a.com until 2099-01-01"]}),
            ("check_servers", {"servers": []}),
            ("check_servers", {"servers": ["a.com"] * 17}),
            ("check_servers", {"servers": "a.com"}),
            ("check_servers", {"servers": [{"a": 1}]}),
            ("check_servers", {"servers": ["-h"]}),
            ("check_ssh", {"server": f"-oProxyCommand=touch {ran}"}),
            ("check_ssh", {"server": "a.com\n-v"}),
            ("check_ssh", {"server": "a.com:22"}),  # the script takes a port only as "-p 22"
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
            {"id": 4, "method": ["tools/list"]},
            {"method": "notifications/cancelled"},
        )
        self.assertEqual([a["error"]["code"] for a in answers], [-32700, -32600, -32600, -32601, -32602, -32600, -32600])

    @unittest.skipUnless(shutil.which("zip"), "needs zip")
    def test_the_bundle_has_four_files(self):
        file = self.dir / "a.mcpb"
        subprocess.run(["sh", ROOT / "mcp/pack.sh", file], check=True, capture_output=True, cwd=self.dir)
        with zipfile.ZipFile(file) as bundle:
            found = {name: bundle.read(name) for name in bundle.namelist()}
        files = [PEEK, ROOT / "LICENSE", SERVER, ROOT / "mcp/manifest.json"]
        self.assertEqual(found, {path.name: path.read_bytes() for path in files})
        # A wrong name must not delete a file.
        self.write("notes.txt", "keep")
        done = subprocess.run(["sh", ROOT / "mcp/pack.sh", "notes.txt"], check=False, capture_output=True, cwd=self.dir)
        self.assertEqual((done.returncode, (self.dir / "notes.txt").read_text()), (2, "keep"))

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
