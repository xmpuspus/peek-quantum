"""The numbers, links and commands in the documentation are right."""

import csv
import re
import shlex
import shutil
import subprocess
import unittest

from tests.helpers import PEEK, ROOT

PAGES = [p for p in ROOT.rglob("*.md") if "tmp" not in p.relative_to(ROOT).parts]
LANGUAGE = {"python": "python3", "node": "node", "ruby": "ruby", "php": "php", "golang": "go", "eclipse-temurin": "java", "rust": "cargo"}


def anchor(heading):
    """The name that GitHub gives to a heading."""
    return re.sub(r"[^\w\- ]", "", heading.strip().lower().replace("`", "")).replace(" ", "-")


def blocks(page, *kinds):
    return [text for kind, text in re.findall(r"^```(\w*)\n(.*?)^```", page.read_text(), re.S | re.M) if kind in kinds]


class Docs(unittest.TestCase):
    def test_links_inside_the_repo(self):
        self.assertGreater(len(PAGES), 7)
        for page in PAGES:
            for target in re.findall(r"\]\(([^)\s]+)\)", page.read_text()):
                if target.startswith("https://"):
                    continue
                name, _, part = target.partition("#")
                other = (page.parent / name).resolve() if name else page
                with self.subTest(page=page.name, link=target):
                    self.assertTrue(other.exists())
                    if part:
                        self.assertIn(part, [anchor(h) for h in re.findall(r"^#+ (.+)$", other.read_text(), re.M)])

    def test_one_version_everywhere(self):
        version = re.search(r"Version (\d+\.\d+\.\d+),", PEEK.read_text())[1]
        self.assertEqual(re.search(r"^## (\S+)$", (ROOT / "CHANGELOG.md").read_text(), re.M)[1], version)
        used = {v for p in PAGES for v in re.findall(r"xmpuspus/peek-quantum@v([\d.]+)", p.read_text())}
        self.assertEqual(used, {version})
        readme = (ROOT / "README.md").read_text()
        self.assertIn(f"releases/download/v{version}/peek.sh", readme)

    def test_pip_demo(self):
        readme = (ROOT / "README.md").read_text()
        demo = (ROOT / "demo/python.md").read_text()
        tape = (ROOT / "demo/hero.tape").read_text()
        for source in (readme, demo, tape):
            self.assertIn("pip index versions requests -i https://PEEK/simple", source)
        self.assertIn("/server must select a post-quantum group/", tape)
        self.assertIn("server must select a post-quantum group", PEEK.read_text())
        for tag, code in (("bookworm", 1), ("trixie", 0)):
            image = f"python:3.12-slim-{tag}"
            for source in (readme, demo, tape):
                self.assertIn(image, source)
            self.assertIn(f"{tag}:{code}", demo)
            verdict = "BAD" if code else "GOOD"
            self.assertRegex(demo, rf"`{re.escape(image)}` \| `sha256:[0-9a-f]{{64}}` \| {verdict} \|")
        self.assertIn("The Bookworm check returned exit code 1 in our test. The Trixie check returned 0.", readme)

    def test_the_example_line_for_a_tool(self):
        example = blocks(ROOT / "CONTRIBUTING.md", "sh")[0]
        self.assertIn("curl) ", example)
        self.assertIn(example, PEEK.read_text())

    def test_agent_numbers(self):
        """The table of AI agents in the README says the same as survey/agents.txt."""
        service = {
            "Claude Code": "api.anthropic.com",
            "Codex": "api.openai.com",
            "Copilot CLI": "api.githubcopilot.com",
            "Gemini CLI": "generativelanguage.googleapis.com",
        }
        *parts, last = (ROOT / "survey/agents.txt").read_text().split("== ")[1:]
        page = re.findall(r"^\| (\w[\w ]+) (\d[\d.]+) \| ([^|]+) \| ([^|]+) \|$", (ROOT / "README.md").read_text(), re.M)
        self.assertEqual(len(page), 5)
        self.assertEqual([f"{name} {version}" for name, version, *_ in page], [part.split("\n")[0] for part in parts])
        for (name, _, own, others), part in zip(page, parts, strict=True):
            servers = {}
            groups = {}
            for word, server, group in re.findall(r"^  (GOOD|BAD|STOP) +\S+ +(\S+) +([^,\s]+)", part, re.M):
                servers.setdefault(server, set()).add(word)
                if word != "STOP":
                    groups.setdefault(server, set()).add(group)
            api = service.get(name)
            words = servers.pop(api, set())
            expected = groups.pop(api, set())
            if name == "Copilot CLI":  # it did not reach this one, so there is a check of its own
                self.assertIn(f"BAD: {api} accepts only an old lock, X25519.", last)
                self.assertFalse(words)
                self.assertIn(f"separate check of `{api}`", own)
                expected = {"X25519"}
            if expected:
                self.assertEqual({own.split()[0]}, expected, name)
            else:
                self.assertEqual(own, "Not reached", name)
            good = sum(words == {"GOOD"} for words in servers.values())
            self.assertEqual(int((re.match(r"(\d+) selected X25519MLKEM768\b", others) or [0, 0])[1]), good, name)
            if servers and all(words == {"STOP"} for words in servers.values()):
                self.assertEqual(others, f"{len(servers)} destinations with STOP results")
            self.assertEqual(set(re.findall(r"`([^`]+)`", others)), {host for host, results in servers.items() if "BAD" in results}, name)
            for server, words in servers.items():
                self.assertEqual(f"`{server}`" in others, "BAD" in words, (name, server))
                for group in groups.get(server, set()):
                    if "BAD" in words:
                        self.assertIn(f"{group} for `{server}`", others, name)
                    else:
                        self.assertIn(f"selected {group}", others, name)

    def test_recorder_number(self):
        *rows, total = [line.split() for line in (ROOT / "tests/recorder.txt").read_text().splitlines()[3:]]
        same, extra, missed, warned = map(int, total[:4])
        more = sum(int(row[2]) > 0 for row in rows)
        self.assertIn(
            f"[{len(rows)} commands](tests/recorder.txt), Peek and a packet recorder both saw {same} connections. "
            f"The recorder saw {missed} more across {more} commands.",
            (ROOT / "README.md").read_text(),
        )
        self.assertEqual((len(rows), extra), (20, 0))
        # If the recorder saw more than "all", then "all" warned about it and did not say GOOD.
        self.assertTrue(all(int(row[3]) and row[4] != "GOOD" for row in rows if int(row[2])))

    def test_server_numbers(self):
        rows = re.findall(r"^  (GOOD|BAD|STOP) +(\S+) accepts", (ROOT / "survey/servers.txt").read_text(), re.M)
        old = {host for word, host in rows if word == "BAD"}
        for page in "README.md", "survey/README.md":
            text = (ROOT / page).read_text()
            table = re.search(r"\| (?:Servers|Only an old lock) \|\n\|---\|---\|\n((?:\|.*\n)+)", text)[1]
            self.assertEqual(set(re.findall(r"`([^`]+)`", table)), old, page)
            self.assertIn(f"{len(rows)} servers", text)
            self.assertRegex(text, rf"\b{len(rows) - len(old)} (of them )?accepted post-quantum key exchange")

    def test_survey_numbers(self):
        rows = list(csv.DictReader((ROOT / "survey/images.csv").read_text().splitlines()))
        answers = {r["image"]: r["answer"] for r in rows if r["tool"] == LANGUAGE[r["image"].split(":")[0]]}
        listed = [line for line in (ROOT / "survey/images.txt").read_text().splitlines() if not line.startswith("#")]
        self.assertEqual(sorted(answers), sorted(listed))
        ssl = {r["image"]: r["answer"] for r in rows if r["tool"] == "openssl"}
        different = sum(answers[tag] != value for tag, value in ssl.items())
        self.assertIn(f"In {different} of {len(ssl)} images", (ROOT / "README.md").read_text())
        old = {image for image, answer in answers.items() if answer == "BAD"}
        self.assertEqual({a for a in answers.values()}, {"GOOD", "BAD"})
        # The rule in the README: for three languages Debian decides, and for Java the version does.
        debian = {i for i in listed if i.split(":")[0] in ("python", "ruby", "php") and i.endswith("bookworm")}
        java = {f"eclipse-temurin:{v}-jdk" for v in (8, 11, 17, 21)}
        self.assertEqual(old, debian | java)
        for page in "README.md", "survey/README.md":
            text = (ROOT / page).read_text()
            self.assertIn(f"{len(listed)} official Docker images", text)
            self.assertRegex(text, rf"In {len(old)} of them|# {len(old)} of {len(listed)} ")
        self.assertIn(f"has all {len(listed)}", (ROOT / "survey/README.md").read_text())
        self.assertTrue(all(re.fullmatch(r"sha256:[0-9a-f]{64}", r["digest"]) for r in rows))

    def test_commands_have_the_right_form(self):
        known = {"run", "all", "image", "fix", "server", "ssh", "repo", "list", "csv", "expect", "compare", "app"}
        seen = set()
        for page in PAGES:
            for text in blocks(page, "sh", ""):
                for line in re.findall(r"sh (?:ci/)?peek\.sh([^|\n]*)", text):
                    words = shlex.split(line)
                    if words and "." in words[0]:  # a server does not need the word "server"
                        words.insert(0, "server")
                    if words:
                        self.assertIn(words[0], known, f"{page.name}: {line}")
                        self.assertGreater(len(words), words[0] != "repo", line)  # "repo" alone takes this folder
                        seen.add(words[0])
        self.assertEqual(seen, known)
        usage = re.findall(r"^#   sh peek\.sh (\w+)", PEEK.read_text(), re.M)
        self.assertEqual(set(usage), known)

    def test_action_inputs(self):
        action = (ROOT / "action.yml").read_text()
        inputs = set(re.findall(r"^  (\w+):$", action.split("runs:")[0], re.M))
        self.assertEqual(inputs, {"run", "all", "image", "server", "list", "expect", "report"})
        for name in inputs:
            binding = f"{name.upper()}: ${{{{ inputs.{name} }}}}"
            self.assertIn(binding, [line.strip() for line in action.splitlines()])
        for page in PAGES:
            for text in blocks(page, "yaml"):
                for block in re.findall(r"uses: xmpuspus/peek-quantum@\S+\n\s+with:\n((?:\s+\w+: .+\n)+)", text):
                    self.assertLessEqual(set(re.findall(r"^\s+(\w+):", block, re.M)), inputs)

    def test_locks_on_the_page(self):
        script = PEEK.read_text()
        page = (ROOT / "docs/how-it-works.md").read_text()
        for number, name in re.findall(r"^\| `(\w{4})` \| (\w+) \|$", page, re.M):
            self.assertIn(f"{number}) echo {name};;", script)

    def test_the_line_for_postgres(self):
        [line] = {text.strip() for text in blocks(ROOT / "docs/fixes.md", "") if text.startswith("ssl_groups")}
        self.assertIn(line, PEEK.read_text())
        [example] = [text for text in blocks(ROOT / "README.md", "") if text.startswith("BAD: db.example.com")]
        self.assertIn(line, example)
        self.assertIn("MySQL 26.7 or newer", PEEK.read_text())
        tried = (ROOT / "tests/databases.sh").read_text()
        for image in "postgres:18", "mysql:26.7", "mariadb:11.8":
            self.assertIn(image, tried)

    def test_the_old_key_and_sops(self):
        """The page about "repo" shows a part of the real result. After "sops rotate", the old key does not work any more."""
        result = (ROOT / "survey/sops.txt").read_text()
        [example] = [text for text in blocks(ROOT / "docs/repo.md", "") if text.startswith("== ")]
        self.assertIn(example, result)
        before, after = result.split("== Run sops rotate")
        self.assertIn("  db_password: made-up-2\n  mail_password: made-up-2\n", before)
        self.assertNotIn("_password:", after)
        self.assertEqual(after.count("sops cannot open it"), 2)
        tools = re.match(r"sops (\S+) and age v(\S+), on ", result)
        for page in "docs/repo.md", "survey/README.md":
            self.assertIn(f"sops {tools[1]} and age {tools[2]}", (ROOT / page).read_text())

    @unittest.skipUnless(shutil.which("ssh"), "needs ssh")
    def test_the_line_for_ssh(self):
        [line] = {text.strip() for text in blocks(ROOT / "docs/fixes.md", "") if text.startswith("KexAlgorithms")}
        name, value = line.split()
        done = subprocess.run(
            ["ssh", "-G", "-F", "/dev/null", f"-o{name}={value}", "example.com"], capture_output=True, text=True, check=False
        )
        if "Bad SSH2 KexAlgorithms" in done.stderr:
            self.skipTest("this ssh does not know both names")
        first = re.search(r"^kexalgorithms (\S+)", done.stdout, re.M)[1].split(",")[0]
        self.assertEqual(first, "mlkem768x25519-sha256")


if __name__ == "__main__":
    unittest.main()
