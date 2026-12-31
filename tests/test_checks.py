"""The five checks, against servers and programs on this computer. Some of them are broken, slow or dishonest."""

import contextlib
import csv
import io
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import call, patch

from tests.helpers import (
    NEW,
    OLD,
    PEEK,
    REFUSED,
    ROOT,
    SHELLS,
    Case,
    client_cpu,
    extension,
    groups_in,
    hello,
    picks,
    read_hello,
    reply,
    run_steps,
    serve,
)
from tests.test_messages import packet


def slow(data, size=9, pause=0.002):
    def answer(line):
        read_hello(line)
        for i in range(0, len(data), size):
            line.sendall(data[i : i + size])
            time.sleep(pause)
        line.recv(1)

    return answer


def always(data):
    def answer(line):
        line.recv(5000)
        line.sendall(data)

    return answer


RISK = "A sufficiently powerful quantum computer can break\n  classical key exchange such as X25519 or P-256."


class Server(Case):
    def test_new_lock(self):
        with serve(picks(NEW, OLD)) as host:
            for address in host, f"https://{host}/page?x=1", f"tls://{host}":
                self.check("GOOD", self.peek("server", address), f"{host} accepts the new lock, X25519MLKEM768.")

    def test_a_helper_that_ends_at_a_bad_moment(self):
        """If a helper ends while the sh of macOS opens a pipe, that sh gives up. Then the check must not wait without an end."""
        ends = "for i in 1 2 3 4 5 6 7 8 9; do kill -CHLD $PPID; sleep 0.01; done >/dev/null 2>&1 &"
        path = self.path("perl", "nc", mkfifo=f'{shutil.which("mkfifo")} "$@"; {ends}', sh='sleep 0.3; exec /bin/sh "$@"')
        with serve(picks(NEW)) as host:
            self.check("GOOD", self.peek("server", host, path=path, wait=9), "accepts the new lock")

    def test_old_lock(self):
        for group, name in ((OLD, "X25519"), (0x17, "P-256"), (0x18, "P-384")):
            with serve(picks(group)) as host:
                done = self.peek("server", host)
                # This server has one old lock. Another one can have more, so the words must not say "only P-256".
                self.check("BAD", done, f"{host} accepts only old locks, such as {name}.\n", "Only its owner can change that.\n")
                self.assertIn(
                    "  A sufficiently powerful quantum computer can break\n  classical key exchange such as X25519 or P-256.\n", done.stdout
                )
                self.assertIn("peek-quantum#fixes\n", done.stdout)

    def test_many_servers(self):
        with serve(picks(NEW, OLD)) as new, serve(picks(OLD)) as old:
            # The word "server" can go, because a server has a dot or a port in its name.
            self.check("GOOD", self.peek(new), "accepts the new lock, X25519MLKEM768.", "does not say that 127.0.0.1 is safe")
            done = self.peek("server", new, old, "-x", new, wait=3)
            rows = [line.split()[0] for line in done.stdout.splitlines() if line.startswith("  ") and "127.0.0.1" in line]
            self.assertEqual(rows, ["GOOD", "BAD", "GOOD"], "in the order of the words")
            self.check(
                "BAD",
                done,
                "1 of 4 servers uses an old lock.",
                RISK,
                "I could not check 1 of them.",
                '  STOP  "-x" is not a server address',
            )
            self.check("GOOD", self.peek(new, new), "all 2 servers use the new lock.")
            self.check("GOOD", self.peek("server", *[new] * 19), "all 19 servers")
            self.check("STOP", self.peek(new, "nothing.invalid"), "I could not check 1 of 2 servers.")
        # On a full disk the list gets lost. "All 0 servers" is not a GOOD.
        self.assertIn("STOP: I cannot write to /dev/null", self.inside("tmp=/dev/null; check_servers a.com b.com"))
        half = "printf() { command printf 'server a.com\\nserver b.c'; }; tmp=$PWD; check_servers a.com b.com"
        self.assertIn("I cannot write to", self.inside(half.replace("; tmp", "; tell() { echo $*; }; tmp")))

    def test_a_list_of_checks(self):
        with serve(picks(NEW, OLD)) as new, serve(picks(OLD)) as old:
            port = old.split(":")[1]
            self.write("list", f"# our servers\n\nserver {new}\r\n  server {old} until 2099-06-30\n")
            done = self.peek("list", "list")
            self.check(
                "GOOD", done, "you accepted 1 BAD, and I did not find another one in the list.", "X25519. (accepted until 2099-06-30)"
            )
            self.assertRegex(done.stdout, r"^Checked on 20\d\d-\d\d-\d\d at \d\d:\d\d UTC:\n")
            for end, word, text in (
                ("until 2020-01-31", "BAD", "(you accepted it until 2020-01-31)"),
                (time.strftime("until %Y-%m-%d", time.gmtime()), "GOOD", "(accepted until"),  # the last day counts
                ("until 2099-19-39", "STOP", "has an end that I do not know"),
                ("until 2099-02-30", "STOP", "is not a day"),
                ("until 2099-06-31", "STOP", "is not a day"),
                ("until 2099-02-29", "STOP", "is not a day"),
                ("until 2096-02-29", "GOOD", "(accepted until"),
                ("until", "STOP", "has an end that I do not know"),
                ("untli 2099-01-01", "STOP", "has an end that I do not know"),
            ):
                self.write("list", f"server 127.0.0.1:{port} {end}\n")
                self.check(word, self.peek("list", "list"), text)
            # A word with a space is not a server. It must not become a line that accepts a BAD.
            done = self.peek("server", f"{old} until 2099-06-30", new)
            self.check("STOP", done, "is not a server address")
            # Accepting a BAD does not accept a STOP.
            self.write("list", f"server {new}\nserver nothing.invalid until 2099-01-01\n")
            self.check("STOP", self.peek("list", "list"), "I could not check 1 of 2 checks.")
        for line in "run touch ran", "server", "image -v", "ssh -oProxyCommand=touch$IFS''ran", "all touch ran":
            self.write("list", line + "\n")
            self.check("STOP", self.peek("list", "list"), "I could not check 1 of 1 checks.")
        self.assertFalse((self.dir / "ran").exists(), "a list must not start commands")
        self.write("list", "# nothing\n\n")
        self.check("STOP", self.peek("list", "list"), "there is no line in list")
        self.check("STOP", self.peek("list", "gone"), "I cannot read the file gone.")
        done = self.peek("list", "https://a.invalid/list?token=Hunter2")
        self.check("STOP", done, "give me a file, not an address.")
        self.assertNotIn("Hunter2", done.stdout)

    def test_no_answer_repeats_a_password(self):
        rows = (
            ("server postgres://app:Made-Up-1@a.invalid:5432/db", "postgres://a.invalid:5432"),
            ("server https://me:Made-Up-2@b.invalid/x?password=Made-Up-3", "https://b.invalid"),
            ("server https://c.invalid/x?email=a@b.c&password=Made-Up-4", "https://c.invalid"),
            ("server https://d.invalid?password=Made-Up-5", "https://d.invalid"),
            ("server https://me:Made/Up-6@e.invalid", "https://..."),
            ("server https://me:Made-Up-7", "https://me:..."),
            ("server me:Made-Up-8@f.invalid", "f.invalid"),
            ("server host=g.invalid password=Made-Up-9", "..."),
            ("server https://me:Made Up 10@h.invalid until 2099-01-01", "https://me:..."),
            ("ssh me:Made-Up-11@i.invalid", "i.invalid"),
            ("image https://me:Made-Up-12@j.invalid/x", "https://j.invalid"),
        )
        # Somebody can forget the first word, or write it in a wrong way.
        odd = "--password Made-Up-15\nhttps://me:Made-Up-13@k.invalid\nsevrer https://me:Made-Up-14@l.invalid\n"
        self.write("list", "".join(line + "\n" for line, _ in rows) + odd)
        done = self.peek("csv", "list", wait=1)
        self.assertNotRegex(done.stdout + done.stderr, "(?i)made|up-")
        table = list(csv.reader(done.stdout.splitlines()[1:]))
        self.assertEqual([row[2] for row in table], [target for _, target in rows] + ["...", "", "https://l.invalid"])
        self.assertEqual(table[-2][1], "https://k.invalid")
        for words in (
            ["server", "https://me:made up@a.invalid", "b.invalid"],
            ["server", "https://me:made/up@a.invalid"],
            ["server", "https://me:12/34-made@a.invalid"],  # not "I cannot connect to me on port 12"
            ["server", "host=a.invalid password=made"],
            ["https://me:made@a.invalid:x"],
            ["https://me:first", "/made", "last@a.invalid"],
            ["ssh", "-oNothing", "ssh://me:made@a.invalid"],
            ["run", "sh", "-c", "echo cannot open https://me:made@a.invalid/x >&2; exit 3"],
            # Here the first word is not right, or a word is in the wrong place.
            ["password=made"],
            ["MYSQL_PWD=made"],
            ["repo", ROOT, "password=made"],
            ["repo", ROOT, "--token=made"],
            ["run", "me:made@a.invalid"],
            ["run", "PGPASSWORD=made", "psql"],
            ["all", "postgres://me:made@a.invalid"],
            ["all", "PGPASSWORD=made", "psql"],
            ["all", "PGPASSWORD=x/made", "psql"],
            ["fix", "https://me:12 made@a.invalid/x"],
            ["list", "me:made@a.invalid"],
            ["csv", "me:made@a.invalid"],
            ["repo", "git:made@a.invalid/group/repo.git"],
            ["repo", ROOT, "me:made@a.invalid"],
        ):
            with self.subTest(words):
                done = self.peek(*words, wait=1)
                self.assertNotRegex(done.stdout + done.stderr, "made|12")
                self.assertEqual(done.returncode, 2)

    def test_a_table_for_a_spreadsheet(self):
        with serve(picks(NEW, OLD)) as new, serve(picks(OLD)) as old:
            self.write("list", f'server {new}\nserver {old} until 2099-06-30\nserver a"b,c\nserver nothing.invalid\n')
            done = self.peek("csv", "list")
        self.assertEqual(done.returncode, 2)
        self.assertIn("STOP: I could not check 2 of 4 checks.", done.stderr)
        head, *rows = csv.reader(done.stdout.splitlines(), strict=True)
        self.assertEqual(head, "checked_at check target answer lock accepted_until detail".split())
        self.assertEqual(
            [row[1:6] for row in rows],
            [
                ["server", new, "GOOD", "X25519MLKEM768", ""],
                ["server", old, "BAD", "X25519", "2099-06-30"],
                ["server", 'a"b,c', "STOP", "", ""],
                ["server", "nothing.invalid", "STOP", "", ""],
            ],
        )
        for row in rows:
            self.assertRegex(row[0], r"^20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
            self.assertIn(row[2].split(":")[0], row[6])
        # Other sentences, and names that a spreadsheet would run.
        self.write(
            "list",
            "server tls\nserver ff\nserver long\nssh me@a.com\nssh old\nimage a until 2099-01-01\nimage b\nserver gone until 2020-01-01\n"
            "=1+1 x\nserver @a\nserver \x01-a\nserver +a\n",
        )
        steps = """one_check() { case $2 in
          tls) echo "BAD: tls accepts only old locks, such as that of TLS 1.2.";;
          ff) echo "BAD: ff accepts only old locks, such as finite-field Diffie-Hellman.";;
          long) echo "STOP: long has the new lock, but it does not answer a long first message.";;
          me@a.com) echo "GOOD: ssh and me@a.com use a new lock, sntrup761x25519-sha512@openssh.com.";;
          old) echo "BAD: ssh and old use an old lock, curve25519-sha256@libssh.org.";;
          a|b) echo "  BAD   git"; echo "  STOP  curl"; echo "BAD: x";;
          gone) echo "BAD: gone accepts only old locks over IPv6, such as X25519.";;
          *) echo "STOP: x";; esac; }; """
        seen = self.inside(steps + "mkdir t; tmp=$PWD/t; csv=yes; exec 3>&1 1>&2; check_list list")
        rows = [row[1:] for row in csv.reader(seen.splitlines()[1:], strict=True)]
        part = "old lock in git (I could not check all of its tools)"
        self.assertEqual(
            [row[:5] for row in rows],
            [
                ["server", "tls", "BAD", "TLS 1.2", ""],
                ["server", "ff", "BAD", "finite-field Diffie-Hellman", ""],
                ["server", "long", "STOP", "", ""],
                ["ssh", "me@a.com", "GOOD", "sntrup761x25519-sha512@openssh.com", ""],
                ["ssh", "old", "BAD", "curve25519-sha256@libssh.org", ""],
                ["image", "a", "BAD", "", ""],
                ["image", "b", "BAD", "", ""],
                ["server", "gone", "BAD", "X25519", ""],
                ["'=1+1", "x", "STOP", "", ""],
                ["server", "'@a", "STOP", "", ""],
                ["server", "'-a", "STOP", "", ""],
                ["server", "'+a", "STOP", "", ""],
            ],
        )
        self.assertEqual([row[5] for row in rows[5:7]], [f"a: {part}", f"b: {part}"])
        # A row that got lost is not a GOOD, and an error does not go into the table.
        self.write("list", "ssh me@a.com\n")
        good = steps + "tmp=$PWD/t; csv=yes; "
        self.assertIn("GOOD: all 1 checks", self.inside(good + "exec 3>/dev/null; check_list list"))
        for lost in "row() { return 1; }", 'echo() { case $1 in checked_at*) return 1;; *) command echo "$@";; esac; }':
            self.assertIn("STOP: I could not write the whole table.", self.inside(good + f"exec 3>/dev/null; {lost}; check_list list"))
        for words in (["csv", "gone"], ["csv"]):
            done = self.peek(*words)
            self.assertEqual((done.returncode, done.stdout, "STOP: " in done.stderr), (2, "", True))

    def test_other_new_locks(self):
        for group, name in ((0x11EB, "SecP256r1MLKEM768"), (0x11ED, "SecP384r1MLKEM1024"), (0x202, "MLKEM1024")):
            # The port is a part of the answer, because one computer can have several servers.
            with serve(picks(group, OLD)) as host:
                self.check("GOOD", self.peek("server", host), f"{host} accepts the new lock, {name}.")

    def test_tls_1_2(self):
        def answer(line):
            _, offered = read_hello(line)
            line.sendall(reply(None) if OLD in offered else b"\x15\x03\x03\x00\x02\x02\x46")

        with serve(answer) as host:
            self.check("BAD", self.peek("server", host), "accepts only old locks, such as that of TLS 1.2.")

    def test_answer_in_small_pieces(self):
        with serve(slow(reply(NEW, share=b"\x04\x60" + b"k" * 1120, size=300))) as host:
            self.check("GOOD", self.peek("server", host, wait=5))

    def test_a_refusal_alone_is_not_bad(self):
        # A server can refuse for many reasons. It must say yes to an old lock before we call it BAD.
        with serve(always(REFUSED)) as host:
            self.check("STOP", self.peek("server", host), "did not answer like a TLS server.")

    def test_not_tls(self):
        for data in b"HTTP/1.1 400 Bad Request\r\n\r\n", b"SSH-2.0-OpenSSH_9.9\r\n", b"", b"\x16\x03", os.urandom(300):
            with self.subTest(data[:20]), serve(always(data)) as host:
                self.check("STOP", self.peek("server", host, wait=1))

    def test_silent_server(self):
        with serve(lambda line: time.sleep(20)) as host:
            start = time.monotonic()
            self.check("STOP", self.peek("server", host, wait=1))
            self.assertLess(time.monotonic() - start, 30)

    def test_server_that_fails_once(self):
        tries = []

        def answer(line):
            tries.append(1)
            if len(tries) > 1:
                picks(NEW, OLD)(line)

        with serve(answer) as host:
            self.check("GOOD", self.peek("server", host))

    def test_a_device_that_drops_a_long_first_message(self):
        # Most programs send about 1,700 bytes, and some network devices drop that. Then a short message alone must not give GOOD.
        def device(line):
            raw, _ = read_hello(line)
            if len(raw) > 1200:
                line.recv(1)
            else:
                line.sendall(reply(NEW))

        with serve(device) as host:
            self.check("STOP", self.peek("server", host, wait=1), "has the new lock, but it does not answer a long first message.")

    def test_the_draft_of_the_new_lock(self):
        with serve(lambda line: (read_hello(line), line.sendall(reply(0x6399)), line.recv(1))) as host:
            done = self.peek("run", *self.client(hello((0x6399, OLD))), host, self.dir / "first")
            self.check("STOP", done, "use X25519Kyber768Draft00, an old draft of the new lock.", "so update")
        # Locks from other drafts have ML-KEM too, and some programs offer them.
        with serve(always(reply(0x11F0))) as host:
            self.check("STOP", self.peek("server", host), "did not answer like a TLS server.")  # we do not offer this one
        with serve(lambda line: (read_hello(line), line.sendall(reply(0x11F0)), line.recv(1))) as host:
            done = self.peek("run", *self.client(hello((0x11F0, OLD))), host, self.dir / "first")
            self.check("GOOD", done, "use the new lock, SecP384r1MLKEM768.")

    def test_second_pick_that_we_did_not_offer(self):
        tries = []

        def answer(line):
            read_hello(line)
            tries.append(1)
            line.sendall(REFUSED if len(tries) < 3 else reply(0x11EB))

        with serve(answer) as host:
            self.check("STOP", self.peek("server", host))

    def test_server_that_never_stops(self):
        sent = []

        def flood(line):
            line.recv(5000)
            while len(sent) < 2000:
                line.sendall(b"\x16\x03\x03\xff\xff" + b"x" * 65531)
                sent.append(1)

        def drip(line):
            line.recv(5000)
            line.sendall(b"\x16\x03\x03\x00\x01x" * 400_000)

        for answer in flood, drip:
            start = time.monotonic()
            with serve(answer) as host:
                self.check("STOP", self.peek("server", host, wait=2))
            self.assertLess(time.monotonic() - start, 25)
        self.assertLess(len(sent), 200, "it must hang up soon")

    @unittest.skipUnless(socket.has_ipv6 and shutil.which("perl"), "needs IPv6 and Perl")
    def test_two_addresses(self):
        # A name can lead to two servers. One old lock is enough for BAD, because a program can use either address.
        client = self.client()
        for four, six, word, text in (
            ((NEW, OLD), (OLD,), "BAD", " over IPv6"),
            ((OLD,), (NEW, OLD), "BAD", " over IPv4"),
            ((OLD,), (OLD,), "BAD", ""),
            ((NEW,), (NEW, OLD), "GOOD", ""),
            ((0x11EB,), (NEW,), "GOOD", ""),
        ):
            with self.subTest(four=four, six=six), serve(picks(*four)) as host:
                port = int(host.split(":")[1])
                try:
                    with serve(picks(*six), port, socket.AF_INET6):
                        server, both = f"old locks{text}, such as X25519.", f"an old lock{text}, X25519."
                        if word == "GOOD":
                            server = both = "the new lock, X25519MLKEM768."
                        self.check(word, self.peek("server", f"localhost:{port}"), server)
                        if 0x11EB not in four:
                            self.check(word, self.peek("run", *client, f"localhost:{port}", self.dir / "first"), both)
                except OSError:
                    self.skipTest("this computer has no ::1")

    @unittest.skipUnless(socket.has_ipv6, "needs IPv6")
    def test_a_name_that_leads_to_another_place_each_time(self):
        """The first look-up gives two servers, and one of them has only old locks. The next look-ups leave that one out."""
        steps = """addresses_of() { [ -e "$tmp/again" ] || echo ::1; : >"$tmp/again"; echo 127.0.0.1; }
            mkdir t; tmp=$PWD/t wait=5 has_perl=yes start= family=any addresses= reached=; check_server "db.invalid:$1" """
        with serve(picks(NEW)) as host:
            port = int(host.split(":")[1])
            try:
                with serve(picks(OLD), port, socket.AF_INET6):
                    self.assertIn("BAD: db.invalid", self.inside(steps, str(port)))
            except OSError:
                self.skipTest("this computer has no ::1")

    def test_a_name_that_leads_nowhere_at_first(self):
        """The next look-up can leave out a server with only old locks, so there is no next one."""
        steps = """addresses_of() { [ ! -e "$tmp/again" ] || echo 127.0.0.1; : >"$tmp/again"; }
            mkdir t; tmp=$PWD/t wait=5 has_perl=yes start= family=any addresses= reached=; check_server "db.invalid:$1" """
        with serve(picks(NEW)) as host:
            self.assertIn("STOP: I cannot connect to db.invalid on port", self.inside(steps, host.split(":")[1]))

    def test_an_address_that_fails_and_goes_away(self):
        """One of two addresses refuses the new lock, and nobody is there at the next try. Its first answer still counts."""
        steps = """addresses_of() { echo 10.0.0.1; echo 10.0.0.2; }
            talk() { cat >/dev/null; [ "$1" = 10.0.0.2 ] || { echo 11ec; return; }
                [ -e "$tmp/again" ] && echo unreachable || echo "$first"; : >"$tmp/again"; }
            rm -rf t; mkdir t; tmp=$PWD/t first=$1 wait=5 has_perl=yes start= family=any addresses= reached=; check_server db.invalid"""
        self.assertIn("STOP: db.invalid did not answer like a TLS server.", self.inside(steps, "refused"))
        # An address that never answered does not belong to a running server
        self.assertIn("GOOD: db.invalid accepts the new lock", self.inside(steps, "unreachable"))

    def test_a_helper_that_cannot_start(self):
        """On a full computer, Perl can fail to start for one of two addresses, or start too late. Then nobody asked that server."""
        steps = """addresses_of() { echo 127.0.0.1; echo 10.0.0.1; }
            keep() { name=$1; shift; case $* in *10.0.0.1*) set -- $instead;; esac
                sh -c 'echo $$ >"$0.pid"; exec "$@"' "$name" "$@"; echo $? >"$name.end"; }
            tmp=$(mktemp -d "$PWD/t.XXXXXX") instead=$2 wait=5 has_perl=yes start= family=any addresses= reached=
            check_server "db.invalid:$1" """
        for instead in "false", "sleep 60":
            with self.subTest(instead), serve(picks(NEW)) as host:
                self.assertIn("STOP: db.invalid", self.inside(steps, host.split(":")[1], instead))

    def test_unknown_lock(self):
        # 6399 is an early test version. We know neither that it is new nor that it is old.
        for number in 0x6399, 0x639A:
            with serve(always(reply(number))) as host:
                self.check("STOP", self.peek("server", host))

    def test_nobody_is_there(self):
        with serve(picks(NEW)) as host:
            pass
        self.check("STOP", self.peek("server", host), "I cannot connect to 127.0.0.1 on port")
        self.check("STOP", self.peek("server", "nothing.invalid"), "I cannot connect to nothing.invalid on port 443.")
        # If the look-up takes too long, an alarm ends it. The shell must not add its own words.
        slow = self.path("nc", perl=f'case $* in *AI_ADDRCONFIG*) kill -ALRM $$;; esac; exec {shutil.which("perl")} "$@"')
        self.check("STOP", self.peek("server", "a.invalid", path=slow), "I cannot connect to a.invalid on port 443.")
        # We cannot blame a server that we did not reach.
        self.check("STOP", self.peek("run", *self.client(), host, self.dir / "first"), "but I cannot connect to 127.0.0.1.")
        done = self.peek("run", *self.client(hello((OLD,))), host, self.dir / "first")
        self.check("BAD", done, "I cannot connect to 127.0.0.1, so I did not check that side.")
        self.assertNotIn("accept", done.stdout)
        # A long first message must not wait for a server that is not there
        long = self.client(hello(after=extension(21, bytes(50_000))))
        self.check("STOP", self.peek("run", *long, host, self.dir / "first"), "but I cannot connect to 127.0.0.1.")
        for address in "http://127.0.0.1", "HTTP://127.0.0.1":
            self.check("STOP", self.peek("server", address), "plain HTTP does not have a lock")

    def test_an_address_of_another_kind_of_server(self):
        # A web server can have the same name as a database. Its GOOD says nothing about the database.
        with serve(picks(NEW)) as host:
            for kind in "https", "HTTPS", "wss", "tls":
                self.check("GOOD", self.peek("server", f"{kind}://{host}/x"), "accepts the new lock")
            for kind in "postgres", "postgresql+asyncpg", "jdbc:postgresql", "mysql", "smtp", "imap", "mongodb+srv", "rediss", "ldaps", "x":
                with self.subTest(kind):
                    self.check("STOP", self.peek("server", f"{kind}://me:secret@{host}/app", wait=1))

    @unittest.skipUnless(socket.has_ipv6 and shutil.which("perl"), "needs IPv6 and Perl")
    def test_ipv6_addresses(self):
        seen = []
        try:
            with serve(picks(NEW, log=seen), 0, socket.AF_INET6) as host:
                port = host.split(":")[1]
                for address in f"[::1]:{port}", f"https://[::1]:{port}/x":
                    self.check("GOOD", self.peek("server", address), "[::1]:", " accepts the new lock")
                self.check("GOOD", self.peek("run", *self.client(), f"[::1]:{port}", self.dir / "first"), "::1 chose to use the new lock")
        except OSError:
            self.skipTest("this computer has no ::1")
        self.assertNotIn(b"::1", b"".join(seen), "a plain address is not a server name")
        self.assertEqual(len(seen), 3, "one message for each check")
        for address in "[::1", "[]:1", "[::1]x", "[::1]:", "[a.com]", "[::1]:x1", "[abcd:5432]:1x":
            self.check("STOP", self.peek("server", address, wait=1), "is not a server address")

    def test_odd_addresses(self):
        self.assertNotIn("secret", self.peek("server", "https://me:secret@example.com:abc").stdout)
        for address in "", ":443", "host:", "host:abc", "-oops", "a b", "$(touch x)", "a;b", "https:///x", "host:1:2":
            with self.subTest(address):
                self.check("STOP", self.peek("server", address))
        self.assertFalse((self.dir / "x").exists())
        # Linux takes 65979 for 443, and then the answer is about another server.
        with serve(picks(NEW)) as host:
            port = int(host.split(":")[1]) + 65536
            for address in f"127.0.0.1:{port}", f"[::1]:{port}", "127.0.0.1:0", f"https://127.0.0.1:{port}/x":
                with self.subTest(address):
                    self.check("STOP", self.peek("server", address, wait=1), " is not a server address")

    def test_our_own_first_message(self):
        # OpenSSL does not check everything, so look at the bytes too.
        seen = []
        with serve(picks(OLD, log=seen)) as host:
            self.check("BAD", self.peek("server", host))
        new = [NEW, 0x11EB, 0x11ED, 0x201, 0x200, 0x202]
        self.assertEqual([groups_in(m[5:]) for m in seen], [new, new, [NEW, OLD, 0x17, 0x18, 0x19, 0x1E]])
        self.assertEqual(len({m[11:43] for m in seen}), 3, "the random bytes must change")
        # The first one is as long as the message of a real program, because it has a key for the new lock.
        long, short = seen[:2]
        self.assertEqual(len(long) - len(short), 2 + 2 + 1216)
        place = long.index(struct.pack(">HHHHH", 51, 2 + 4 + 1216, 4 + 1216, NEW, 1216) + bytes(1152))
        self.assertEqual(len(set(long[place + 10 + 1152 : place + 10 + 1216])) > 9, True, "the last 64 bytes are random")
        for m in seen:
            self.assertEqual(int.from_bytes(m[3:5], "big"), len(m) - 5)
            self.assertEqual(int.from_bytes(m[6:9], "big"), len(m) - 9)
            self.assertNotIn(b"127.0.0.1", m, "a plain address is not a server name")
            # Walk through the list of extensions. Each length must lead to the next one, and the last one to the end.
            place = 11 + 32 + 1 + 32
            place += 2 + int.from_bytes(m[place : place + 2], "big") + 2 + 2
            kinds = []
            while place < len(m):
                kind, n = struct.unpack(">HH", m[place : place + 4])
                kinds.append(kind)
                if kind in (10, 13, 51):  # these have a list with its own length
                    self.assertEqual(int.from_bytes(m[place + 4 : place + 6], "big"), n - 2, kind)
                place += 4 + n
            self.assertEqual((place, sorted(kinds)), (len(m), [10, 11, 13, 43, 51, 65281]))


class Program(Case):
    def test_both_new(self):
        with serve(picks(NEW, OLD)) as host:
            self.check(
                "GOOD", self.peek("run", *self.client(), host, self.dir / "first"), "127.0.0.1 chose to use the new lock, X25519MLKEM768."
            )

    def test_who_has_the_old_lock(self):
        for program, server, texts in (
            ((OLD,), (NEW, OLD), ["use an old lock, X25519.", "127.0.0.1 accepts the new one.", "does not offer it."]),
            ((NEW, OLD), (OLD,), ["use an old lock, X25519.", "offers the new one. 127.0.0.1 does not accept it."]),
            ((OLD, 0x17), (0x17,), ["use an old lock, P-256.", "does not offer the new one, and 127.0.0.1 does not accept it."]),
            *(
                (
                    offer,
                    (NEW,),
                    [
                        "did not offer a supported post-quantum group.",
                        "127.0.0.1 refused the replay and accepted the new lock in a separate check.",
                    ],
                )
                for offer in ((OLD,), (OLD, 0x6399))
            ),
            (
                (OLD,),
                (0x18,),
                ["did not offer a supported post-quantum group.", "127.0.0.1 refuses the connection, so I did not check that side."],
            ),
        ):
            with self.subTest(program), serve(picks(*server)) as host:
                self.check("BAD", self.peek("run", *self.client(hello(program)), host, self.dir / "first"), RISK, *texts)

    def test_the_server_gets_the_same_bytes(self):
        first, seen = hello((0x0A0A, NEW, OLD), after=extension(21, bytes(range(256)) * 5)), []
        with serve(picks(NEW, log=seen)) as host:
            self.check("GOOD", self.peek("run", *self.client(first), host, self.dir / "first"))
        self.assertEqual(seen, [first])

    def test_only_the_first_message_goes_out(self):
        # A program can send data right after its first message. That stays here.
        seen, first = [], hello(size=90)
        with serve(picks(NEW, log=seen)) as host:
            self.check("GOOD", self.peek("run", *self.client(first + b"\x17\x03\x03\x00\x06secret"), host, self.dir / "first"))
        self.assertEqual([m[: len(first)] for m in seen], [first])
        self.assertNotIn(b"secret", b"".join(seen))

    def test_a_pick_that_the_program_did_not_offer(self):
        with serve(always(reply(NEW))) as host:
            done = self.peek("run", *self.client(hello((OLD,))), host, self.dir / "first")
            self.check("BAD", done, "did not offer a supported post-quantum group.", "did not answer like a TLS server")

    def test_only_unknown_locks(self):
        for groups in (0x6399,), (0x0A0A, 0x6399):
            done = self.peek("run", *self.client(hello(groups)), "PEEK", self.dir / "first")
            self.check("STOP", done, "offers only locks that I do not know.")

    def test_the_command_goes_no_further(self):
        curl = shutil.which("curl")
        for place in "https://PEEK/", "https://127.0.0.1:9/":
            script = f"{curl} -sk {place}; echo further >{self.dir}/further"
            self.peek("run", "sh", "-c", script)
            time.sleep(0.5)
            self.assertFalse((self.dir / "further").exists(), place)

    def test_a_command_that_ignores_the_signal_goes_no_further(self):
        script = f"trap '' TERM; {shutil.which('curl')} -sk https://PEEK/; echo further >{self.dir}/further"
        self.peek("run", "sh", "-c", script)
        time.sleep(0.5)
        self.assertFalse((self.dir / "further").exists())

    def test_a_command_with_its_own_cleanup_goes_no_further(self):
        script = f"trap 'echo cleaning' TERM INT HUP; {shutil.which('curl')} -sk https://PEEK/; echo further >{self.dir}/further"
        for shell in "sh", "bash":
            self.peek("run", shutil.which(shell), "-c", script)
            time.sleep(0.5)
            self.assertFalse((self.dir / "further").exists(), shell)

    def test_children_end_too(self):
        marker = f"{time.time_ns() % 10**9}"
        self.check("STOP", self.peek("run", "sh", "-c", f"sleep 301.{marker} & sleep 302.{marker}; wait", wait=1))
        left = subprocess.run(["ps", "-axo", "command"], capture_output=True, text=True, check=True).stdout
        self.assertNotIn(marker, left)

    def test_a_program_that_does_not_want_to_end(self):
        marker = f"{time.time_ns() % 10**9}"
        start = time.monotonic()
        script = f"import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(300) #{marker}"
        self.check("STOP", self.peek("run", sys.executable, "-c", script, wait=1))
        self.assertLess(time.monotonic() - start, 15)
        left = subprocess.run(["ps", "-axo", "command"], capture_output=True, text=True, check=True).stdout
        self.assertNotIn(marker, left)

    def test_a_strange_server_name(self):
        self.write("odd.py", self.client()[1] and (self.dir / "client.py").read_text().replace("{where} HTTP", "a\\x1b[31m\\\\n:443 HTTP"))
        done = self.peek("run", sys.executable, self.dir / "odd.py", "x:1", self.dir / "first")
        self.check("STOP", done, "is not a server address")
        self.assertTrue(done.stdout.replace("\n", "").isprintable())

    def test_the_server_prefers_the_old_lock(self):
        # Both have the new lock, and they still use the old one.
        with serve(picks(OLD, NEW)) as host:
            done = self.peek("run", *self.client(), host, self.dir / "first")
            self.check("BAD", done, "use an old lock, X25519.", "Both sides have the new one, but their settings put an old one first.")

    def test_no_blame_without_an_answer(self):
        for groups, text in (
            ((NEW, OLD), "offers the new one. I could not find out"),
            ((OLD,), "does not offer the new one. I could not find out"),
        ):
            tries = []

            def answer(line, tries=tries):
                tries.append(1)
                if len(tries) == 1:
                    picks(OLD)(line)

            with serve(answer) as host:
                done = self.peek("run", *self.client(hello(groups)), host, self.dir / "first", wait=1)
                self.check("BAD", done, text)

    def test_the_proxy_of_a_company(self):
        # We go straight to the server, and the program would not. So we cannot know the answer.
        first, own = self.dir / "first", "http://127.0.0.1:9"
        with serve(picks(NEW)) as host:
            for name in "HTTPS_PROXY", "https_proxy", "ALL_PROXY":
                self.check("STOP", self.peek("run", *self.client(), host, first, **{name: own}), "have a proxy (HTTPS_PROXY)")
            done = self.peek("run", *self.client(hello((OLD,))), host, first, HTTPS_PROXY=own)
            self.check("BAD", done, "did not offer a supported post-quantum group.", "I cannot follow it, so I did not check that side.")
            seen = self.peek(
                "run", "sh", "-c", 'echo "[$HTTPS_PROXY$https_proxy$ALL_PROXY$all_proxy]" >seen; : PEEK', HTTPS_PROXY=own, all_proxy=own
            )
            self.assertEqual((seen.returncode, (self.dir / "seen").read_text()), (2, "[]\n"))

    def test_server_does_not_answer(self):
        with serve(always(b"")) as host:
            done = self.peek("run", *self.client(), host, self.dir / "first", wait=1)
            self.check("STOP", done, "offers the new lock, but 127.0.0.1 did not answer like a TLS server.")
            done = self.peek("run", *self.client(hello((OLD,))), host, self.dir / "first", wait=1)
            self.check("BAD", done, "did not offer a supported post-quantum group.", "so I did not check that side.")

    def test_peek_in_place_of_the_address(self):
        for groups, word in (((NEW, OLD), "GOOD"), ((OLD,), "BAD"), ((OLD, 0x6399), "BAD"), ((), "STOP")):
            done = self.peek("run", *self.client(hello(groups)), "PEEK", self.dir / "first", HTTPS_PROXY="http://127.0.0.1:9")
            self.check(word, done)
            if word == "GOOD":
                self.assertIn("offers post-quantum key exchange.", done.stdout)
                self.assertIn("The server must select a post-quantum group.", done.stdout)
            elif word == "BAD":
                self.assertIn("did not offer a supported post-quantum group.", done.stdout)
                self.assertIn(RISK, done.stdout)

    def test_peek_as_a_part_of_a_word(self):
        with serve(picks(NEW)) as host:
            words = (*self.client(), host, self.dir / "first", "SPEEKER", "PEEKABOO", "PEEK_1", "xPEEK")
            self.check("GOOD", self.peek("run", *words), "use the new lock")
        script = "printf '%s\\n' \"$1\" >words; exit 0"
        for word, wanted in {
            "echo SPEEKER; curl https://PEEK/ # PEEKS": "echo SPEEKER; curl https://HERE/ # PEEKS",
            "a\n\nPEEK\\n\n": "a\n\nHERE\\n\n",
            "PEEK,PEEK": "HERE,HERE",
        }.items():
            self.peek("run", "sh", "-c", script, "sh", word)
            seen = re.sub(r"127\.0\.0\.1:\d+", "HERE", (self.dir / "words").read_text())
            self.assertEqual(seen, wanted + "\n")

    def test_words_stay_as_they_are(self):
        words = ["two words", "*", "$HOME", "", "a'b\"c", "-n", "x=https://PEEK/y?z=1&PEEKABOO", "\\n"]
        script = 'printf "%s\\n" "$#" "$@" >words; exit 0'
        self.check("STOP", self.peek("run", "sh", "-c", script, "sh", *words, wait=1))
        seen = (self.dir / "words").read_text().split("\n")
        self.assertRegex(seen.pop(7), r"^x=https://127\.0\.0\.1:\d+/y\?z=1&PEEKABOO$")
        words.pop(6)
        self.assertEqual(seen, [str(len(words) + 1), *words, ""])

    def test_plain_http(self):
        curl = shutil.which("curl")
        self.check("BAD", self.peek("run", curl, "-s", "http://example.com/x"), "curl talks to example.com without any lock.")
        self.check("BAD", self.peek("run", curl, "-s", "http://PEEK/x"), "curl talks without any lock.")

    def test_programs_that_do_not_connect(self):
        self.check("STOP", self.peek("run", "true"), "true did not connect through me.", "PEEK")
        self.check("STOP", self.peek("run", "sleep", "30", wait=1), "sleep did not connect through me.")
        self.check("STOP", self.peek("run", "no-such-program"), "I cannot run this command.", "no-such-program")
        self.check("STOP", self.peek("run", self.write("not-a-program", "x")), "I cannot run this command.")

    def test_programs_that_fail_first(self):
        done = self.peek("run", sys.executable, "-c", "import sys; print('hello'); sys.exit('boom: no DB_URL')")
        self.check("STOP", done, "ended with code 1 before it connected.", "  boom: no DB_URL")

    def test_a_command_that_uses_ssh(self):
        for word in "git@a.com:you/project.git", "ssh://git@a.com/you/project.git":
            for command in "exit 128", "exit 0":
                self.check("STOP", self.peek("run", "sh", "-c", command, "sh", word), "uses SSH here", "  sh peek.sh ssh git@a.com\n")
        for word, words in (
            ("ssh://git@a.com:2222/x", "-p 2222 git@a.com"),
            ("ssh://git@[2001:db8::1]/x", "git@2001:db8::1"),
            ("ssh://me:secret@[2001:db8::1]:22/x", "-p 22 me@2001:db8::1"),
        ):
            self.check("STOP", self.peek("run", "true", word), f"  sh peek.sh ssh {words}\n")
        # This one has a password in a web address, and that is not SSH.
        self.check("STOP", self.peek("run", "true", "https://me:secret@a.com:443/x"), "did not connect through me")

    def test_something_else(self):
        self.check("BAD", self.peek("run", "sh", "-c", "curl http://PEEK/"), "Your command talks without any lock.")
        self.check("STOP", self.peek("run", *self.client(b"\x00\x00\x00\x08\x04\xd2\x16\x2f"), "PEEK", self.dir / "first"), "is not TLS")

    def test_error_messages_cannot_control_the_terminal(self):
        script = self.write("broken", r"printf 'bad \033[31m\007 \\n news\n' >&2; exit 127")
        done = self.peek("run", "sh", script)
        self.check("STOP", done, r"  bad [31m \n news")
        self.assertTrue(done.stdout.replace("\n", "").isprintable())
        # Somebody else can write the list.
        self.write("list", "server a\x1b[2Jb\nimage c\x1b[2Jd\nssh e\x1b[2Jf\n")
        done = self.peek("list", "list", wait=1)
        self.check("STOP", done, "STOP  a[2Jb: ")
        self.assertTrue(done.stdout.replace("\n", "").isprintable())

    def test_the_program_ends_with_us(self):
        marker = f"{time.time_ns() % 10**9}"
        self.check("STOP", self.peek("run", "sleep", f"300.{marker}", wait=1))
        left = subprocess.run(["ps", "-axo", "command"], capture_output=True, text=True, check=True).stdout
        self.assertNotIn(marker, left)

    def test_the_answer_of_the_program_stays_away(self):
        # What a program prints could look like our answer, so we do not show it.
        done = self.peek("run", "sh", "-c", "echo 'GOOD: all fine'; echo 'GOOD: all fine' >&2")
        self.check("STOP", done)

    def test_input_is_left_alone(self):
        done = self.peek("-s", "run", "sh", "-c", "cat; exit 0", script="/dev/stdin", stdin="")
        self.assertEqual(done.stdout, "")
        script = PEEK.read_text()
        run = subprocess.run(["sh", "-s", "run", "cat"], input=script, capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual((run.returncode, run.stdout.split(".")[0]), (2, "STOP: cat did not connect through me"))


@unittest.skipUnless(shutil.which("perl"), "needs Perl")
class Whole(Case):
    """A whole command, with every connection that it makes."""

    def peek(self, *args, wait=10, **more):
        # The usual time of the script. A busy computer needs it to count the programs that still run.
        return super().peek(*args, wait=wait, **more)

    def both(self, *hosts, groups=(NEW, OLD), after=""):
        client = " ".join(map(str, self.client(hello(groups))))
        return self.peek("all", "sh", "-c", "; ".join(f"{client} {h} {self.dir}/first 2>/dev/null" for h in hosts) + after)

    def gone(self, text):
        """Soon, there is no program with this text in its command. A busy computer needs more time."""
        for _ in range(60):
            left = subprocess.run(["ps", "-axww", "-o", "command"], capture_output=True, text=True, check=True).stdout.splitlines()
            left = [line for line in left if text in line]
            if not left:
                return
            time.sleep(0.5)
        self.fail(f"still there: {left}")

    def test_each_connection_gets_a_line(self):
        with serve(picks(NEW, OLD)) as new, serve(picks(OLD)) as old:
            done = self.both(new, new, old)
            self.check("BAD", done, "Your command made 3 connections:", "1 of 3 connections lacked post-quantum key exchange.", RISK)
            self.assertRegex(done.stdout, rf"  GOOD  \S+ +{new} +X25519MLKEM768, 2 times\n")
            self.assertRegex(done.stdout, rf"  BAD   \S+ +{old} +X25519, server side\n")
            self.assertEqual(done.stdout.count("got b"), 3, "the command must get its answers")
            self.check(
                "GOOD",
                self.both(new),
                "Your command made 1 connection:",
                "the first server reply selected a post-quantum group",
                "I can miss a program",
            )
            self.check("BAD", self.both(new, groups=(OLD,)), "X25519, program side\n")
            self.check("BAD", self.both(old, old, groups=(OLD,)), "X25519, both sides, 2 times\n")
            tries = []

            def once(line):  # after its first answer, this server is silent
                tries.append(1)
                (picks(OLD) if len(tries) == 1 else lambda line: line.recv(1))(line)

            with serve(once) as host:
                self.check("BAD", self.both(host, groups=(OLD,)), "X25519, program side at least\n")
            # Many at the same time: each one gets the name of its program, so they stay in one line.
            many = f"for n in 1 2 3 4 5 6 7 8 9; do {' '.join(map(str, self.client()))} {new} {self.dir}/first >/dev/null & done; wait"
            self.assertRegex(self.peek("all", "sh", "-c", many).stdout, r"\n  GOOD  [A-Za-z]\S+ +\S+ +X25519MLKEM768, 9 times\n")

    def test_never_good_when_something_is_missing(self):
        with serve(picks(NEW, OLD)) as new, serve(always(reply(NEW))) as liar:
            self.check("STOP", self.both(new, after="; exit 3"), "Your command ended with code 3")
            self.check("STOP", self.both(liar, groups=(OLD,)), "could not tell")
            with serve(always(reply(0x6399))) as draft:
                self.check("STOP", self.both(draft, groups=(0x6399, OLD)), "X25519Kyber768Draft00, an old draft")
            # One client makes both requests. Short-lived children can cause a different warning on Linux.
            python, client = self.client()
            with Path(client).open("a") as script:
                script.write(r"""
s.close()
with socket.create_connection((host, int(port)), 15) as second:
    second.sendall(f"CONNECT {sys.argv[3]} HTTP/1.1\r\n\r\n".encode())
    print(second.makefile("rb").readline().decode("ascii").strip())
""")
            # Reserve the port without listening so no other server can take it.
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as closed:
                closed.bind(("127.0.0.1", 0))
                gone = f"127.0.0.1:{closed.getsockname()[1]}"
                done = self.peek("all", python, client, new, self.dir / "first", gone)
            self.check("STOP", done, "HTTP/1.1 502 Bad Gateway", "did not connect", "STOP: I could not check 1 of 2 connections.")
            self.assertRegex(done.stdout, rf"\n  GOOD  \S+ +{re.escape(new)} +X25519MLKEM768\n")
            self.check("STOP", self.peek("all", "true"), "did not make a connection that I can see")
            for setting in "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy":
                self.check("STOP", self.peek("all", "true", **{setting: "http://127.0.0.1:9"}), f"have a proxy ({setting})")
            # A plain HTTP server that is not there did not get anything from us.
            self.check(
                "STOP",
                self.peek("all", "sh", "-c", 'printf "GET http://127.0.0.1:1/ HTTP/1.0\\r\\n\\r\\n" | nc 127.0.0.1 "${http_proxy##*:}"'),
                "did not connect",
            )
            self.check("STOP", self.peek("all", "true", path=self.path("nc", "true")), "I need Perl")

    def test_a_program_that_goes_around(self):
        def check_bypass(done, proxied, direct):
            self.check("STOP", done, "Your command made 2 connections:")
            self.assertRegex(done.stdout, rf"\n  GOOD  \S+ +{re.escape(proxied)} +X25519MLKEM768\n")
            self.assertRegex(done.stdout, rf"\n  STOP  \S+ +{re.escape(direct)} +went around me\n")
            reasons = ["STOP: I could not check 1 of 2 connections."]
            if sys.platform == "linux":
                # A child can exit while Peek retries a denied read of /proc. That warning takes priority over the count.
                reasons.append(
                    "STOP: Your command started a program that hides its connections from me. "
                    "A program does that if it runs as another user, for example with sudo."
                )
            self.assertIn(done.stdout.splitlines()[-1], reasons)

        # The script leaves out addresses of this computer, so this server needs the outside address. No message leaves here.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            try:
                probe.connect(("192.0.2.1", 9))
            except OSError:
                self.skipTest("this computer has no network")
            here = probe.getsockname()[0]
        if here.startswith("127."):
            self.skipTest("this computer has no network")
        with socket.create_server((here, 0)) as door:
            port = door.getsockname()[1]
            direct = self.write(
                "direct.py", f"import socket, time\ntime.sleep(4)\ns = socket.create_connection(('{here}', {port}))\ntime.sleep(4)\n"
            )
            # The program has its own session, and when it connects, the one that started it is gone.
            start = f"import subprocess, sys, time; subprocess.Popen([sys.executable, '{direct}'], start_new_session=True); time.sleep(3)"
            with serve(picks(NEW, OLD)) as new:
                again = " ".join(map(str, self.client()))
                command = f'{sys.executable} -c "{start}"; sleep 4; {again} {new} {self.dir}/first'
                # This is the PATH of cron. On a Mac, it does not have the folder of lsof.
                done = self.peek("all", "sh", "-c", command, path="/usr/bin:/bin", PEEK_REPORT="bypass")
        report = (self.dir / "bypass").read_text()
        self.assertIn(f"\t{new}\tGOOD\tX25519MLKEM768\t1\t-\n", report)
        self.assertIn(f"\t{here}:{port}\tSTOP\twent around me\t1\t-\n", report)
        self.assertTrue(report.endswith("end\t0\tpartial\t2\n"))
        check_bypass(done, new, f"{here}:{port}")
        # The child has its own session, and it is gone before its parent.
        with socket.create_server((here, 0)) as door, serve(picks(NEW, OLD)) as new:
            port = door.getsockname()[1]
            child = f"import socket, time; s = socket.create_connection(('{here}', {port})); time.sleep(4)"
            start = f'import subprocess, sys; subprocess.run([sys.executable, "-c", {child!r}], start_new_session=True)'
            steps = f"{sys.executable} {self.write('start.py', start)}; {' '.join(map(str, self.client()))} {new} {self.dir}/first"
            done = self.peek("all", "sh", "-c", steps)
        check_bypass(done, new, f"{here}:{port}")

    def test_plain_requests_stay_apart(self):
        # Server A ignores "Connection: close". The program then sends a request for B, with a password, on the same line.
        seen = {"a": b"", "b": b""}

        def plain(name):
            def answer(line):
                line.settimeout(3)
                with contextlib.suppress(OSError):
                    while data := line.recv(9999):
                        seen[name] += data
                        if data.endswith((b"\r\n\r\n", b"end")) or data == b"\r\n":
                            line.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")

            return answer

        script = self.write(
            "plain.py",
            """
import os, socket, sys, time
host, port = os.environ["http_proxy"][7:].split(":")
a, b, kind = sys.argv[1:]
line = socket.create_connection((host, int(port)))
line.settimeout(5)
if kind == "two":
    line.sendall(f"GET http://{a}/one HTTP/1.1\\r\\nHost: {a}\\r\\n\\r\\n".encode())
    print("first", b"ok" in line.recv(999))
    time.sleep(0.3)
    try:
        line.sendall(f"GET http://{b}/two HTTP/1.1\\r\\nHost: {b}\\r\\nAuthorization: my-password\\r\\n\\r\\n".encode())
        print("second", line.recv(999))
    except OSError:
        print("second", b"")
else:
    size = "Transfer-Encoding: chunked" if kind.startswith("chunk") else "Content-Length: 19"
    size = size.replace(" ", "\\t") if kind == "length with a tab" else size
    text = b"GET http://b/, then " if kind == "looks like a request" else b"card=1234, then "
    size = size.replace("19", str(len(text) + 3))
    line.sendall(f"POST http://{a}/pay HTTP/1.1\\r\\nHost: {a}\\r\\n{size}\\r\\n\\r\\n".encode())
    time.sleep(0.2)
    pieces = [text, b"end"]
    if kind.startswith("chunk"):
        pieces = [b"10;x=y\\r\\ncard=12", b"34, then \\r", b"\\n3\\r", b"\\nend\\r\\n0\\r\\nA: b\\r\\n\\r\\n"]
    if kind == "chunks and more":
        pieces[-1] += f"GET http://{b}/two HTTP/1.1\\r\\nAuthorization: my-password\\r\\n\\r\\n".encode()
    for piece in pieces:
        line.sendall(piece)
        time.sleep(0.2)
    if kind == "line break":   # some old programs send one more
        time.sleep(0.2)
        line.sendall(b"\\r\\n")
        time.sleep(0.5)
    print("answer", b"ok" in line.recv(999))
""",
        )
        with serve(plain("a")) as a, serve(plain("b")) as b:
            done = self.peek("all", sys.executable, script, a, b, "two")
            self.check("BAD", done, "first True\n", "second b''\n", "no lock, plain HTTP")
            time.sleep(0.5)
            self.assertIn(b"GET /one HTTP/1.1", seen["a"])
            self.assertNotIn(b"my-password", seen["a"], "A must not get the request for B")
            done = self.peek("all", sys.executable, script, a, b, "chunks and more")
            self.assertIn("connection:", done.stdout)
            for name in seen:
                self.assertNotIn(b"my-password", seen[name], "no server must get the second request")
            for kind in "length", "length with a tab", "chunked", "line break", "looks like a request":
                seen["a"] = b""
                look = f'{sys.executable} {script} {a} {b} "{kind}"; grep -rl card= "$TMPDIR" || echo "not on the disk"'
                self.check("BAD", self.peek("all", "sh", "-c", look), "answer True\nnot on the disk\n")
                end = b"card=1234, then \r\n3\r\nend\r\n0\r\nA: b\r\n\r\n" if kind == "chunked" else b", then end"
                self.assertTrue(seen["a"].endswith(end), seen["a"])

    def test_an_answer_in_two_parts(self):
        def early(line):
            head = line.recv(999)
            # The password for a proxy is not for the server.
            end = b"secret" if b"Proxy-" in head else b"ok"
            parts = [b"HTTP/1.1 100 Continue\r\nA: b\r\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(end), end)]
            for part in parts if b"/apart" in head else [b"".join(parts)]:
                line.sendall(part)
                time.sleep(0.3)

        with serve(early) as server:
            for path in "together", "apart":
                done = self.peek(
                    "all", shutil.which("curl"), "--noproxy", "", "--proxy-user", "me:secret", "-si", f"http://{server}/{path}"
                )
                self.assertNotIn("secret", done.stdout)
                self.assertIn("A: b\n\nHTTP/1.1 200 OK\nConnection: close\nContent-Length: 2\n\nok", done.stdout)

    @unittest.skipIf(Path("/proc/net/tcp").exists(), "only a Mac needs lsof")
    def test_a_broken_lsof(self):
        path = self.path("perl", "ps", lsof="exit 1")
        self.check("STOP", self.peek("all", "true", path=path), "lsof does not work here, so I could miss connections.")

    def test_programs_in_the_background(self):
        with serve(picks(NEW, OLD)) as new:
            client = " ".join(map(str, self.client()))
            # The command ends first. The program that it left behind still gets its connection, and a line in the table.
            done = self.peek("all", "sh", "-c", f"(sleep 1.5; {client} {new} {self.dir}/first >{self.dir}/got) &", wait=20)
            self.check("GOOD", done, "Your command made 1 connection:")
            self.assertIn("got b", (self.dir / "got").read_text())
            marker = f"{time.time_ns() % 10**9}"
            done = self.peek("all", "sh", "-c", f"{client} {new} {self.dir}/first; sleep 47.{marker} >/dev/null 2>&1 &", wait=1)
            self.check("STOP", done)
            self.assertRegex(done.stdout, "a program that it started still runs|this computer is too busy")
            # A service leaves its parent, its group and its session. It still has our address in its settings.
            service = self.write(
                "service.py", "import os, time\nif os.fork(): os._exit(0)\nos.setsid()\nif os.fork(): os._exit(0)\ntime.sleep(60)\n"
            )
            steps = f"{client} {new} {self.dir}/first; {sys.executable} {service} {marker} >/dev/null 2>&1 </dev/null; sleep 0.5"
            done = self.peek("all", "sh", "-c", steps, wait=2)
            self.check("STOP", done)
            self.assertRegex(done.stdout, "a program that it started still runs|this computer is too busy")
        for left in f"sleep 47.{marker}", f"service.py {marker}":
            subprocess.run(["pkill", "-f", left], check=False)

    def test_a_computer_that_is_too_busy(self):
        # Freeze the part of the script that looks for programs. An old count must not lead to GOOD.
        with serve(picks(NEW, OLD)) as new:
            client = " ".join(map(str, self.client()))
            done = self.peek("all", "sh", "-c", f'{client} {new} {self.dir}/first; pkill -STOP -f "$TMPDIR/peek"', wait=2)
            self.check("STOP", done, "X25519MLKEM768\n", "this computer is too busy, so I may not have seen everything.")
            # It can also stop for some seconds only, and miss what happens in that time.
            steps = f'{client} {new} {self.dir}/first; pkill -STOP -f "$TMPDIR/peek"; sleep 7; pkill -CONT -f "$TMPDIR/peek"; sleep 1'
            self.check("STOP", self.peek("all", "sh", "-c", steps), "this computer is too busy, so I may not have seen everything.")

    def test_a_step_as_another_user(self):
        # We cannot see the connections of such a program, so the answer must not be GOOD.
        if os.getuid() and shutil.which("sudo") and not subprocess.run(["sudo", "-n", "true"], capture_output=True, check=False).returncode:
            step = "sudo -n sleep 1"
        elif sys.platform == "darwin":
            step = "/usr/bin/login -qpf $(id -un) /bin/sleep 1 >/dev/null 2>&1"  # a Mac starts this one as root
        elif not os.getuid() and shutil.which("setpriv"):
            step = "setpriv --reuid 65534 --clear-groups sleep 1"  # we are root in a container
        else:
            self.skipTest("this needs a normal user who can use sudo without a password")
        with serve(picks(NEW, OLD)) as new:
            client = " ".join(map(str, self.client()))
            done = self.peek("all", "sh", "-c", f"{client} {new} {self.dir}/first; {step}")
            self.check("STOP", done, "X25519MLKEM768\n", "Your command started a program that hides its connections from me.")
            # These belong to root on a Mac, but they do not connect to a server.
            self.check("GOOD", self.peek("all", "sh", "-c", f"{client} {new} {self.dir}/first; ps -A >/dev/null; sleep 0.2"))

    def test_a_program_that_starts_does_not_hide(self):
        # Linux closes /proc/PID/fd while a program starts, also for its own user. A copy of that folder makes this moment last.
        if not os.getuid():
            self.skipTest("root can open every folder")
        proc = self.dir / "proc"
        fd = proc / "7/fd"
        fd.mkdir(parents=True)
        (fd / "0").symlink_to("/dev/null")
        self.addCleanup(lambda: (proc / "8/fd").chmod(0o755))
        (proc / "self").mkdir()
        (proc / "self/stat").touch()
        text = PEEK.read_text()
        code = text[text.index("  sub look {") : text.index("  my $looks = 0;")].replace("/proc", str(proc))
        wait = "select undef, undef, undef, 0.001 if $more > 100"
        owner = f'(stat "{proc}/$pid")[4]'
        for part in wait, owner:
            self.assertIn(part, code)
        opens = code.replace(wait, f'chmod 0755, "{fd}" if $more > 100')
        ended = code.replace(wait, f'(chmod 0755, "{fd}"), unlink "{fd}/0" if $more > 100')
        gone = code.replace(wait, f'rename "{proc}/7", "{proc}/8" if $more > 100')
        for steps, user, want in (
            (opens, "$>", "open"),
            (code, "$>", "hidden"),
            (opens, "$> + 1", "hidden"),
            (opens.replace(owner, "$> + 1"), "$>", "hidden"),  # sudo has another user right after its start
            (ended, "$>", "hidden"),  # root in a container can open the empty folder of a program that ended
            (gone, "$>", "hidden"),
        ):
            steps += f'print hidden(7, {user}, "S", "a program") ? "hidden" : "open"'
            for mode in 0, 0o400:  # Linux refuses the folder, or only the files in it
                if not fd.exists():
                    (proc / "8").rename(proc / "7")
                fd.chmod(0o755)
                if not os.path.lexists(fd / "0"):
                    (fd / "0").symlink_to("/dev/null")
                fd.chmod(mode)
                done = subprocess.run(["perl", "-e", steps], capture_output=True, text=True, check=True)
                self.assertEqual(done.stdout, want, (mode, steps))
        # The folder is still gone. A program that was gone before our first look does not count.
        self.assertFalse(fd.exists())
        self.assertEqual(subprocess.run(["perl", "-e", steps], capture_output=True, text=True, check=True).stdout, "open")

    def test_without_input(self):
        # Some build systems close the input. The answer must still be STOP, and not an exit code that means BAD.
        done = subprocess.run(["sh", "-c", 'sh "$0" all true <&-', PEEK], capture_output=True, text=True, check=False)
        self.check("STOP", done, "true did not make a connection that I can see")
        # Homebrew has folders such as node@22, and that is not a password.
        (self.dir / "tool@22").mkdir()
        (self.dir / "tool@22" / "tool").symlink_to(shutil.which("true"))
        self.check("STOP", self.peek("all", self.dir / "tool@22" / "tool"), "STOP: tool did not make a connection")

    def test_the_command_keeps_its_language(self):
        for value in "en_US.UTF-8", "":
            say = 'echo "it is ${LC_ALL-not set}${PEEK_LOCALE+, and more}."'
            self.check("STOP", self.peek("all", "sh", "-c", say, LC_ALL=value), f"it is {value}.\n")
            for path in None, self.path("nc"):  # with and without Perl
                self.check("STOP", self.peek("run", "sh", "-c", say + " >seen", LC_ALL=value, path=path, wait=1))
                self.assertEqual((self.dir / "seen").read_text(), f"it is {value}.\n")

    def test_not_tls_inside_a_tunnel(self):
        with serve(always(b"hello from a server\n")) as host:
            client = " ".join(map(str, self.client(b"my-password in plain text")))
            look = f'{client} {host} {self.dir}/first; grep -rlE "from a server|my-password" "$TMPDIR" || echo "not on the disk"'
            self.check("STOP", self.peek("all", "sh", "-c", look), "not on the disk\n", "could not tell")
            client = " ".join(map(str, self.client()))
            look = f'{client} {host} {self.dir}/first; grep -rlE "from a server|my-password" "$TMPDIR" || echo "not on the disk"'
            self.check("STOP", self.peek("all", "sh", "-c", look), "not on the disk\n", "could not tell")

    def test_stopping_a_whole_command(self):
        env = {**os.environ, "TMPDIR": str(self.dir / "tmp")}
        marker = f"{time.time_ns() % 10**9}"

        def start(steps):
            return subprocess.Popen(
                ["sh", PEEK, "all", "sh", "-c", steps],
                env=env,
                start_new_session=True,
                stdout=subprocess.PIPE,
                text=True,
                preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL),
            )

        # Restore the normal CPU set before the shutdown checks below.
        with client_cpu(), serve(picks(NEW, OLD)) as new:
            client = " ".join(map(str, self.client()))
            # Control-C: the command ends, and the table comes.
            run = start(f"{client} {new} {self.dir}/first; sleep 44.{marker}")
            self.assertIn("got b", run.stdout.readline())  # the connection is over
            time.sleep(0.5)
            os.killpg(run.pid, signal.SIGINT)
            text = run.communicate(timeout=20)[0]
            self.assertEqual(run.returncode, 2)
            self.assertIn("X25519MLKEM768\n\nSTOP: you stopped the command, so I may not have seen everything.", text)
            # A command can use Control-C itself, as the prompt of Python does. Then it goes on, and so do we.
            hears = self.write(
                "hears.py",
                "import signal, sys, time\nn = []\nsignal.signal(signal.SIGINT, lambda *_: n.append(1))\nprint('ready', flush=True)\n"
                "while len(n) < 2: time.sleep(0.1)\nprint('heard', len(n))\n",
            )
            run = start(f"trap : INT; {client} {new} {self.dir}/first; {sys.executable} {hears}")
            self.assertIn("got b", run.stdout.readline())
            self.assertEqual(run.stdout.readline(), "ready\n")
            for _ in range(2):
                time.sleep(1)
                os.killpg(run.pid, signal.SIGINT)
            text = run.communicate(timeout=20)[0]
            self.assertIn("heard 2\n", text)
            self.assertIn("GOOD: the first server reply selected a post-quantum group", text)
            self.assertEqual(run.returncode, 0)
            # Even if the child handles the interrupt, a saved report must not pass a comparison.
            env["PEEK_REPORT"] = str(self.dir / "interrupted")
            run = start(f"trap : INT; {client} {new} {self.dir}/first; {sys.executable} {hears}")
            self.assertIn("got b", run.stdout.readline())
            self.assertEqual(run.stdout.readline(), "ready\n")
            for _ in range(2):
                time.sleep(1)
                os.killpg(run.pid, signal.SIGINT)
            self.assertIn("heard 2\n", run.communicate(timeout=20)[0])
            self.assertEqual(run.returncode, 2)
            self.assertIn("end\t0\tpartial\t1", (self.dir / "interrupted").read_text())
            self.check("STOP", self.peek("compare", "interrupted", "interrupted"))
            del env["PEEK_REPORT"]
        # The third one in a row ends everything.
        run = start(f"trap '' INT; sleep 43.{marker}; sleep 42.{marker}")
        time.sleep(2)
        for _ in range(3):
            os.killpg(run.pid, signal.SIGINT)
            time.sleep(0.5)
        self.assertEqual(run.communicate(timeout=10)[0], "")
        self.assertEqual(run.returncode, 2)
        # A command that ignores both signals must still end.
        run = start(f"trap '' INT TERM; sleep 45.{marker}; sleep 46.{marker}")
        time.sleep(2)
        run.terminate()
        self.assertEqual(run.communicate(timeout=10)[0], "")
        self.assertEqual(run.returncode, 2)
        self.gone(marker)
        self.assertEqual(list((self.dir / "tmp").iterdir()), [])

    def test_a_command_can_read_what_a_person_types(self):
        with serve(picks(NEW, OLD)) as new:
            client = " ".join(map(str, self.client()))
            done = self.peek("all", "sh", "-c", f"read -r word; echo heard $word; {client} {new} {self.dir}/first", stdin="hello\n")
        self.check("GOOD", done, "heard hello\n")

    def test_nothing_stays_after_a_kill(self):
        env = {**os.environ, "TMPDIR": str(self.dir / "tmp")}
        for how in signal.SIGINT, signal.SIGTERM, signal.SIGKILL:
            run = subprocess.Popen(["sh", PEEK, "all", "sleep", "3"], env=env, start_new_session=True, stdout=subprocess.DEVNULL)
            time.sleep(1.5)
            os.kill(run.pid, how)
            run.wait(20)
            self.gone(str(self.dir))

    def test_big_answers_stay_the_same(self):
        data = os.urandom(3_000_000)

        def answer(line):
            read_hello(line)
            line.sendall(reply(NEW) + data)
            line.shutdown(socket.SHUT_WR)
            line.recv(1)

        client = self.client()
        # Measure the recording in the client. Extra short-lived commands can trigger a Linux process warning.
        keep = """
from pathlib import Path
Path("all").write_bytes(b"".join(iter(lambda: s.recv(9999), b"")))
answer, = Path(os.environ["TMPDIR"]).rglob("*.answer")
print(answer.stat().st_size, answer)
"""
        self.write("client.py", (self.dir / "client.py").read_text().replace('print("got", s.recv(10))', keep))
        with serve(answer) as host:
            done = self.peek("all", *client, host, self.dir / "first")
        self.check("GOOD", done)
        self.assertEqual((self.dir / "all").read_bytes(), reply(NEW) + data)
        self.assertRegex(done.stdout, r"(?m)^ *70000 .*\.answer$")  # SECURITY.md gives this limit


class Fix(Case):
    """The names in a Dockerfile. The images themselves need Docker."""

    def test_images_in_a_dockerfile(self):
        self.write(
            "Dockerfile",
            'ARG V=3.12\nARG D="bookworm"\nFROM node:22 AS web\nfrom --platform=linux/amd64 python:$V-slim-${D} as app\n'
            "FROM app\nFROM scratch\nFROM ${X:-alpine:3.20}\r\nFROM node:22\n",
        )
        seen = self.inside('images_in "$1"', "Dockerfile")
        self.assertEqual(
            seen,
            "node:22 node:22 -\npython:3.12-slim-bookworm python:$V-slim-${D} linux/amd64\nalpine:3.20 ${X:-alpine:3.20} -\n",
        )
        # Files can come from an image too, and not only from another stage.
        self.write(
            "Dockerfile",
            "FROM node:26 AS web\nCOPY --from=web /a /a\nCOPY --chown=1 --from=python:3.12-bookworm /b /b\nCOPY --from=0 /c /c\n"
            "RUN --mount=type=bind,from=golang:1.22,target=/x cp /x /y\n",
        )
        seen = self.inside('images_in "$1"', "Dockerfile")
        self.assertEqual(seen, "node:26 node:26 -\npython:3.12-bookworm python:3.12-bookworm -\ngolang:1.22 golang:1.22 -\n")

        # Docker does not look at capital letters in the name of a stage. "--from" of another program is not an image.
        self.write(
            "Dockerfile",
            "FROM node:26 AS Python\nFROM python\nRUN ./report --from=2026-01-01\nCOPY \\\n  --from=PYTHON /a /a\n"
            "RUN \\\n  --mount=from=ruby:3.3,target=/x ls /x\n",
        )
        self.assertEqual(self.inside('images_in "$1"', "Dockerfile"), "node:26 node:26 -\nruby:3.3 ruby:3.3 -\n")
        # One ARG line can set several values, and a value can be missing. Then the name keeps its "$", and the answer is STOP.
        self.write("Dockerfile", "\ufeffARG N=20 V=-alpine\nARG X\nFROM node:$N$V\nFROM python:3.12$X\nFROM node:18 \\\n  AS build\n")
        self.assertEqual(
            self.inside('images_in "$1"', "Dockerfile"),
            "node:20-alpine node:$N$V -\npython:3.12$X python:3.12$X -\nnode:18 node:18 -\n",
        )
        # The same image can have two platforms. "$BUILDPLATFORM" is the one of this computer.
        self.write("Dockerfile", "FROM --platform=$BUILDPLATFORM node:20\nFROM --platform=linux/arm64 node:20\nFROM node:20\n")
        self.assertEqual(self.inside('images_in "$1"', "Dockerfile"), "node:20 node:20 -\nnode:20 node:20 linux/arm64\n")
        # A name cannot control the terminal.
        self.write("Dockerfile", "FROM evil\x1b]0;x\x07\\033[2J\n")
        self.assertEqual(self.inside('images_in "$1"', "Dockerfile"), "evil?]0;x??033[2J evil?]0;x??033[2J -\n")
        # A comment does not continue on the next line.
        self.write("Dockerfile", "# old build \\\nFROM node:18\nFROM node:26\n")
        self.assertEqual(self.inside('images_in "$1"', "Dockerfile"), "node:18 node:18 -\nnode:26 node:26 -\n")
        # A value that contains itself must not take for ever.
        self.write("Dockerfile", "ARG V=${V:-3.12}\nFROM python:$V\n")
        self.assertIn("python:", self.inside('images_in "$1"', "Dockerfile"))

    def test_a_tool_that_we_could_not_check(self):
        # The old image has two old tools. In the newer one, we could not check curl.
        old, newer = (f"printf '  BAD   git\\n  {word}  curl\\nBAD: x\\n'" for word in ("BAD ", "STOP"))
        image = f"check_image() {{ case $1 in *trixie) {newer};; *) {old};; esac; exit 1; }}; tmp=$PWD/tmp; "
        # In a list, accepting a BAD does not accept the tool that we could not check.
        self.write("list", "image own/x:1-trixie until 2099-06-30\n")
        seen = self.inside(image + "check_list list")
        self.assertIn("(I could not check all of its tools)", seen)
        self.assertIn("\nSTOP: I could not check 1 of 1 checks.", seen)
        # In a Dockerfile, that tool is not repaired.
        self.write("Dockerfile", "FROM own/x:1-bookworm\n")
        seen = self.inside(image + "check_fix Dockerfile")
        self.assertIn("I tried own/x:1-trixie: BAD, still in git, and I could not check curl\n", seen)
        self.assertNotIn("+FROM", seen)

    def test_a_dockerfile_in_an_odd_form(self):
        name = "python:3.12-bookworm"
        steps = "old_tools_in() { case $1 in *bookworm) printf 'git ';; esac; }; tmp=$PWD/tmp; check_fix \"$1\""
        # The last line does not have a line end. It did not change, so it must not show.
        self.write("Dockerfile", f"FROM {name}\nENV APP_ENV=production \\\n    API_TOKEN=made-up-token-123")
        seen = self.inside(steps, "Dockerfile")
        self.assertIn("\n@@ -1 +1 @@\n-FROM python:3.12-bookworm\n+FROM python:3.12-trixie\n\n", seen)
        self.assertNotIn("made-up", seen)
        self.write("Dockerfile", "FROM python:3.12-trixie\nRUN apt-get install python3.11-dev")
        self.assertNotRegex(self.inside(steps, "Dockerfile"), "@@|Look at these lines")
        # Docker accepts quotes here. Another odd mark can mean another platform.
        for quote in '"', "'":
            line = f"FROM --platform={quote}linux/amd64{quote} "
            self.write("Dockerfile", f"{line}{name}\n")
            seen = self.inside(steps, "Dockerfile")
            self.assertIn(f"  BAD   {name} for linux/amd64: old lock in git\n", seen)
            self.assertIn(f"\n+{line}python:3.12-trixie\n", seen)
        self.write("Dockerfile", f"FROM --platform=linux/amd64,linux/arm64 {name}\n")
        self.assertIn(f"  STOP  {name}: I cannot tell its platform", self.inside(steps, "Dockerfile"))
        # For awk, a file name with a "=" is a setting. Then it would wait for the keyboard.
        (self.dir / "env=prod").mkdir()
        self.write("env=prod/Dockerfile", "ARG V=3.12\nFROM python:$V-bookworm\n")
        self.assertIn("\n+FROM python:$V-trixie\n", self.inside(f"exec </dev/null; {steps}", "env=prod/Dockerfile"))

    def test_each_platform_is_another_image(self):
        name = "python:3.12-bookworm"
        self.write("Dockerfile", f"FROM {name}\nFROM --platform=linux/arm64 {name}\nCOPY --from={name} /a /a\n")
        for bad, changed in ("", (True, False, True)), ("linux/arm64", (False, True, False)):
            steps = (
                f"old_tools_in() {{ case $platform:$1 in '{bad}':*bookworm) printf 'git ';; esac; }}; tmp=$PWD/tmp; check_fix Dockerfile"
            )
            seen = self.inside(steps)
            lines = ("+FROM python:3.12-trixie\n", "+FROM --platform=linux/arm64 python:3.12-trixie\n", "+COPY --from=python:3.12-trixie")
            self.assertEqual(tuple(line in seen for line in lines), changed, seen)
        # If the platform is in an ARG line, we do not know which image Docker takes. The two names of Docker itself are fine.
        self.write(
            "Dockerfile", "ARG P=linux/arm64\nFROM --platform=$P a\nFROM --platform=$BUILDPLATFORM b\nFROM --platform=${TARGETPLATFORM} c\n"
        )
        seen = self.inside("old_tools_in() { :; }; tmp=$PWD/tmp; check_fix Dockerfile")
        self.assertIn("  STOP  a: I cannot tell its platform", seen)
        self.assertIn("  GOOD  b\n  GOOD  c\n\nSTOP: ", seen)
        # The line that we did not check stays as it is, also if the same image is on another line.
        self.write("Dockerfile", f"ARG P=linux/arm64\nFROM {name}\nFROM --platform=$P {name}\nFROM --platform=$BUILDPLATFORM {name} AS c\n")
        seen = self.inside("old_tools_in() { case $1 in *bookworm) printf 'git ';; esac; }; tmp=$PWD/tmp; check_fix Dockerfile")
        self.assertIn("\n+FROM python:3.12-trixie\n@@", seen)
        self.assertNotIn(f"FROM --platform=$P {name}", seen)
        self.assertIn("\n+FROM --platform=$BUILDPLATFORM python:3.12-trixie AS c\n", seen)
        # Docker must hear about the platform each time.
        docker = f'case $1 in image) exit 1;; pull|run) echo "$*" >>{self.dir}/words; echo curl;; esac'
        self.write("Dockerfile", f"FROM --platform=linux/arm64 {name}\n")
        self.peek("fix", "Dockerfile", path=self.path("perl", "nc", "cp", "cmp", "diff", docker=docker, uname="echo Linux"), wait=1)
        words = (self.dir / "words").read_text().splitlines()
        self.assertEqual([line.split()[0] for line in words], ["pull", "run", "run"])
        self.assertTrue(all(" --platform=linux/arm64 " in line for line in words), words)

    def test_newer_names(self):
        for old, one, two in (
            ("python:3.12-slim-bookworm@sha256:abc", "python:3.12-slim-trixie", "python:3.12-slim-trixie"),
            ("node:20.18.0-bullseye-slim", "node:20.18.0-trixie-slim", "node:24-trixie-slim"),
            ("eclipse-temurin:21-jdk", "eclipse-temurin:21-jdk", "eclipse-temurin:25-jdk"),
            ("debian:12.5-slim", "debian:13-slim", "debian:13-slim"),
            ("golang:1.21@sha256:abc", "golang:1.21@sha256:abc", "golang:1"),
            ("node:22-alpine", "node:22-alpine", "node:22-alpine"),
            ("alpine:3.16", "alpine:3", "alpine:3"),
            ("python:3.12-alpine3.18", "python:3.12-alpine", "python:3.12-alpine"),
            ("node:20-alpine3.19@sha256:abc", "node:20-alpine", "node:24-alpine"),
            # Only the last part changes, and never the registry.
            ("bookworm.example.com/node:20/python:3.12-bookworm", "bookworm.example.com/node:20/python:3.12-trixie", None),
            ("bookworm.example.com/team/app:1", "bookworm.example.com/team/app:1", None),
        ):
            seen = self.inside('one=$(echo "$1" | newer 1); echo "$one $(echo "$one" | newer 3)"', old)
            self.assertEqual(seen, f"{one} {two or one}\n")
        self.assertEqual(self.inside('echo "$1" | newer 2', "ruby:3.2.2-slim-trixie"), "ruby:3.2-slim-trixie\n")

    def test_it_shows_only_what_it_tried(self):
        # The answer for each image is set here, so this test does not need Docker.
        steps = """old_tools_in() { case $1 in *3.2.2*trixie*) echo "STOP: there is no image $1.";; *golang*trixie) printf 'git ';;
        *trixie*) ;; *) printf 'git openssl ';; esac; }; tmp=$PWD; check_fix Dockerfile"""
        self.write(
            "Dockerfile",
            "ARG T=bookworm\nFROM ruby:3.2.2-slim-bookworm\nFROM golang:1.25-bookworm AS b\nFROM python:3.12-$T\nFROM php:8-trixie\n",
        )
        seen = self.inside(steps)
        for text in (
            "I tried ruby:3.2.2-slim-trixie: there is no such image\n",
            "I tried ruby:3.2-slim-trixie: GOOD\n",
            "I tried golang:1.25-trixie: BAD, still in git\n",
            "+FROM ruby:3.2-slim-trixie\n+FROM golang:1.25-trixie AS b\n",
            "Its version is in an ARG line",
            "GOOD  php:8-trixie",
            "BAD: 3 of 4 images have an old lock.\n  For 2, a newer one is GOOD.\n",
            "  For 1, a newer one is better, but not GOOD.\n  I did not change your file.",
            "--- Dockerfile\n+++ Dockerfile\n@@",
        ):
            self.assertIn(text, seen)
        self.assertNotIn("+FROM python", seen)
        self.assertIn("They can belong to the old system:\n  line 1: bookworm\n\nBAD", seen)
        self.write(
            "Dockerfile",
            "FROM node:26\nCOPY --from=python:3.12-bookworm /a /a\n# for bookworm\nRUN echo deb x bookworm main >>/etc/apt/sources.list\n"
            "RUN apt-get install -y python3.11 git\n",
        )
        seen = self.inside(steps.replace("*trixie*) ;;", "*trixie*|node*) ;;"))
        self.assertIn("-COPY --from=python:3.12-bookworm ...\n+COPY --from=python:3.12-trixie ...\n", seen)
        self.assertIn(
            "old system:\n  line 4: bookworm\n  line 5: python3.11\n\n",
            seen,
        )
        # A line of the file can have a password, or the second half of one. So a change shows no line next to it and no command
        self.write(
            "Dockerfile",
            "FROM python:3.12-bookworm\nENV API_TOKEN=\\\n  bookworm-Hunter2\n\nCOPY --from=me:Hunter2@a.invalid/x /a /b\n"
            "FROM https://me:Hunter2@a.invalid/x?y=Hunter2\nRUN fetch https://me:Hunter2@a.invalid/x bookworm\n"
            "run --network=none --mount=from=python:3.12-bookworm mysql -pHunter2\n"
            "RUN \\\n  --mount=from=python:3.12-bookworm \t login Hunter2\nCOPY --from=python:3.12-bookworm /Hunter2 /b\n"
            "RUN --mount=source=/Hunter2,from=python:3.12-bookworm,target=/Hunter2 --mount=type=secret,id=Hunter2 ls\n"
            "COPY --exclude=/Hunter2 --link --from=python:3.12-bookworm /a /b\n"
            "RUN \\\n  --mount=from=python:3.12-bookworm,source=/Hunter2 \\\n  ls\n"
            'RUN --network=none --mount=from=python:3.12-bookworm,source="/a --Hunter2",target=/b ls\n'
            "RUN --mount=source=/a=from=Hunter2,from=python:3.12-bookworm ls\n",
        )
        seen = self.inside(steps)
        self.assertIn("\n@@ -1 +1 @@\n-FROM python:3.12-bookworm\n+FROM python:3.12-trixie\n@@", seen)
        for line in (
            "RUN --mount=...,from=python:3.12-trixie ...",
            "run --network=... --mount=from=python:3.12-trixie ...",
            "  --mount=from=python:3.12-trixie ...",
            "COPY --from=python:3.12-trixie ...",
            "RUN --mount=...,from=python:3.12-trixie,... --mount=... ...",
            "COPY --exclude=... --link --from=python:3.12-trixie ...",
            "  --mount=from=python:3.12-trixie,... ...",
            "RUN --network=... ...",
        ):
            self.assertIn(f"\n+{line}\n", seen)
        self.assertIn("old system:\n  line 3: bookworm\n  line 7: bookworm\n\n", seen)
        self.assertNotIn("Hunter2", seen)
        for start, shown in (
            ("https://me:Hunter2@b.invalid", "https://...@b.invalid"),
            ("https://b.invalid?a=Hunter2", "https://b.invalid?..."),
        ):
            self.write("Dockerfile", f"ARG R=a.invalid\nFROM ${{R:-{start}}}/x:1-bookworm\n")
            self.assertIn(f"\n+FROM ${{R:-{shown}}}/x:1-trixie\n", self.inside(steps))
        # Only the whole name changes. Nobody tried the others, and an old checksum would bring the old image back.
        self.write(
            "Dockerfile",
            "FROM python:3.12-bookworm AS a\nFROM --platform=linux/arm64 python:3.12-bookworm\n"
            "COPY --from=python:3.12-bookworm,x /a /a\nCOPY --from=a /b /b\n"
            "RUN python <<END\nfrom redis import Redis\nEND\n",
        )
        seen = self.inside(steps)
        for line in (
            "FROM python:3.12-trixie AS a",
            "FROM --platform=linux/arm64 python:3.12-trixie",
            "COPY --from=python:3.12-trixie,x ...",
        ):
            self.assertIn(f"\n+{line}\n", seen)
        self.assertNotIn("redis:", seen)
        self.assertIn("BAD: 2 of 2 images have an old lock.", seen)  # one for each platform
        # Another program can have the same name in its options, and another platform is another image.
        self.write(
            "Dockerfile",
            "FROM python:3.12-bookworm\nFROM --platform=linux/arm64 own/x:1\nRUN ./report --from=python:3.12-bookworm\n"
            "RUN \\\n  --mount=type=bind,from=python:3.12-bookworm ls\n",
        )
        seen = self.inside(steps)
        self.assertIn("\n+FROM python:3.12-trixie\n", seen)
        self.assertIn("\n  line 3: bookworm\n", seen)
        self.assertIn("\n+  --mount=...,from=python:3.12-trixie ...\n", seen)
        self.assertIn("BAD   own/x:1 for linux/arm64: old lock in", seen)
        # The major version is in an ARG line, so the new line would lead to an image that got BAD. Do not show it.
        node = steps.replace("case $1 in", "case $1 in node:20-trixie) printf 'node ';; node:24-trixie) ;;", 1)
        self.write("Dockerfile", "ARG V=20\nFROM node:$V-bookworm\n")
        seen = self.inside(node)
        self.assertIn("I tried node:24-trixie: GOOD\n        Its version is in an ARG line.", seen)
        self.assertNotIn("+FROM", seen)
        # The text of a script is not a step, and an option of the command is not an option of Docker.
        self.write(
            "Dockerfile",
            "FROM python:3.12-bookworm\nRUN <<END\nFROM python:3.12-bookworm\n\tEND\nfrom node:20\nEND\n"
            "RUN echo --mount=type=bind,from=golang:1.25-bookworm\nRUN cat <<<word\nFROM python:3.12-bookworm AS last\n",
        )
        self.assertEqual(self.inside('images_in "$1"', "Dockerfile").count("\n"), 1)
        seen = self.inside(steps)
        self.assertEqual(seen.count("\n+FROM python:3.12-trixie"), 2)
        self.assertEqual([line for line in seen.splitlines() if line.startswith("@@")], ["@@ -1 +1 @@", "@@ -9 +9 @@"])  # not line 3
        self.assertNotIn("golang", seen.split("---")[0])
        # Docker reads a step word by word, and "<<" counts only at the start of a word. Docker sees the same three images here.
        self.write(
            "Dockerfile",
            'FROM a\nRUN echo "write <<EOF" \\\' << EOF\nFROM no\nEOF\nRUN echo $((1<<X)) a<<X <<<X <<- X \\\\\nFROM b\n'
            'RUN cat \\\n\n <<-"X"\nFROM no\n\tX\nCOPY <<A <<B /x/\nFROM no\nA\nRUN <<Z\nB\nONBUILD RUN <<X\nFROM no\nX\nFROM c\n',
        )
        self.assertEqual(self.inside('images_in "$1"', "Dockerfile"), "a a -\nb b -\nc c -\n")
        # The same with a change, and with the line ends of Windows.
        old = "FROM python:3.12-bookworm"
        self.write("Dockerfile", f'{old}\r\nRUN cat \\\r\n\r\n<<"X"\r\n{old}\r\nX\r\nADD <<-X /x\r\n{old}\r\n\tX\r\n{old} AS b\r\n')
        seen = self.inside(steps)
        self.assertIn("\n+FROM python:3.12-trixie AS b\n", seen)
        self.assertEqual(seen.count("\n+"), 3)  # with the "+++" of the first lines
        # A script without its last word would hide the rest of the file.
        self.write("Dockerfile", "FROM python:3.12-trixie\nRUN <<END\nFROM node:20\n")
        self.assertIn("<<END", self.inside('images_in "$1"', "Dockerfile"))
        # Here a step does not end where we expect it, and that could hide an image.
        for text in (
            "# syntax=a/b\n# Escape = `\nFROM a\nENV D=C:\\\nFROM b\n",
            "FROM a\r\nFROM b \\ \r\n# end\r\n\r\n",
            "\ufeffarg TARGETPLATFORM=linux/arm64\nFROM --platform=$TARGETPLATFORM a\n",
            "ARG A=1 \\\n  BUILDPLATFORM=linux/arm64\nFROM --platform=$BUILDPLATFORM a\n",
        ):
            self.write("Dockerfile", text)
            self.assertIn("STOP: I cannot read Dockerfile.\n", self.inside(steps))
        # The same image can be written in two ways, and both lines must change.
        self.write("Dockerfile", "ARG V=3.12\nFROM python:3.12-bookworm\nFROM python:$V-bookworm\n")
        seen = self.inside(steps)
        self.assertIn("\n+FROM python:3.12-trixie\n+FROM python:$V-trixie\n", seen)
        # The tools of the first image must not decide what we look for in the second one.
        self.write("Dockerfile", "FROM one/x:1\nFROM two/x:1\n")
        first = 'check_image() { echo "$tools" >>seen; echo "  BAD   wget"; echo "BAD: x"; exit 1; }; '
        self.inside(first + "tmp=$PWD/tmp; check_fix Dockerfile")
        self.assertEqual(len(set((self.dir / "seen").read_text().splitlines())), 1)
        # On a full disk the answer of a check gets lost. That is not a GOOD.
        for lost in "check_image() { echo '  GOOD  git'; }", "cp() { return 1; }":
            self.assertRegex(self.inside(lost + "; tmp=$PWD/tmp; check_fix Dockerfile"), r"STOP.*Is the disk full\? ?\n[^G]*$")
        # The platform can be on a line of its own. An empty ARG has the value behind ":-".
        self.write(
            "Dockerfile",
            "ARG V=\nFROM python:${V:-3.12}-bookworm\nFROM \\\n  --platform=linux/arm64 \\\na/b:1-bookworm AS c\n",
        )
        self.assertEqual(
            self.inside('images_in "$1"', "Dockerfile"),
            "python:3.12-bookworm python:${V:-3.12}-bookworm -\na/b:1-bookworm a/b:1-bookworm linux/arm64\n",
        )
        seen = self.inside(steps)
        self.assertIn("\n+FROM python:${V:-3.12}-trixie\n", seen)
        self.assertIn("\n+a/b:1-trixie ...\n", seen)
        # A tool that is gone is not repaired.
        self.write("Dockerfile", "FROM own/x:1-bookworm\n")
        tools = """check_image() { case $1 in
          *trixie) echo "  GOOD  curl"; echo "GOOD: x";;
          *) echo "  BAD   git"; echo "  GOOD  curl"; echo "BAD: x";; esac; }; """
        seen = self.inside(tools + "tmp=$PWD; check_fix Dockerfile")
        self.assertIn("I tried own/x:1-trixie: GOOD\n        That one does not have git.\n", seen)
        self.assertNotIn("+FROM", seen)
        # The same for a tool that we could not check.
        unsure = tools.replace("BAD   git", "STOP  git").replace('GOOD  curl"; echo "BAD', 'BAD   curl"; echo "BAD')
        seen = self.inside(unsure + "tmp=$PWD; check_fix Dockerfile")
        self.assertIn("That one does not have git.\n", seen)
        self.assertNotIn("+FROM", seen)
        # A byte order mark stays, and a comment does not continue on the next line.
        self.write("Dockerfile", "\ufeffFROM python:3.12-bookworm\n# docker build \\\nFROM golang:1.25-bookworm\n")
        seen = self.inside(steps)
        self.assertIn("+\ufeffFROM python:3.12-trixie\n", seen)
        self.assertIn("\n+FROM golang:1.25-trixie\n", seen)
        self.assertNotIn("ARG line", seen)
        # Fewer letters are not fewer tools, and a tool that we could not check is not repaired.
        for after in "gh git ", "git openssl? ":
            other = steps.replace("case $1 in", f"case $1 in own/x:1-trixie) printf '{after}';;", 1).replace(
                "'git openssl '", "'openssl git '"
            )
            self.write("Dockerfile", "FROM own/x:1-bookworm\n")
            seen = self.inside(other)
            said = after[:-1].replace(" openssl?", ", and I could not check openssl")
            self.assertIn(f"I tried own/x:1-trixie: BAD, still in {said}\n", seen)
            self.assertNotIn("a newer one is better", seen)
            self.assertNotIn("+FROM", seen)
        self.write("Dockerfile", "FROM python:3.12-bookworm\nFROM python:3.12-bookworm-extra\nFROM python:3.12-bookworm@sha256:abc\n")
        only = steps.replace("case $1 in", "case $1 in *extra|*@*) echo 'STOP: x';;", 1)
        seen = self.inside(only)
        self.assertIn("\n@@ -1 +1 @@\n-FROM python:3.12-bookworm\n+FROM python:3.12-trixie\n\n", seen)  # and not the other two lines
        # The name of an image stays whole, also with a word such as "token" in it
        self.write("Dockerfile", "FROM own/token-app:1-bookworm AS a\nCOPY --from=own/secret-app:1-bookworm /a /a\n")
        seen = self.inside(steps)
        self.assertIn("\n+FROM own/token-app:1-trixie AS a\n+COPY --from=own/secret-app:1-trixie ...\n", seen)
        self.write("Dockerfile", "FROM own/app:1\n")
        self.assertIn(
            "I do not know a newer name for this image.\n\nBAD: 1 of 1 images has an old lock.\n  I did not change", self.inside(steps)
        )


class Ssh(Case):
    def fake(self, mine, host, extra=""):
        """An ssh that only knows its settings."""
        name, port = host.split(":")
        text = f"host x\nhostname {name}\nport {port}\nkexalgorithms {mine}\n{extra}"
        return self.path("perl", "nc", ssh=f"[ \"$1\" = -G ] || exit 9\ncat <<'EOF'\n{text}EOF")

    def server(self, *names):
        def answer(line):
            line.sendall(b"SSH-2.0-test\r\n" + packet(names))
            line.recv(100)

        return serve(answer)

    def test_a_server_cannot_write_my_list(self):
        new, old = "mlkem768x25519-sha256", "curve25519-sha256"
        for end in "\n", "\\n", "\r\n":
            with self.server(old, f"{new}{end}{new}") as host:
                self.check("BAD", self.peek("ssh", "x", path=self.fake(old, host)), f"use an old lock, {old}.")

    @unittest.skipUnless(socket.has_ipv6 and shutil.which("perl"), "needs IPv6 and Perl")
    def test_the_address_family(self):
        old, new = "curve25519-sha256", "mlkem768x25519-sha256"

        def ssh(*names):
            def answer(line):
                line.sendall(b"SSH-2.0-test\r\n" + packet(names))
                line.recv(100)

            return answer

        with serve(ssh(old)) as host:
            port = int(host.split(":")[1])
            try:
                with serve(ssh(new, old), port, socket.AF_INET6):
                    for family, word in ("any", "GOOD"), ("inet", "BAD"), ("inet6", "GOOD"):
                        path = self.fake(f"{new},{old}", f"localhost:{port}", f"addressfamily {family}\n")
                        self.check(word, self.peek("ssh", "x", path=path))
            except OSError:
                self.skipTest("this computer has no ::1")

    def test_the_address_family_without_perl(self):
        with self.server("mlkem768x25519-sha256") as host:
            path = self.fake("mlkem768x25519-sha256", host, "addressfamily inet\n")
            os.remove(f"{path}/perl")
            self.check("STOP", self.peek("ssh", "x", path=path), "I need Perl to follow that")

    def test_kerberos(self):
        with self.server("mlkem768x25519-sha256") as host:
            path = self.fake("mlkem768x25519-sha256", host, "gssapikeyexchange yes\n")
            self.check("STOP", self.peek("ssh", "x", path=path), "use Kerberos")

    def test_the_first_of_my_list_wins(self):
        new, old = "mlkem768x25519-sha256", "curve25519-sha256"
        for mine, theirs, word, text in (
            (f"{new},{old}", (old, new), "GOOD", f"use a new lock, {new}."),
            (f"{old},{new}", (new, old), "BAD", "127.0.0.1 has a new lock, so the fix is on your side."),
            (f"{new},{old}", (old,), "BAD", "127.0.0.1 has only old locks."),
            (f"sntrup761x25519-sha512@openssh.com,{old}", (new, old, "sntrup761x25519-sha512@openssh.com"), "GOOD", "sntrup761"),
            (new, (old,), "STOP", "have no lock in common"),
        ):
            with self.subTest(mine=mine, theirs=theirs), self.server(*theirs) as host:
                done = self.peek("ssh", "x", path=self.fake(mine, host))
                self.check(word, done, text)
                if word == "BAD":
                    self.assertIn(RISK, done.stdout)

    def test_the_line_that_fixes_it(self):
        # An ssh that stops at a name that it does not know, like the real one. So we must not give it a line with that name.
        new, middle, old = "mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"
        for knows, theirs, line in (
            ((new, middle, old), (new, old), f"  KexAlgorithms ^{new},{middle}"),
            ((middle, old), (new, middle, old), f"  KexAlgorithms ^{middle}"),
            ((middle, old), (new, old), None),
            ((old,), (new, middle, old), None),
        ):
            with self.subTest(knows=knows, theirs=theirs), self.server(*theirs) as host:
                name, port = host.split(":")
                ssh = f"""mine={old},{",".join(k for k in knows if k != old)}
if [ "$1" = -o ]; then
  add=${{2#*^}}
  for k in $(echo "$add" | tr , ' '); do
    case ,{",".join(knows)}, in *,$k,*) ;; *) echo "Unsupported $k" >&2; exit 255;; esac
  done
  mine=$add,$mine
fi
printf 'hostname {name}\nport {port}\nkexalgorithms %s\n' "$mine"""
                done = self.peek("ssh", "x", path=self.path("perl", "nc", ssh=ssh + '"'))
                self.check("BAD", done, f"use an old lock, {old}.", "so the fix is on your side.", RISK)
                self.assertEqual([text for text in done.stdout.splitlines() if "KexAlgorithms" in text], [f"  {line}"] if line else [])

    def test_an_address_of_git(self):
        new = "mlkem768x25519-sha256"
        with self.server(new) as host:
            log = self.dir / "words"
            name, port = host.split(":")
            ssh = f'echo "$*" >>{log}; printf "hostname {name}\\nport {port}\\nkexalgorithms {new}\\n"'
            path = self.path("perl", "nc", ssh=ssh)
            for word, want in (
                ("git@a.com:you/project.git", "git@a.com"),
                ("git@a.com", "git@a.com"),
                ("a.com", "a.com"),
                ("ssh://git@a.com:22", "ssh://git@a.com:22"),
            ):
                self.check("GOOD", self.peek("ssh", "-p", "22", word, path=path))
                self.assertEqual(log.read_text().splitlines()[-1], f"-G -p 22 {want}")

    def test_cannot_tell(self):
        with self.server("mlkem768x25519-sha256") as host:
            for extra in "proxyjump other\n", "proxycommand nc %h %p\n", "proxycommand nonenone\n":
                self.check("STOP", self.peek("ssh", "x", path=self.fake("a", host, extra)), "through another computer")
        with serve(always(b"HTTP/1.1 400 Bad\r\n\r\n")) as host:
            self.check("STOP", self.peek("ssh", "x", path=self.fake("a", host), wait=1), "did not answer like an SSH server")
        self.check(
            "STOP",
            self.peek("ssh", "x", path=self.path("perl", "nc", ssh="echo no such option >&2; exit 255")),
            "ssh does not understand: ssh x",
            "  no such option",
        )

    @unittest.skipUnless(shutil.which("ssh"), "needs ssh")
    def test_the_real_ssh(self):
        with self.server("mlkem768x25519-sha256", "curve25519-sha256") as host:
            name, port = host.split(":")
            config = self.write("config", f"Host x\n  Hostname {name}\n  Port {port}\n  KexAlgorithms curve25519-sha256\n")
            self.check("BAD", self.peek("ssh", "-F", config, "x"), "use an old lock, curve25519-sha256.")
            # People can try a line before they change their settings.
            option = "KexAlgorithms=mlkem768x25519-sha256"
            if subprocess.run(["ssh", "-G", "-o", option, "x"], capture_output=True, check=False).returncode == 0:
                self.check("GOOD", self.peek("ssh", "-F", config, "-o", option, "x"), "use a new lock, mlkem768x25519-sha256.")
        self.check("STOP", self.peek("ssh", "-F", config, "x"), "I cannot connect to 127.0.0.1 on port")


class Everywhere(Case):
    """The main answers again, in every shell, and with Perl and with nc."""

    def both(self, shell, path):
        with serve(picks(NEW, OLD)) as new, serve(picks(OLD)) as old:
            first = self.dir / "first"
            self.check("GOOD", self.peek("server", new, shell=shell, path=path))
            self.check("BAD", self.peek("server", old, shell=shell, path=path))
            self.check("GOOD", self.peek("run", *self.client(), new, first, shell=shell, path=path))
            self.check("BAD", self.peek("run", *self.client(), old, first, shell=shell, path=path))
            self.check("GOOD", self.peek("run", *self.client(), "PEEK", first, shell=shell, path=path))
            self.check("STOP", self.peek("run", "true", shell=shell, path=path))

    def test_every_shell(self):
        for shell in SHELLS:
            with self.subTest(shell):
                self.both(shell, None)

    @unittest.skipUnless(shutil.which("nc"), "needs nc")
    def test_without_perl(self):
        self.both("sh", self.path("nc", "true"))

    @unittest.skipUnless(shutil.which("perl"), "needs Perl")
    def test_without_nc(self):
        self.both("sh", self.path("perl", "true"))

    def test_missing_parts(self):
        self.check("STOP", self.peek("server", "x", path=self.path()), "no Perl and no nc")
        for tool in "awk", "od", "mkdir", "mkfifo":
            with self.subTest(tool):
                path = self.path("perl")
                os.remove(f"{path}/{tool}")
                self.check("STOP", self.peek("server", "x", path=path), f"this computer has no {tool}.")
        self.check("STOP", self.peek("server", "x", path=self.path("perl", mkdir="exit 1")), "no temporary folder")

    def test_many_at_once(self):
        first = self.client()
        with serve(picks(NEW)) as host, ThreadPoolExecutor(12) as pool:
            runs = [pool.submit(self.peek, "run", *first, host, self.dir / "first", wait=20) for _ in range(12)]
            self.assertEqual({r.result().returncode for r in runs}, {0})

    def test_lines_fit_a_window(self):
        for words in ("server", "x"), ("run", "true"), ("nonsense",):
            for line in self.peek(*words, wait=1).stdout.splitlines():
                self.assertLessEqual(len(line), 110 if line.startswith(("It ", "To ")) else 100, line)
        with serve(picks(OLD)) as host:
            for line in self.peek("server", host).stdout.splitlines():
                self.assertLessEqual(len(line), 80, line)

    def test_wrong_use(self):
        for words in ("server",), ("ssh",), ("run",), ("image",):
            self.check("STOP", self.peek(*words))
        for wait in "soon", "0", "-1", "9" * 30:
            self.check("STOP", self.peek("server", "x", PEEK_WAIT=wait), "PEEK_WAIT")
        self.assertEqual(self.peek("").returncode, 2)
        for word in "help", "--help", "-h":
            done = self.peek(word)
            self.assertEqual(done.returncode, 0)
            self.assertIn("sh peek.sh image IMAGE", done.stdout)
            self.assertNotIn("#", done.stdout)
        self.write("requirements.txt", "x")
        for word in "./my.sh", "/bin/sh", "requirements.txt":
            self.check("STOP", self.peek("a.com", word), f"{word} is a file.")
        # With an "@", a word can be a part of a password. So the answer does not show it.
        self.write("made@a.invalid", "x")
        for words in ["made@a.invalid"], ["./made@a.invalid"], ["b.invalid", "made@a.invalid"]:
            done = self.peek(*words)
            self.check("STOP", done, "one of these words is a file.")
            self.assertNotIn("made", done.stdout)
        for word in "serve", "--json", "a b", "$(id)":
            self.check("STOP", self.peek(word), f'I do not know "{word}".', "sh peek.sh help")
        self.check("STOP", self.peek("--url=https://a.invalid/app?pwd=Hunter2"), 'I do not know "--url".')

    def test_nothing_starts_during_the_cleanup(self):
        steps = "mkdir -p t/x; [ $1 = no ] || : >t/over; keep t/x/program touch ran; cat t/x/program.end"
        for over, code in ("no", "0"), ("yes", "1"):
            done = run_steps(self.dir, steps, over)
            self.assertEqual((done.stdout.strip(), (self.dir / "ran").exists()), (code, over == "no"))
            (self.dir / "ran").unlink(missing_ok=True)

    def test_two_listeners_never_share_a_port(self):
        # This od always gives the same number first, and then others.
        steps = """has_perl=; tmp=$PWD/t; mkdir -p t; echo 0 >n
        od() { n=$(($(cat n) + 1)); echo $n >n; echo $((n / 3)); }; keep() { :; }
        await t/a t/one; await t/b t/two; wait; ls t | grep port"""
        done = run_steps(self.dir, steps)
        self.assertEqual(done.stdout.split(), ["port-20000", "port-20001"])
        # It gives up when our folder is gone, for example after Control-C.
        done = run_steps(self.dir, "tmp=/nowhere; await x y || echo gave up", timeout=20)
        self.assertEqual(done.stdout, "gave up\n")

    @unittest.skipUnless(shutil.which("perl"), "needs Perl")
    def test_control_c_that_the_shell_misses(self):
        def deaf():  # now this shell never hears Control-C, and only the helper in Perl does
            signal.signal(signal.SIGINT, signal.SIG_IGN)

        env = {**os.environ, "TMPDIR": str(self.dir / "tmp"), "PEEK_WAIT": "60"}
        asked = threading.Event()
        for check in ("run", "sleep", "60"), ("server", "127.0.0.1:1"):
            with serve(lambda line: asked.set() or time.sleep(20)) as host:
                words = [host if word.startswith("127") else word for word in check]
                run = subprocess.Popen(
                    ["sh", PEEK, *words], env=env, start_new_session=True, stdout=subprocess.PIPE, preexec_fn=deaf, text=True
                )
                limit = time.time() + 20  # a busy computer needs more than a moment to come this far
                while not (asked.is_set() or list((self.dir / "tmp").glob("*/*/program.pid"))) and time.time() < limit:
                    time.sleep(0.1)
                time.sleep(1)
                os.killpg(run.pid, signal.SIGINT)
                self.assertEqual((run.communicate(timeout=15)[0], run.returncode), ("", 2), check)
            self.assertEqual(list((self.dir / "tmp").iterdir()), [])

    def test_a_stop_right_after_the_folder(self):
        path = self.path("perl", mkdir=f'{shutil.which("mkdir")} "$@"; kill -TERM 0')
        env = {**os.environ, "TMPDIR": str(self.dir / "tmp"), "PATH": path}
        done = subprocess.run(
            [shutil.which("sh"), PEEK, "run", "true"],
            env=env,
            start_new_session=True,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual((done.returncode, done.stdout, list((self.dir / "tmp").iterdir())), (2, "", []))

    def test_no_helper_waits_for_ever(self):
        # Nobody opens the other end of this pipe.
        steps = """tmp=$PWD/t; mkdir -p t/x; mkfifo t/x/in; [ $1 = early ] || : >t/over
        { helper t/x/a || exit; echo waits; exec 3>t/x/in; } & sleep 1; clean_up; wait; ls t 2>/dev/null; echo over"""
        for when, want in ("early", "waits\nover\n"), ("late", "over\n"):
            done = run_steps(self.dir, steps, when, timeout=20)
            self.assertEqual(done.stdout, want, done.stderr)

    def test_stop_with_control_c(self):
        """At any moment, also while the script starts the command."""

        def listen():  # a job in the background ignores Control-C, and passes that on
            signal.signal(signal.SIGINT, signal.SIG_DFL)

        marker = f"{time.time_ns() % 10**9}"
        env = {**os.environ, "TMPDIR": str(self.dir / "tmp"), "PEEK_WAIT": "30"}
        command = ["sh", PEEK, "run", "sleep", f"33.{marker}"]

        def one(moment):
            run = subprocess.Popen(command, env=env, start_new_session=True, stdout=subprocess.DEVNULL, preexec_fn=listen)
            time.sleep(moment)
            os.killpg(run.pid, signal.SIGINT)
            try:
                return run.wait(4)
            except subprocess.TimeoutExpired:
                # In its first moments, the sh of macOS can miss one. A person then presses it again.
                os.killpg(run.pid, signal.SIGINT)
                return run.wait(20)

        with ThreadPoolExecutor(4) as pool:
            codes = list(pool.map(one, [0.05 * n for n in range(1, 25)]))
        self.assertEqual(set(codes[2:]), {2})
        # This one does not want to end.
        command[3:] = [
            sys.executable,
            "-c",
            f"import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(300) #{marker}",
        ]
        codes.append(one(2))
        self.assertLessEqual(set(codes), {2, -signal.SIGINT})
        time.sleep(1)
        self.assertEqual(list((self.dir / "tmp").iterdir()), [])
        self.assertNotIn(marker, subprocess.run(["ps", "-axo", "command"], capture_output=True, text=True, check=True).stdout)


class Tools(Case):
    """The check of a whole computer or image, with fake tools that send a message of our choice."""

    def tools(self, **groups):
        client, script = self.client()
        fakes = {}
        for tool, offered in groups.items():
            self.write(f"{tool}.hello", hello(offered) if offered is not None else b"")
            last = f'exec {client} {script} "$(printf "%s\\n" "$*" | grep -o "127.0.0.1:[0-9]*" | head -n 1)" {self.dir}/{tool}.hello'
            fakes[tool] = last if offered is not None else "exit 1"
        return fakes

    def test_one_line_for_each(self):
        # BusyBox can find its own wget even with a private PATH. Give every shell the same five tools.
        fakes = self.tools(curl=(NEW, OLD), git=(OLD,), node=None, wget=None)
        fakes["ssh"] = "echo kexalgorithms curve25519-sha256,mlkem768x25519-sha256"
        path = self.path("perl", "nc", "xcode-select", **fakes)
        for shell in SHELLS:
            with self.subTest(shell=shell):
                done = self.peek(path=path, wait=10, shell=shell)
                self.check("BAD", done, "2 of 5 tools on this computer failed the local check.", "I could not check 2 more.", RISK)
                rows = re.findall(r"^  (GOOD|BAD|STOP) +([a-z]+) ", done.stdout, re.M)
                self.assertCountEqual(rows, [("BAD", "ssh"), ("BAD", "git"), ("GOOD", "curl"), ("STOP", "node"), ("STOP", "wget")])
                self.assertIn("puts an old one first", done.stdout)

    def test_all_good(self):
        fakes = self.tools(curl=(NEW, OLD), wget=(NEW, OLD)) | {"ssh": "echo kexalgorithms mlkem768x25519-sha256,curve25519-sha256"}
        fakes["wget"] = f'[ "$1" != --no-proxy ] || exit 1\n{fakes["wget"]}'  # as BusyBox does
        path = self.path("perl", "nc", **fakes)
        done = self.peek(path=path, wait=5, HOME=str(self.dir))
        self.check("GOOD", done, "3 of 3 tools on this computer passed the local check.", f"curl      ~/{path.split('/')[-1]}/curl\n")
        self.assertNotIn(str(self.dir), done.stdout, "a screenshot must not show the name of the user")

    def test_one_unknown_tool_is_not_good(self):
        fakes = self.tools(curl=(NEW, OLD), git=None)
        done = self.peek(path=self.path("perl", "nc", "xcode-select", **fakes), wait=5)
        self.check("STOP", done, "1 of 2 tools on this computer passed the local check. I could not check 1 more.")

    def test_tools_do_not_load_files_from_here(self):
        self.write("socket.py", f"open({str(self.dir / 'loaded')!r}, 'w')\nraise SystemExit(1)")
        python = f'exec {sys.executable} "$@"'
        self.check(
            "GOOD" if self.modern_python() else "BAD", self.peek(path=self.path("perl", "nc", "xcode-select", python3=python), wait=20)
        )
        self.assertFalse((self.dir / "loaded").exists())

    def modern_python(self):
        import ssl

        return ssl.OPENSSL_VERSION_INFO >= (3, 5)

    def test_ssh_that_fails(self):
        fakes = {"ssh": "echo kexalgorithms mlkem768x25519-sha256; exit 255"}
        self.check("STOP", self.peek(path=self.path("perl", "nc", **fakes)), "STOP  ssh")

    def test_no_tools(self):
        self.check("STOP", self.peek(path=self.path("perl", "nc")), "I could not check any tool")

    def test_it_stays_on_this_computer(self):
        """Every address that a tool gets is this computer."""
        names = [t for t in PEEK.read_text().split('tools="')[1].split('"')[0].split() if t != "ssh"]
        fakes = dict.fromkeys(names, f'echo "$0 $* ${{GOPROXY:-}} $NO_PROXY,$no_proxy" >>{self.dir}/asked')
        fakes["keytool"] = f'echo "java $* $NO_PROXY,$no_proxy" >>{self.dir}/asked; exit 1'  # it comes with every java
        self.peek(path=self.path("perl", "nc", "xcode-select", **fakes), wait=10)
        asked = (self.dir / "asked").read_text().splitlines()
        self.assertEqual(sorted(line.split()[0].split("/")[-1] for line in asked), sorted(names))
        for line in asked:
            self.assertRegex(line, r"127\.0\.0\.1:\d+.* 127\.0\.0\.1,127\.0\.0\.1$")
            self.assertNotRegex(line.replace("example.com/x@latest", ""), r"\w\.(com|org|io|net)\b")

    def test_a_proxy_in_the_settings_of_a_tool(self):
        inside = self.path(docker=self.DOCKER.replace("DIR", str(self.dir)), uname="echo Linux", env="exit 127")  # few have env
        kube = "clusters: [{name: c, cluster: {proxy-url: 'http://PROXY'}}]\ncontexts: [{name: c, context: {cluster: c}}]\n"
        seen = []
        with serve(lambda line: seen.append(line.recv(99))) as proxy:
            # A company often gives a user name or a list of exceptions too, and this computer is not in the list.
            self.write(".curlrc", f"proxy = http://{proxy}\nnoproxy = example.com\n")
            settings = {
                "HOME": str(self.dir),
                "CURL_HOME": str(self.dir),
                "GIT_CONFIG_GLOBAL": self.write("gitconfig", f"[http]\n\tproxy = http://employee@{proxy}\n"),
                "WGETRC": self.write("wgetrc", f"https_proxy = http://{proxy}\nno_proxy =\n"),
                "KUBECONFIG": self.write("kube", kube.replace("PROXY", proxy) + "current-context: c\n"),
            }
            here = self.peek(**settings, wait=10)
            image = self.peek("image", "has-tools", **settings, path=f"{inside}:{os.environ['PATH']}", wait=10)
        self.assertEqual(seen, [], "the proxy must not hear from us")
        for tool in filter(shutil.which, ("git", "curl", "wget", "kubectl")):
            for done in here, image:
                self.assertRegex(done.stdout, rf"(?m)^  (GOOD|BAD) +{tool}\b", done.stderr)

    # A stand-in for docker: it drops its own words, and runs the command here.
    DOCKER = r"""
case $1 in
  info) echo "Operating System: Test Linux";;
  image) [ "$2$3" != inspectnothing ] || exit 1
    case $* in *own-proxy) echo "HTTPS_PROXY=http://proxy:3128";;
      *empty-proxy) printf 'HTTPS_PROXY=\nhttps_proxy=\n';; *) echo JAVA_TOOL_OPTIONS=-Dfrom=image;; esac;;
  rm) echo "$3" >>DIR/removed;;
  context) [ ! -e "$HOME/remote" ] || cat "$HOME/remote";;
  pull) echo "no such image" >&2; exit 1;;
  run) shift; entry="echo the start script of the image"
    echo "${HTTPS_PROXY:-none}" >>DIR/docker-proxy; unset HTTPS_PROXY https_proxy JAVA_TOOL_OPTIONS
    while :; do case $1 in --rm|--init) shift;; --network) shift 2;; --name) echo "$2" >>DIR/names; shift 2;; -e) export "$2"; shift 2;;
      --entrypoint) entry=$2; shift 2;; *) break;; esac; done
    image=$1; shift; echo "$JAVA_TOOL_OPTIONS" >>DIR/java; echo "$https_proxy" >>DIR/container-proxy
    [ "$image" != bare ] || { echo "no sh in here" >&2; exit 127; }
    [ "$image" != liar ] || { echo "../../oops"; echo oops; exit; }
    exec $entry "$@";;
esac"""

    def test_image(self):
        docker = self.DOCKER.replace("DIR", str(self.dir))
        fakes = self.tools(curl=(NEW, OLD), git=(OLD,)) | {"ssh": "echo kexalgorithms mlkem768x25519-sha256"}
        path = self.path("perl", "nc", "true", docker=docker, uname="echo Linux", **fakes)
        done = self.peek("image", "has-tools", path=path, wait=5)
        self.check(
            "BAD",
            done,
            "GOOD  curl",
            "GOOD  ssh",
            "BAD   git",
            "STOP  docker",
            "1 of 4 tools in has-tools failed the local check.",
            "I could not check 1 more.",
            "not your app",
            "sh peek.sh fix has-tools",
        )
        with serve(picks(NEW)) as host:
            words = ("image", "has-tools", *self.client(), host, self.dir / "first")
            own = "http://127.0.0.1:9"
            done = self.peek(*words, path=path, wait=5, JAVA_TOOL_OPTIONS="-Dpassword=secret", HTTPS_PROXY=own)
            self.check("GOOD", done, "first message from has-tools", "127.0.0.1 chose to use the new lock")
            # With a remote Docker, the docker command itself uses a proxy. We must not catch that one.
            self.assertEqual((self.dir / "docker-proxy").read_text().split()[-1], own)
            self.assertRegex((self.dir / "container-proxy").read_text().split()[-1], r"^http://127\.0\.0\.1:\d{4,5}$")
        seen = (self.dir / "java").read_text()
        self.assertIn("-Dfrom=image -Dhttps.proxyHost=127.0.0.1", seen, "the settings of the image must stay")
        names, removed = ((self.dir / f).read_text().split() for f in ("names", "removed"))
        self.assertEqual((len(set(names)), set(names)), (len(names), set(removed)), "each container has its own name, and we remove it")
        self.assertNotIn("secret", seen, "variables of this computer must not go into an image")
        self.check("STOP", self.peek("image", "liar", path=path), "liar has none of the tools that I know.")
        # A proxy in the image, or one that docker adds, is one that we cannot follow.
        with serve(picks(NEW)) as host:
            words = (*self.client(), host, self.dir / "first")
            self.check("STOP", self.peek("image", "own-proxy", *words, path=path, wait=5), "your settings have a proxy")
            self.check("GOOD", self.peek("image", "empty-proxy", *words, path=path, wait=5))
            (self.dir / "config").mkdir()
            self.write("config/config.json", '{"proxies": {"default": {"httpsProxy": "http://proxy:3128"}}}')
            done = self.peek("image", "has-tools", *words, path=path, wait=5, DOCKER_CONFIG=str(self.dir / "config"))
            self.check("STOP", done, "your settings have a proxy")
        # Many images at the same time must not mix their answers.
        self.write("list", "".join(f"image {'has-tools' if n % 2 else 'liar'}\n" for n in range(6)))
        done = self.peek("list", "list", path=path, wait=5)
        self.check("BAD", done, "3 of 6 checks use an old lock.", "I could not check 3 of them.")
        self.assertEqual(done.stdout.count("  BAD   has-tools: old lock in git (I could not check all of its tools)\n"), 3, done.stdout)
        # Docker on another computer
        for place in "tcp://docker:2376", "ssh://me@build":
            self.check("STOP", self.peek("image", "has-tools", path=path, DOCKER_HOST=place), "on another computer", "docs/ci.md")
        self.write("remote", "tcp://build:2376\n")
        self.check("STOP", self.peek("image", "has-tools", path=path, HOME=str(self.dir)), "on another computer")
        self.check("BAD", self.peek("image", "has-tools", path=path, wait=5, DOCKER_HOST="tcp://127.0.0.1:2375"))
        self.assertEqual(list(self.dir.glob("**/oops*")), [])
        self.check("STOP", self.peek("image", "bare", path=path), "bare has no shell")
        plain = self.path("perl", "nc", docker=docker, uname="echo Linux")
        os.remove(f"{plain}/docker")
        only_docker = self.path(docker=f"PATH={self.path()} . {self.write('docker.sh', docker)}")
        self.check("STOP", self.peek("image", "x", path=f"{plain}:{only_docker}"), "x has none of the tools that I know.")
        self.check("STOP", self.peek("image", "nothing", path=path), "I cannot get the image nothing.", "no such image")
        self.check("STOP", self.peek("image", "x", path=self.path("perl", "nc")), "no docker and no podman")


class Action(Case):
    """The shell part of action.yml, with a stand-in for peek.sh."""

    def act(self, codes="0", **inputs):
        text = (ROOT / "action.yml").read_text().split("      run: |\n")[1]
        script = "\n".join(line[8:] for line in text.splitlines())
        fake = self.write(
            "peek.sh",
            'echo "$PEEK_REPORT" >seen; printf "<%s>" "$@" >>asked; echo >>asked; '
            'read -r code rest <codes; echo "$rest" >codes; exit "${code:-0}"',
        )
        self.write("codes", codes + "\n")
        self.write("asked", "")
        env = {"PATH": os.environ["PATH"], "PEEK": fake, "RUNNER_TEMP": str(self.dir), "GITHUB_STEP_SUMMARY": str(self.dir / "summary")}
        env |= dict.fromkeys(("RUN", "ALL", "IMAGE", "SERVER", "LIST"), "") | {k.upper(): v for k, v in inputs.items()}
        # GitHub runs it with "sh -e".
        done = subprocess.run(["sh", "-e", "-c", script], env=env, cwd=self.dir, capture_output=True, text=True, check=False)
        return done.returncode, (self.dir / "asked").read_text().splitlines()

    def test_inputs(self):
        run = "python -c \"print('$HOME *')\"; echo `x`"
        self.assertEqual(self.act(run=run), (0, [f"<run><sh><-c><{run}>"]))
        self.assertEqual(self.act(image="a b"), (0, ["<image><a b>"]))
        self.assertEqual(self.act(image="i", run=run), (0, [f"<image><i><sh><-c><{run}>"]))
        self.assertEqual(self.act(server=" a.com  b.com:8443 *\n"), (0, ["<server><a.com><b.com:8443><*>"]))
        self.assertEqual(self.act(all=run, list="my list.txt"), (0, [f"<all><sh><-c><{run}>", "<list><my list.txt>"]))
        self.assertEqual((self.dir / "summary").read_text().count("```"), 12, "each answer is on the summary page")

    def test_action_requires_a_command_for_the_destination(self):
        scratch = self.write("peek-answer", "keep")
        self.assertEqual(self.act(report=scratch, run="client")[0], 0)
        self.assertEqual((self.dir / "seen").read_text().strip(), scratch)
        self.assertEqual(Path(scratch).read_text(), "keep")
        self.assertEqual(self.act(expect="app", run="client"), (0, ["<expect><app><run><sh><-c><client>"]))
        self.assertEqual(self.act(expect="app", image="img"), (2, []))
        self.assertEqual(self.act(report="out", run="client", all="client"), (2, []))

    def test_the_worst_answer_wins(self):
        for codes, worst in {"0 0 0": 0, "1 0 0": 1, "0 1 2": 2, "2 1 0": 2}.items():
            code, asked = self.act(codes, server="a b c", image="i", list="l")
            self.assertEqual((code, len(asked)), (worst, 3))

    def test_the_pages_do_not_show_a_password(self):
        text = (ROOT / "action.yml").read_text().split("      run: |\n")[1]
        script = "\n".join(line[8:] for line in text.splitlines())
        with serve(picks(NEW)) as host:
            self.write("list", f"server postgres://me:Made-Up@{host}/app\n")
            env = {"PATH": os.environ["PATH"], "PEEK": str(PEEK), "RUNNER_TEMP": str(self.dir), "PEEK_WAIT": "1"}
            env |= dict.fromkeys(("RUN", "ALL", "IMAGE"), "") | {"LIST": "list", "GITHUB_STEP_SUMMARY": str(self.dir / "summary")}
            env["SERVER"] = f"https://me:Made-Up@{host} postgres://me:Made/Up@{host}/app https://me:Made-Up@{host}:x"
            done = subprocess.run(["sh", "-e", "-c", script], env=env, cwd=self.dir, capture_output=True, text=True, check=False)
            seen = done.stdout + done.stderr + (self.dir / "summary").read_text()
            self.assertEqual((done.returncode, seen.count("GOOD  ")), (2, 2), seen)
            self.assertNotRegex(seen, "Made|Up@")
            # A password with a space
            env["SERVER"] = f"postgres://me:one fake-secret.invalid three@{host}/app"
            done = subprocess.run(["sh", "-e", "-c", script], env=env, cwd=self.dir, capture_output=True, text=True, check=False)
        seen = done.stdout + done.stderr + (self.dir / "summary").read_text()
        self.assertEqual(done.returncode, 2)
        self.assertNotRegex(seen, "secret|three|one fake")

    def test_nothing_to_check(self):
        for inputs in {}, {"server": "   "}, {"server": "\n"}:
            self.assertEqual(self.act(**inputs), (2, []))


class Local(unittest.TestCase):
    def test_whole_cpu_set(self):
        for system, flag, error in (
            ("linux", "1", None),
            ("linux", "1", "read"),
            ("linux", "1", "write"),
            ("linux", "0", None),
            ("darwin", "1", None),
        ):
            with (
                self.subTest(system=system, flag=flag, error=error),
                patch.object(sys, "platform", system),
                patch.dict(os.environ, PEEK_TEST_ONE_CPU=flag),
                patch.object(os, "sched_getaffinity", create=True, return_value={2, 5}) as read,
                patch.object(os, "sched_setaffinity", create=True) as change,
                contextlib.redirect_stderr(io.StringIO()) as warning,
            ):
                if error:
                    (read if error == "read" else change).side_effect = OSError(22, "CPU unavailable")
                active = system == "linux" and flag == "1"
                expected = [call(0, {2})] if active and error != "read" else []
                with client_cpu():
                    self.assertEqual(read.call_count, int(active))
                    self.assertEqual(change.call_args_list, expected)
                if error is not None:
                    self.assertIn("Linux refused the change", warning.getvalue())
                else:
                    self.assertEqual(warning.getvalue(), "")
                if active and error is None:
                    expected.append(call(0, {2, 5}))
                self.assertEqual(change.call_args_list, expected)

    def test_whole_client_launches(self):
        case = Case()
        case.dir = ROOT
        for args, pinned in (
            (("all", "true"), True),
            (("expect", "localhost", "all", "true"), True),
            ((Path("all"), "true"), True),
            (("run", "all"), False),
            (("expect", "localhost", "run", "all"), False),
        ):
            with (
                self.subTest(args=args),
                patch.object(sys, "platform", "linux"),
                patch.dict(os.environ, PEEK_TEST_ONE_CPU="1"),
                patch.object(os, "sched_getaffinity", create=True, return_value={2, 5}),
                patch.object(os, "sched_setaffinity", create=True) as change,
                patch.object(subprocess, "run", side_effect=lambda *a, **kw: list(change.call_args_list)),
            ):
                self.assertEqual(case.peek(*args), [call(0, {2})] if pinned else [])
                self.assertEqual(change.call_args_list, [call(0, {2}), call(0, {2, 5})] if pinned else [])

    def test_whole_cpu_restore_failure(self):
        for failure in ("write", "read", "mismatch"):
            error = OSError(22, "CPU unavailable")
            with (
                self.subTest(failure=failure),
                patch.object(sys, "platform", "linux"),
                patch.dict(os.environ, PEEK_TEST_ONE_CPU="1"),
                patch.object(os, "sched_getaffinity", create=True, side_effect=[{2, 5}, error if failure == "read" else {2}]),
                patch.object(os, "sched_setaffinity", create=True, side_effect=[None, error if failure == "write" else None]) as change,
            ):
                with self.assertRaisesRegex(RuntimeError, "restore"), client_cpu():
                    self.assertEqual(change.call_args_list, [call(0, {2})])
                self.assertEqual(change.call_args_list, [call(0, {2}), call(0, {2, 5})])

    def test_python_is_new_enough(self):
        self.assertGreaterEqual(sys.version_info, (3, 10))
        self.assertTrue(hasattr(socket, "create_server"))


if __name__ == "__main__":
    unittest.main()
