"""Databases and mail servers: they want a few plain words before TLS. These small stand-ins speak like the real ones, or in a wrong way.

tests/databases.sh does the main cases again with real servers, in containers."""

import contextlib
import csv
import shutil
import socket
import struct
import time
import unittest

from tests.helpers import NEW, OLD, REFUSED, SHELLS, Case, picks, read_exactly, read_hello, reply, serve

APP = "This is about the server. Your app can still use an old lock, or no lock."
OPEN = "Anybody on the way can read it today, without a quantum computer."


def nothing(line):
    """Hang up."""


def wait(line):
    with contextlib.suppress(OSError):
        line.recv(1)


def postgres(then=wait, word=b"S"):
    def answer(line):
        assert read_exactly(line, 8) == struct.pack(">II", 8, 80877103)
        line.sendall(word)
        then(line)

    return answer


def greeting(can=0xFFFF, version=b"8.4.13"):
    """The first message of MySQL. Bit 0x0800 of "can" says that it has TLS."""
    body = b"\n" + version + b"\0" + struct.pack("<I", 7) + b"abcdefgh\0" + struct.pack("<HBHH", can, 45, 2, 0xC1FF)
    body += b"\x15" + bytes(10) + b"ijklmnopqrst\0" + b"caching_sha2_password\0"
    return len(body).to_bytes(3, "little") + b"\0" + body


def mysql(then=wait, hello=None, size=9999):
    hello = hello or greeting()

    def answer(line):
        for i in range(0, len(hello), size):
            line.sendall(hello[i : i + size])
            time.sleep(0.02 if size < 99 else 0)
        ask = read_exactly(line, 36)
        can, _, letters = struct.unpack("<IIB23x", ask[4:])
        assert ask[:4] == b"\x20\0\0\1" and can & 0x0A00 == 0x0A00 and letters
        then(line)

    return answer


def words(line, first, answers, then):
    """Say the first line, and then give the answer for each command. After an empty answer, TLS starts."""
    line.sendall(first)
    text = b""
    while True:
        text += read_exactly(line, 1)  # this ends when the other side hangs up
        if not text.endswith(b"\r\n"):
            continue
        said = next(answer for word, answer in answers.items() if word in text)
        text = b""
        if isinstance(said, tuple):
            line.sendall(said[0])
            return then(line)
        line.sendall(said)


def smtp(
    then=wait, first=b"220-mail.test\r\n220 ready\r\n", can=b"250-mail.test\r\n250-SIZE 100\r\n250 STARTTLS\r\n", yes=(b"220 go\r\n",)
):
    return lambda line: words(line, first, {b"EHLO ": can, b"STARTTLS": yes}, then)


def imap(then=wait, first=b"* OK ready\r\n", can=b"* CAPABILITY IMAP4rev1 STARTTLS\r\na OK done\r\n", yes=(b"b OK begin\r\n",)):
    return lambda line: words(line, first, {b"a CAPABILITY": can, b"b STARTTLS": yes}, then)


STARTS = {"postgres": postgres, "mysql": mysql, "smtp": smtp, "imap": imap}


@unittest.skipUnless(shutil.which("perl"), "needs Perl")
class Database(Case):
    def test_each_kind(self):
        repair = {
            "postgres": [
                "use PostgreSQL 18 or newer with OpenSSL 3.5.\n  Set this, and reload it:\n",
                "    ssl_groups = 'X25519MLKEM768:X25519:prime256v1'\n",
                "With an older OpenSSL, the server cannot start again with that line.\n",
            ],
            "mysql": ["use MySQL 26.7 or newer. MariaDB needs OpenSSL 3.5.\n"],
            "smtp": ["If it is yours: https://"],
            "imap": ["If it is yours: https://"],
        }
        for kind, start in STARTS.items():
            with self.subTest(kind), serve(start(picks(NEW, OLD))) as new, serve(start(picks(OLD, 0x17))) as old:
                self.check("GOOD", self.peek("server", f"{kind}://{new}/app"), f"{new} accepts the new lock, X25519MLKEM768.\n  {APP}\n")
                done = self.peek("server", f"{kind}://{old}/app")
                self.check(
                    "BAD", done, f"{old} accepts only old locks, such as X25519.\n", "Only its owner can change that.\n", *repair[kind]
                )
                self.assertLessEqual(max(map(len, done.stdout.splitlines())), 80)

    def test_the_addresses_that_apps_use(self):
        kinds = {
            "postgres": "postgres postgresql POSTGRES postgresql+asyncpg postgresql+psycopg2 postgres+x jdbc:postgresql",
            "mysql": "mysql mysql2 mariadb mysql+pymysql mariadb+mariadbconnector jdbc:mysql jdbc:mariadb",
        }
        for kind, forms in kinds.items():
            with serve(STARTS[kind](picks(NEW))) as host:
                for form in forms.split():
                    with self.subTest(form):
                        done = self.peek("server", f"{form}://me:p%40ss-secret@{host}/app?sslmode=require&password=secret")
                        self.check("GOOD", done, f"GOOD: {host} accepts the new lock")
                        self.assertNotIn("secret", done.stdout)

    def test_the_port_that_an_address_leaves_out(self):
        for kind, port in ("postgres", 5432), ("mysql", 3306), ("smtp", 587), ("imap", 143), ("smtps", 465), ("imaps", 993), ("https", 443):
            self.check("STOP", self.peek("server", f"{kind}://nothing.invalid"), f"I cannot connect to nothing.invalid on port {port}.")

    def test_mail_that_starts_with_tls(self):
        with serve(picks(NEW)) as host:
            for kind in "smtps", "imaps":
                self.check("GOOD", self.peek("server", f"{kind}://{host}"), "accepts the new lock", "This is about recordings.")

    def test_a_server_that_does_not_encrypt(self):
        refused = b"a OK done\r\nb BAD what\r\n"
        for kind, answer in (
            ("postgres", postgres(word=b"N")),
            ("postgres", postgres(nothing, word=b"N")),
            ("mysql", mysql(hello=greeting(0xF7FF))),
            ("mysql", mysql(hello=greeting(0xF7FF, b"5.5.5-10.6.28-MariaDB-ubu2204"))),
            ("smtp", smtp(can=b"250-mail.test\r\n250 SIZE 100\r\n")),
            ("smtp", smtp(can=b"250 mail.test and not STARTTLS\r\n")),
            ("imap", imap(can=b"* CAPABILITY IMAP4rev1\r\na OK done\r\n", yes=b"b BAD what\r\n")),
            ("imap", imap(can=b"a BAD what\r\n", yes=refused[11:])),
        ):
            with self.subTest(kind), serve(answer) as host:
                start = time.monotonic()
                self.check("BAD", self.peek("server", f"{kind}://{host}", wait=10), f"{host} does not encrypt.\n  {OPEN}\n")
                self.assertLess(time.monotonic() - start, 6, "the answer of the server is clear at once")

    def test_an_answer_that_is_not_clear(self):
        blocked = b"\xff\x69\x04Host '10.0.0.1' is blocked because of many connection errors"
        for kind, answer in (
            ("postgres", postgres(nothing)),
            ("postgres", postgres(nothing, word=b"E\0\0\0\x30SFATAL\0C53300\0Msorry, too many clients\0\0")),
            ("postgres", postgres(nothing, word=b"")),
            ("postgres", postgres(word=b"SN")),  # an old server repeats itself, or somebody on the way adds a word
            ("postgres", postgres(word=b"S" + REFUSED)),
            ("mysql", lambda line: line.sendall(len(blocked).to_bytes(3, "little") + b"\0" + blocked)),
            ("mysql", lambda line: line.sendall(b"\xff\xff\xff\0\n" + b"8" * 70000)),
            ("mysql", mysql(nothing, greeting()[:30])),
            ("mysql", mysql(nothing)),
            ("smtp", smtp(yes=b"454 not now\r\n")),
            ("smtp", smtp(picks(NEW), yes=(b"454 not now\r\n",))),
            ("smtp", smtp(first=b"554 go away\r\n")),
            ("smtp", smtp(can=b"502 what\r\n")),
            ("smtp", smtp(can=b"250-mail.test\r\n421 not now\r\n")),  # half a list, and then a problem
            ("smtp", smtp(yes=(b"220 go\r\n250 more\r\n",))),
            ("smtp", lambda line: line.sendall(b"220-" + b"x" * 70000)),
            ("imap", imap(yes=b"b NO not now\r\n")),
            # The server has a problem for a moment. Its list of what it can do can also come in the greeting
            ("imap", imap(first=b"* OK [CAPABILITY IMAP4rev1 STARTTLS] ready\r\n", can=b"a NO later\r\n", yes=b"b NO later\r\n")),
            ("imap", imap(first=b"* OK [CAPABILITY IMAP4rev1 STARTTLS] ready\r\n", can=b"a BAD x\r\n", yes=b"b BAD x\r\n")),
            ("imap", imap(can=b"a NO [UNAVAILABLE] later\r\n", yes=b"b NO [UNAVAILABLE] later\r\n")),
            ("imap", imap(first=b"* BYE too busy\r\n")),
            ("imap", imap(first=b"* PREAUTH welcome\r\n")),
            ("imap", imap(yes=(b"b OK begin\r\n* OK more\r\n",))),
        ):
            with self.subTest(kind=kind), serve(answer) as host:
                self.check("STOP", self.peek("server", f"{kind}://{host}", wait=1), f"{host} did not answer like a ", " with encryption.")
        # The right words to the wrong kind of server. The one that waits must not get a GOOD from a later message.
        for kind in STARTS:
            for other in "postgres", "mysql", "smtp", "imap":
                if other != kind:
                    with self.subTest(kind=kind, other=other), serve(STARTS[other](picks(NEW))) as host:
                        self.check("STOP", self.peek("server", f"{kind}://{host}", wait=1))
        with serve(picks(NEW)) as host:
            self.check("STOP", self.peek("server", f"postgres://{host}", wait=1), "Is that the right kind of server, and the right port?")

    def test_a_greeting_in_pieces(self):
        for size in 1, 7:
            with serve(mysql(picks(NEW), size=size)) as host:
                self.check("GOOD", self.peek("server", f"mysql://{host}", wait=5), "accepts the new lock")

    def test_a_lock_that_we_did_not_offer(self):
        with serve(postgres(lambda line: (read_hello(line), line.sendall(reply(0x11F0)), wait(line)))) as host:
            self.check("STOP", self.peek("server", f"postgres://{host}", wait=1))

    @unittest.skipUnless(socket.has_ipv6, "needs IPv6")
    def test_two_addresses(self):
        def tls_1_2(line):
            read_hello(line)
            line.sendall(reply(None))

        for four, six, word, text in (
            (postgres(tls_1_2), postgres(word=b"N"), "BAD", "does not encrypt over IPv6."),
            (postgres(word=b"N"), postgres(tls_1_2), "BAD", "does not encrypt over IPv4."),
            (postgres(picks(NEW)), postgres(word=b"N"), "BAD", "does not encrypt over IPv6."),
            (postgres(word=b"N"), postgres(picks(NEW)), "BAD", "does not encrypt over IPv4."),
            (postgres(picks(NEW)), postgres(picks(OLD)), "BAD", "accepts only old locks over IPv6, such as X25519."),
            # No encryption is the worst answer, also next to an old lock or a server that hangs up
            (postgres(word=b"N"), postgres(picks(OLD)), "BAD", "does not encrypt over IPv4."),
            (postgres(picks(OLD)), postgres(word=b"N"), "BAD", "does not encrypt over IPv6."),
            (postgres(word=b"N"), postgres(nothing), "BAD", "does not encrypt over IPv4."),
            (postgres(nothing), postgres(word=b"N"), "BAD", "does not encrypt over IPv6."),
        ):
            with self.subTest(text), serve(four) as host:
                port = int(host.split(":")[1])
                try:
                    with serve(six, port, socket.AF_INET6):
                        self.check(word, self.peek("server", f"postgres://localhost:{port}/app"), text)
                except OSError:
                    self.skipTest("this computer has no ::1")

    def test_a_name_with_many_addresses(self):
        """Each address can lead to another server. An app can use any of them, so the worst answer counts."""
        names = "addresses_of() { [ $1 = db.test ] && printf '%s\\n' 127.0.0.1 127.0.0.3 127.0.0.2; }; "
        for one, two, text in (
            (picks(NEW), None, "BAD: db.test:{port} does not encrypt at 127.0.0.2."),
            (picks(NEW), picks(OLD), "BAD: db.test:{port} accepts only old locks at 127.0.0.2, such as X25519."),
            (picks(OLD), picks(NEW), "BAD: db.test:{port} accepts only old locks at 127.0.0.1, such as X25519."),
            (picks(NEW), nothing, "STOP: db.test:{port} did not answer like a PostgreSQL server with encryption."),
            # Nobody is at 127.0.0.3. That does not matter, as long as another one is there
            (picks(NEW), picks(NEW), "GOOD: db.test:{port} accepts the new lock, X25519MLKEM768."),
        ):
            with self.subTest(text), serve(postgres(one)) as host:
                port = int(host.split(":")[1])
                try:
                    with serve(postgres(two) if two else postgres(word=b"N"), port, host="127.0.0.2"):
                        seen = self.inside(names + 'export PEEK_WAIT=2; main server "$1"', f"postgres://db.test:{port}/app")
                        self.assertIn(text.format(port=port) + "\n", seen)
                except OSError:
                    self.skipTest("this computer has only one address for itself, as a Mac does")

    def test_the_worst_of_two_addresses(self):
        """A Mac has only one address for itself, so the test before this one needs Linux. This one does not."""
        steps = "addresses_of() { echo 127.0.0.1 127.0.0.2; }; talk() { case $1 in *.%s) echo %s;; *) echo 11ec;; esac; }; main server %s"
        for place in 1, 2:
            for answer, host, text in (
                ("open", "postgres://db.test/app", "BAD: db.test:5432 does not encrypt at 127.0.0.{}."),
                ("001d", "db.test", "BAD: db.test accepts only old locks at 127.0.0.{}, such as X25519."),
            ):
                with self.subTest(text, place=place):
                    self.assertIn(text.format(place) + "\n", self.inside(steps % (place, answer, host)))

    def test_a_name_with_too_many_addresses(self):
        """The script looks at 16 of them, so a server of somebody else cannot make it ask hundreds."""
        many = (
            "addresses_of() { i=0; while [ $i -lt 20 ]; do i=$((i + 1)); echo 10.0.0.$i; done; }; talk() { echo $1 >>asked; echo 11ec; }; "
        )
        self.assertIn("GOOD: db.test", self.inside(many + "main server db.test"))
        asked = (self.dir / "asked").read_text().split()
        self.assertEqual((len(asked), len(set(asked))), (16, 16))
        (self.dir / "asked").unlink()
        self.inside(many + "tmp=$PWD/tmp has_perl=yes addresses=''; : | ask db.test 443 11ec")
        self.assertEqual(len((self.dir / "asked").read_text().split()), 16)

    def test_one_answer_that_we_cannot_use(self):
        """One address accepts the new lock. For the other one, the answer is not from our list, or it got lost. That is not a GOOD."""
        good = "addresses_of() { echo 127.0.0.1 127.0.0.2; }; talk() { case $1 in *.%s) %s;; *) echo 11ec;; esac; }; main server db.test"
        for place in 1, 2:
            self.assertIn("GOOD: db.test accepts the new lock", self.inside(good % (place, "echo 11eb")))
            for answer in "echo 11f0", "echo 6399", f'mkdir "$d/heard.{place}"':
                with self.subTest(answer, place=place):
                    self.assertIn("STOP: db.test did not answer like a TLS server.", self.inside(good % (place, answer)))

    def test_a_server_that_says_it_late(self):
        """It hangs up two times, and only then it says that it does not encrypt."""
        seen = []

        def answer(line):
            seen.append(line)
            postgres(nothing, b"S" if len(seen) < 3 else b"N")(line)

        with serve(answer) as host:
            self.check("BAD", self.peek("server", f"postgres://{host}/app"), f"{host} does not encrypt.\n  {OPEN}\n")

    def test_an_awk_that_breaks(self):
        """Without the settings of the address, the script must not say GOOD."""
        with serve(postgres(picks(NEW))) as host:
            for end in "exit 2", "echo fine; exit 2", "exit 0":
                broken = f'case $* in *"function clear"*) {end};; esac; exec {shutil.which("awk")} "$@"'
                with self.subTest(end):
                    done = self.peek("server", f"postgres://{host}/app?sslmode=disable", path=self.path("perl", awk=broken))
                    self.check("STOP", done, "I cannot read the settings of that address.")

    def test_the_addresses_of_a_name(self):
        for name, wanted in (("127.0.0.1", ["127.0.0.1"]), ("::1", ["::1"]), ("nothing.invalid", [])):
            self.assertEqual(self.inside('wait=5; addresses_of "$1" 443', name).split(), wanted)
        # A computer can have ::1 and no other IPv6, as many containers do
        names = {entry[4][0] for entry in socket.getaddrinfo("localhost", 443, type=socket.SOCK_STREAM)}
        self.assertEqual(set(self.inside("wait=5; addresses_of localhost 443").split()), names)
        both = self.inside("wait=5; addresses_of localhost 443").split()
        self.assertIn("127.0.0.1", both)
        self.assertIn(both, (["127.0.0.1"], ["::1", "127.0.0.1"]))

    def test_an_address_that_is_not_the_whole_truth(self):
        with serve(postgres(picks(NEW))) as host, serve(mysql(picks(NEW))) as other:
            # The app goes to another server than the one in the first part.
            for end in "host=b.invalid", "sslmode=require&HOST=b.invalid", "hostaddr=10.0.0.1", "port=5433", "service=x":
                self.check("STOP", self.peek("server", f"postgres://{host}/app?{end}"), "has a second server in its settings.")
            for end in (
                "unix_socket=/tmp/x",
                "socket=/tmp/x",
                "a=b&socketPath=/tmp/x",
                "localSocket=/tmp/x",
                "localSocketAddress=x",
                "pipe=x",
            ):
                self.check("STOP", self.peek("server", f"mysql+pymysql://{other}/app?{end}"), "second server")
            for kind in "mysql+ssh", "postgresql+ssh", "mysql+srv", "postgres+unix":
                self.check("STOP", self.peek("server", f"{kind}://{host}/app"), "does not lead straight to the server")
            # The address itself says that the app does not encrypt. A GOOD for the server would hide that.
            for address in (
                f"postgres://{host}/app?sslmode=disable",
                f"postgres://{host}/app?x=1&sslMode=DISABLE",
                f"postgres://{host}/app?ssl%6Dode=dis%61ble",
                f"postgresql+asyncpg://{host}/app?ssl=disable",
                f"jdbc:postgresql://{host}/app?sslmode=disable&ssl=false",
                f"mysql://{other}/app?ssl-mode=DISABLED",
                f"jdbc:mysql://{other}/app?useSSL=false",
                f"mysql://{other}/app?tls=false",
                f"mysql+mysqlconnector://{other}/app?ssl_disabled=True",
                f"postgres://{host}/app?gssencmode=disable&sslmode=disable",
                f"mysql://{other}/app?ssl=off",
                f"mysql://{other}/app?tls=off",
                f"postgres://{host}/app?sslmode=none",
                "smtp://mail.invalid:25?auto_tls=false",
                *(f"smtp://mail.invalid/?ignoreTLS={yes}" for yes in ("true", "1", "t", "y", "yes", "ON")),
                *(f"smtp://mail.invalid?starttls={no}" for no in ("false", "0", "f", "n", "no", "OFF", "none", "disable")),
            ):
                with self.subTest(address):
                    self.check("BAD", self.peek("server", address), "switches encryption off", OPEN)
            # "allow" is not "prefer": the app encrypts only if the server refuses to go on without it
            for end in "sslmode=allow", "ssl_mode=ALLOW", "ssl=allow", "a=b&sslmode=allow":
                with self.subTest(end):
                    self.check("STOP", self.peek("server", f"postgresql+asyncpg://{host}/app?{end}"), "first tries without encryption.")
            # In Java, ssl=false is the same as "prefer". Node.js sees a word that is not empty, so it encrypts.
            for kind, end in ("jdbc:postgresql", "ssl=false"), ("postgres", "ssl=false"), ("postgres", "a=b&ssl=no"):
                with self.subTest(kind=kind, end=end):
                    self.check("STOP", self.peek("server", f"{kind}://{host}/app?{end}"), "apps read in different ways.")
            for end in "gssencmode=require", "sslmode=disable&gssencmode=require":
                with self.subTest(end):
                    self.check("STOP", self.peek("server", f"postgres://{host}/app?{end}"), "an app encrypts with Kerberos")
            self.check("GOOD", self.peek("server", f"postgres://{host}/app?sslmode=prefer"), "accepts the new lock")
            # One app uses the first setting of these, and another one uses the last.
            for end in (
                "sslmode=disable&sslmode=require",
                "sslmode=require&a=b&sslmode=disable",
                "sslmode=require&ssl=false",
                "ssl=no-verify&sslmode=disable",
                "useSSL=false&requireSSL=true",
                "ignoreTLS=true&requireTLS=true",
                "ssl_disabled=true&ssl=true",
                "gssencmode=prefer&sslmode=disable",
            ):
                with self.subTest(end):
                    self.check("STOP", self.peek("server", f"postgres://{host}/app?{end}"), "one of them switches it off.")
            for end in "sslmode=disable&sslmode=disable", "ssl=off&sslmode=disable&requiressl=0":
                with self.subTest(end):
                    self.check("BAD", self.peek("server", f"postgres://{host}/app?{end}"), "switches encryption off")
            # For most apps, the settings end at the "#". For PostgreSQL, the password goes on, and then more settings come.
            for end in "password=my#one&sslmode=disable", "sslmode=require#&host=b.invalid", "sslmode=disable#x":
                with self.subTest(end):
                    self.check("STOP", self.peek("server", f"postgres://{host}/app?{end}"), 'in two ways, because it has a "#".')
            self.check("GOOD", self.peek("server", f"postgres://{host}/app?sslmode=require&password=my#one"), "accepts the new lock")
            # These apps do encrypt. Another setting ends with "mode=disable", or only the check of the certificate is off.
            for address in (
                f"postgres://{host}/app?sslmode=require&gssencmode=disable",
                f"postgres://{host}/app?gssencmode=disable",
                f"postgres://{host}/app?ssl=no-verify",
                f"mysql://{other}/app?ssl=on&socketTimeout=30",
                f"mysql://{other}/app?tls=skip-verify",
                f"mysql://{other}/app?tls=new-ca",  # in Go, an app can have its own word here
                f"postgres://{host}/app?ssl=verify-full&password=x%26sslmode%3Ddisable",
            ):
                with self.subTest(address):
                    self.check("GOOD", self.peek("server", address), "accepts the new lock", APP)
            # One part of this address is a password, or a path. We do not guess, and we do not ask for the address of a password.
            for address in (
                f"postgres://me:12/34@{host}/app",
                f"postgres://me/x@{host}/app",
                f"postgres://me:12?3@{host}/app",
                f"postgres://me:p@Hunter2/x@{host}/app",
                f"postgres://me:p@{host}/x@{other}/app",
                f"postgres://me:p@Hunter2?x@{host}/app",
                f"postgres://me:p@Hunter2#x@{host}/app",
                f"https://me:p@Hunter2/x@{host}/",
                f"me:p@Hunter2/x@tcp({host})/app",
                f"postgres:me:Hunter2@{host}/app",
                f"mysql:Hunter2@{host}",
                f"mariadb:Hunter2@{host}",
            ):
                with self.subTest(address):
                    done = self.peek("server", address)
                    self.check("STOP", done, "I can read that address in two ways.")
                    self.assertNotIn("Hunter2", done.stdout)
            self.check("GOOD", self.peek("server", f"postgres://me:p%40Hunter2%2Fx@{host}/app"), "accepts the new lock")
            self.check("STOP", self.peek("server", "mysql:1", wait=1), "I cannot connect to mysql on port 1.")  # a name and a port
            for address in "postgres:///app?user=x", "postgres://a.invalid,b.invalid/app", "postgres://%2Ftmp/app", "jdbc:postgresql:app":
                self.check("STOP", self.peek("server", address, wait=1))
            # A list can accept a BAD, so a word that is not an address must not get one
            done = self.peek("server", "postgres://db.invalid:notaport/app?sslmode=disable")
            self.check("STOP", done, '"postgres://db.invalid:..." is not a server address')
            for port in "0", "65536", "9" * 30:
                done = self.peek("server", f"postgres://db.invalid:{port}/app?sslmode=disable")
                self.check("STOP", done, f'"postgres://db.invalid:{port}" is not a server address')
            self.check("BAD", self.peek("server", "postgres://db.invalid:65535/app?sslmode=disable"), "switches encryption off")
            for kind in "mongodb", "rediss", "amqps", "ldaps", "jdbc:sqlserver", "jdbc:mysql:loadbalance", "":
                self.check(
                    "STOP", self.peek("server", f"{kind}://{host}/app"), "I do not know that kind of server.", "I can check https, postgres"
                )

    def test_a_list(self):
        with serve(postgres(picks(NEW))) as new, serve(postgres(word=b"N")) as none, serve(picks(NEW)) as web:
            self.write(
                "list", f"server postgres://me:secret@{none}/app\nserver {web}\nserver postgres://me:secret@{new}/app?sslmode=disable\n"
            )
            done = self.peek("csv", "list")
            self.assertIn("BAD: 2 of 3 checks use an old lock or no lock.\n  Anybody on the way can read a connection without", done.stderr)
            self.assertNotIn("secret", done.stdout + done.stderr)
            rows = [row[1:5] for row in csv.reader(done.stdout.splitlines()[1:], strict=True)]
            self.assertEqual(
                rows,
                [
                    ["server", f"postgres://{none}", "BAD", "none"],
                    ["server", web, "GOOD", "X25519MLKEM768"],
                    ["server", f"postgres://{new}", "BAD", "none"],
                ],
            )
            # The answer to "sslmode=disable" does not say which server it is. The line must.
            self.assertIn(f"  BAD   postgres://{new}: ", done.stderr)
            self.assertEqual(done.stderr.count(none), 1)  # and here the answer itself says it
            # The name of a server can also be a word of the answer.
            done = self.peek(
                "server", "postgres://app/x?sslmode=disable", "postgres://it/x?sslmode=disable", "http://plain", "mongodb://server"
            )
            for name in "postgres://app", "postgres://it", "http://plain", "mongodb://server":
                self.assertIn(f"  {name}: ", done.stdout)
            # In a list too, a GOOD for a database is only about the server.
            done = self.peek("server", web, f"postgres://{new}/app")
            self.check("GOOD", done, "all 2 servers use the new lock.", "Your app can still use an old lock, or no lock.")
            self.assertNotIn("Your app", self.peek("server", web, web).stdout)

    def test_a_password_in_a_line_that_is_not_right(self):
        """A person can forget the first word, or a password can have a space. The answer and the table must not repeat the password."""
        digest = f"no.invalid/x:1@sha256:{'0' * 64}"
        lines = (
            ("me:Hunter2@db.invalid until 2099-01-01", "db.invalid", "until"),
            ("me:Hunter2@db.invalid", "db.invalid", ""),
            ("postgres://me:my Hunter2@db.invalid/app", "postgres://me:...", "..."),
            ("postgres://me:777 888@db.invalid/app", "postgres://me:...", "..."),
            ("postgres://me:777 Hunter2 888@db.invalid/app", "postgres://me:...", "..."),
            ("postgres://me:777 Hunter2:888 x@db.invalid/app", "postgres://me:...", "..."),
            ("postgres://db.invalid/app?password=my Hunter2", "postgres://db.invalid", "..."),
            ("password='my Hunter2' host=db.invalid", "...", "..."),
            ("me:Hunter2@777 888@db.invalid", "me:...", "..."),
            ("server postgres://me:777 888@db.invalid/app", "server", "postgres://me:..."),
            ("server postgres://Hunter2 888@db.invalid/app", "server", "postgres://..."),
            ("server me:777 Hunter2 888@db.invalid", "server", "me:..."),
            ("server Hunter2 888@db.invalid", "server", "..."),
            ("ssh me:777 888@db.invalid", "ssh", "me:..."),
            ("ssh me:Hunter2@db.invalid", "ssh", "db.invalid"),
            ("image me:777 888@db.invalid/x", "image", "me:..."),
            ("image https://me:Hunter2@db.invalid/x", "image", "https://db.invalid"),
            ("image me:Hunter2@db.invalid/x", "image", "db.invalid"),
            ("image me:Hunter2@db.invalid/x until 2099-01-01", "image", "db.invalid"),
            (f"image {digest}", "image", digest),
            (f"image {digest} until 2099-01-01", "image", digest),
            (f"image https://me:Hunter2@{digest}", "image", "https://..."),
            (f"image me:Hunter2@{digest}", "image", "..."),
            # The name of a server can begin like a digest
            ("image me:Hunter2@sha256.db.invalid:5000/x", "image", "sha256.db.invalid:5000"),
            ("image me:Hunter2@sha256:5000", "image", "sha256:5000"),
            (f"image me:Hunter2@sha256:5000/{'x' * 59}", "image", "sha256:5000"),  # as long as a digest
            ("image https://db.invalid/x?token=Hunter2", "image", "https://db.invalid"),
            ("password=Hunter2 host=db.invalid", "...", "..."),
            # A password can also have "://", or a "/" before a ":"
            ("server me:Hunter2://x@db.invalid", "server", "...://db.invalid"),
            ("server me:Hunter2://x 888@db.invalid", "server", "...://..."),
            ("server https://Hunter2/x:y 888@db.invalid", "server", "https://..."),
            ("server jdbc:postgresql://me:Hunter2@db.invalid/app until x", "server", "jdbc:postgresql://db.invalid"),
            ("server me%3AHunter2@db.invalid", "server", "db.invalid"),
            ("server postgres://me:p@Hunter2/x@db.invalid/app", "server", "postgres://..."),
            ("host me:Hunter2@db.invalid", "host", "db.invalid"),
            # A link to a page can have a secret too
            ("server db.invalid/reset/Hunter2", "server", "db.invalid"),
            ("db.invalid/reset/Hunter2", "db.invalid", ""),
            ("server postgres://Hunter2/x@db.invalid/app", "server", "postgres://..."),
            ("image db.invalid/x?token=Hunter2", "image", "db.invalid"),
        )
        for line, kind, name in lines:
            with self.subTest(line):
                self.write("list", f"ssh no.invalid\n{line}\n")
                done = self.peek("csv", "list", wait=1)
                self.assertEqual(done.returncode, 2, done.stderr)
                for secret in "Hunter2", "777", "888":
                    self.assertNotIn(secret, done.stdout + done.stderr)
                rows = [row[1:4] for row in csv.reader(done.stdout.splitlines()[1:], strict=True)]
                self.assertEqual(rows, [["ssh", "no.invalid", "STOP"], [kind, name, "STOP"]])
        self.assertNotIn("is not the name of an image", self.peek("image", digest).stdout)
        # Not an image, but an address of one with a password
        self.write(
            "Dockerfile",
            "FROM https://me:Hunter2@a.invalid/x\nCOPY --from=me:Hunter2@a.invalid/x /a /b\nFROM --platform=$X me:Hunter2@a.invalid\n",
        )
        for what in "https://me:Hunter2@a.invalid/x", "me:Hunter2@a.invalid/x", "Hunter2@a.invalid/x", "Dockerfile":
            done = self.peek("fix", what)
            self.check("STOP", done, 'a.invalid" is not the name of an image.')
            self.assertNotIn("Hunter", done.stdout)
        # ssh can refuse the words, or this computer does not have it
        done = self.peek("ssh", "-p", "22", "me:Hunter2@db.invalid", path=self.path("perl", "nc"))
        self.check("STOP", done, "ssh does not understand: ssh -p 22 me:...@db.invalid\n")
        words = "-o", "ProxyCommand=sshpass -p Hunter2 ssh -W %h:%p jump@x", "-oX=Hunter2", "-o", "X Hunter2", "me:my Hunter2@db.invalid"
        done = self.peek("ssh", *words, path=self.path("perl", "nc"))
        self.check("STOP", done, "ssh does not understand: ssh -o ProxyCommand... -oX... -o X... me...\n")

    def test_a_password_in_the_words_of_another_program(self):
        lines = (
            ("cannot open https://Hunter2@a.invalid/x", "cannot open https://...@a.invalid/..."),
            ("cannot open https://me:Hunter2@a.invalid/x now", "cannot open https://...@a.invalid/... now"),
            # Here, nobody can tell where the password ends
            ("cannot open https://my/Hunter2@a.invalid/x", "cannot open https://..."),
            ("cannot open https://me:12/Hunter2@a.invalid/x", "cannot open https://..."),
            ("cannot open https://me:my Hunter2@a.invalid/x now", "cannot open https://..."),
            ("cannot open https://me:12 Hunter2@a.invalid/x now", "cannot open https://..."),
            ("cannot open https://a.invalid/app?password=my@Hunter2", "cannot open https://..."),
            ("cannot open https://me:my@Hunter2@a.invalid/x", "cannot open https://..."),
            ("https://a.invalid/x and me:Hunter2@tcp(b.invalid)/x", "https://..."),
            ("404 for https://a.invalid/@scope/name", "404 for https://..."),
            ("cannot open https://a.invalid/app?token=Hunter2 now", "cannot open https://a.invalid/..."),
            ("cannot open postgres://a.invalid/app?password=my Hunter2", "cannot open postgres://a.invalid/..."),
            ("cannot open https://me:my Hunter2", "cannot open https://..."),
            # The "@" is in a part of the line that the script does not read
            (f"cannot open https://{'Hunter2.' * 300}@a.invalid/x", "cannot open https://..."),
            (f"cannot open me:{'Hunter2.' * 300}@tcp(a.invalid)/x", "cannot open ...@"),
            ("cannot open https://a.invalid?token=Hunter2", "cannot open https://a.invalid/..."),
            ("cannot open https://a.invalid#Hunter2", "cannot open https://a.invalid/..."),
            ("cannot open https://a.invalid/services/Hunter2: 404", "cannot open https://a.invalid/... 404"),
            ("cannot open https://me:Hunter2", "cannot open https://..."),
            ('{"url": "https:\\/\\/a.invalid\\/app?auth=Hunter2"}', '{"url": "https://a.invalid/...'),
            ("GET /app?auth=Hunter2", "GET /app?auth=..."),
            ("GET /app?sig=Hunter2", "GET /app?sig=..."),
            ("GET /app?a=b&p%61ssword=Hunter2", "GET /app?a=b&p%61ssword=..."),
            ("dial me:my Hunter2@tcp(a.invalid)/x: refused", "dial ...@tcp(a.invalid)/x: refused"),
            ("dial me:Hunter2://x@tcp(a.invalid)/x: refused", "dial me:..."),
            ("cannot open jdbc:mysql://me:Hunter2@a.invalid/x", "cannot open jdbc:mysql://...@a.invalid/..."),
            ('{"url":"https://me:Hunter2@a.invalid/x"}', '{"url":"https://...@a.invalid/...'),
            ("postgres://a.invalid/x?user=me&password=Hunter2&a=b", "postgres://a.invalid/..."),
            ("host=a.invalid PASSWORD=Hunter2 user=me", "host=a.invalid PASSWORD=..."),
            ('login with password="my Hunter2" failed', "login with password=..."),
            ('{"a": 1, "db_password": "Hunter2"}', '{"a": 1, "db_password":...'),
            ("this token is old: Hunter2", "this token..."),
            ("bad CLIENT_SECRET=Hunter2", "bad CLIENT_SECRET=..."),
            ("Set-Cookie: a=Hunter2", "Set-Cookie:..."),
            ("Authorization: Bearer Hunter2", "Authorization:..."),
            ("bad password=one:two@Hunter2", "bad password=..."),
            ("bad settings: 'DB_PASSWORD_1':'one:two@Hunter2'", "bad settings: 'DB_PASSWORD..."),
            ("fetch --user=me:Hunter2: login failed", "fetch --user=..."),
            ("Cookie:user=me@a.invalid; session=Hunter2", "Cookie:..."),
            ("fetch -H 'Set-Cookie:user=me@a.invalid; session=Hunter2'", "fetch -H 'Set-Cookie:..."),
            ("fetch -H Proxy-Authorization:me@a.invalid,Hunter2 https://a.invalid", "fetch -H Proxy-Authorization:..."),
            ("sent Bearer Hunter2", "sent Bearer ..."),
            ("Incorrect API key provided: Hunter2", "Incorrect API key..."),
            ("bad words: --token Hunter2", "bad words: --token..."),
            ("bad words: --token\tHunter2", "bad words: --token..."),
            ("bad words: --token Hunter", "bad words: --token ..."),
            ("--password Hunter2: rejected", "--password..."),
            ("password 'Hunter' is wrong", "password..."),
            ("I do not know the token ghp_Hunter2", "I do not know the token..."),
            ("fetch -u me:Hunter", "fetch -u ..."),
            ("fetch -u me:Hunter -H X-API-Key:Hunter2", "fetch -u ..."),
            ("bad Key: Hunter2", "bad Key:..."),
            ('{"auth":"Hunter2"}', '{"auth":...'),
            ("x" * 170 + " https://me:Hunter2-and-many-more-letters@a.invalid", "x" * 170 + " https://...@a.invalid"),
            ("y" * 201, "y" * 200),
            # These do not have a secret, and they help
            ("cannot open https://a.invalid:8443: refused", "cannot open https://a.invalid:8443: refused"),
            ('password authentication failed for user "me"', 'password authentication failed for user "me"'),
            ("git@a.invalid: Permission denied (publickey).", "git@a.invalid: Permission denied (publickey)."),
        )
        self.write("said", "".join(f"{said}\n" for said, _ in lines))
        seen = self.inside("""while IFS= read -r line; do printf '%s\\n' "$line" | first_line; done <said""").splitlines()
        for (said, shown), line in zip(lines, seen, strict=True):
            with self.subTest(said):
                self.assertEqual(line, shown)
        # The whole script shows the same
        for said, shown in lines[::9]:
            with self.subTest(said, whole=True):
                self.write("said", said + "\n")
                done = self.peek("run", "sh", "-c", "cat said >&2; exit 3")
                self.check("STOP", done, f"  {shown}\n")
                self.assertNotIn("Hunter", done.stdout)
        # The words of ssh go the same way, and a password can have a space
        done = self.peek("ssh", "me:my Hunter2@db.invalid", path=self.path("perl", "nc", ssh="echo bad host https://x:Hunter2@y; exit 255"))
        self.check("STOP", done, "ssh does not understand: ssh me...\n")
        self.assertNotIn("Hunter", done.stdout)

    def test_a_password_that_the_shell_cut(self):
        """The Action gets its servers in one text, and a password with a space looks like more servers there."""
        with serve(picks(NEW)) as host:
            for words in (
                ["postgres://me:one", host, "three@db.invalid/app"],
                ["postgres://me:777", "888@db.invalid"],
                ["me:one", host, "three@db.invalid"],
                [host, "888@db.invalid"],
                ["postgres://me:one", "two-\u00e9", "three@db.invalid/app"],
            ):
                with self.subTest(words):
                    done = self.peek("server", *words, wait=1)
                    self.check("STOP", done, 'one of these words has an "@"', "write %20")
                    for word in words:
                        self.assertNotIn(word, done.stdout)
            self.check("GOOD", self.peek("server", host, f"https://me:secret@{host}"), "all 2 servers use the new lock.")
            # PostgreSQL also has a form with words
            done = self.peek("server", "host=db.invalid", "user=me", "password='one", "two.invalid", "three'", wait=1)
            self.check("STOP", done, 'one of these words has an "="')
            self.assertNotRegex(done.stdout, "one'|two|three")
            self.check("GOOD", self.peek("server", host, f"{host}/app?a=b"), "all 2 servers use the new lock.")
            # A password in the settings can have a space too, and then the next word does not need an "@"
            for end in "password=one", "%70assword=one", "auth=Bearer", "a=b", "one", "sslmode=require&pwd=one", "sslmode=one1", "=one":
                with self.subTest(end):
                    done = self.peek("server", f"postgres://{host}/app?{end}", "two.invalid", wait=1)
                    self.check("STOP", done, "one of these words can have a password", "write %20")
                    self.assertNotIn("two.invalid", done.stdout)
            # The same word can be there two times
            words = f"https://{host}/app?password=one", "two.invalid", f"https://{host}/app?password=one"
            self.check("STOP", self.peek("server", *words, wait=1), "one of these words can have a password")
            for end in "sslmode=verify-full", "ssl-mode=VERIFY_CA", "sslMode=REQUIRED":
                with self.subTest(end):
                    self.check("GOOD", self.peek("server", f"https://{host}/app?{end}", host), "all 2 servers use the new lock.")
            self.check("STOP", self.peek("server", host, f"https://{host}/app?password=one", "two.invalid", wait=1), "can have a password")
            self.check("GOOD", self.peek("server", host, f"https://{host}/app?password=one"), "all 2 servers use the new lock.")

    def test_every_shell(self):
        with serve(postgres(picks(NEW))) as new, serve(mysql(hello=greeting(0xF7FF))) as none:
            for shell in SHELLS:
                with self.subTest(shell):
                    self.check("GOOD", self.peek("server", f"postgres://me:secret@{new}/app?a=b", shell=shell), APP)
                    self.check("BAD", self.peek("server", f"mysql://{none}/app", shell=shell), "does not encrypt")
                    self.check("STOP", self.peek("server", f"postgres://me:1/2@{new}", shell=shell), "in two ways")

    @unittest.skipUnless(shutil.which("nc"), "needs nc")
    def test_without_perl(self):
        with serve(postgres(picks(NEW))) as host:
            path = self.path("nc")
            self.check("STOP", self.peek("server", f"postgres://{host}", path=path), "I need Perl to check this kind of server.")
            # For these, the address says enough.
            self.check("BAD", self.peek("server", f"postgres://{host}/app?ssl%6Dode=dis%61ble", path=path), "switches encryption off")
            self.check("STOP", self.peek("server", f"postgres://{host}/app?sslmode=allow", path=path), "first tries without encryption.")
            self.check("STOP", self.peek("server", f"postgres://{host}/app?host=b.invalid", path=path), "has a second server")


if __name__ == "__main__":
    unittest.main()
