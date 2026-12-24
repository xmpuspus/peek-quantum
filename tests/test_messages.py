"""The two readers in peek.sh, on good, cut and damaged messages. A second reader in Python must agree with them."""

import random
import shutil
import struct
import subprocess
import unittest
from concurrent.futures import ThreadPoolExecutor

from tests.helpers import AGAIN, NEW, OLD, PEEK, REFUSED, Case, extension, hello, key, message, record, reply

AWKS = [a for a in ("awk", "gawk", "mawk", "original-awk", "goawk", "busybox awk") if shutil.which(a.split()[0])]


def reference(want, data):
    """The same rules as locks_in, written again on purpose in another way."""
    if data[:1] == b"\x15" and len(data) < 7:
        return "unfinished"
    while len(data) >= 7 and data[:2] == b"\x15\x03" and data[3:6] == b"\x00\x02\x01":
        data = data[7:]
    if data[:2] == b"\x15\x03":
        return "refused"
    m = b""
    while True:
        if len(data) < 5:
            return "unfinished" if not data or data[0] == 0x16 else "other"
        if data[:2] != b"\x16\x03":
            return "other"
        n = int.from_bytes(data[3:5], "big")
        if len(data) < 5 + n:
            return "unfinished"
        m, data = m + data[5 : 5 + n], data[5 + n :]
        if len(m) >= 4 and len(m) >= 4 + int.from_bytes(m[1:4], "big"):
            break
    if want == 1 and len(m) > 4 + int.from_bytes(m[1:4], "big"):
        return "other"
    m = m[: 4 + int.from_bytes(m[1:4], "big")]
    if m[:1] != bytes([want]):
        return "other"
    try:
        p = 4 + 34
        p += 1 + m[p] if p < len(m) else 1
        if want == 1:
            for size in (2, 1):
                p += size + int.from_bytes(m[p : p + size], "big")
        else:
            p += 3
            if m[4] != 3 or m[5] > 3 or m[38] > 32 or m[p - 1] != 0:
                return "other"
        found, tls13, kinds = None, False, []
        if p > len(m):
            return "other"
        if p < len(m):
            if p + 2 + int.from_bytes(m[p : p + 2], "big") != len(m):
                return "other"
            p += 2
        while p < len(m):
            kind, n = struct.unpack(">HH", m[p : p + 4])
            data = m[p + 4 : p + 4 + n]
            if len(data) != n:
                return "other"
            if want == 1 and kind == 10:
                found = [data[i : i + 2].hex() for i in range(2, len(data), 2)]
            if want == 2:
                if kind in kinds:
                    return "other"
                kinds.append(kind)
            if want == 2 and kind == 51:
                sizes = {0x11EC: 1120, 0x11EB: 1153, 0x11ED: 1665, 0x200: 768, 0x201: 1088, 0x202: 1568}
                group, its_key = int.from_bytes(data[:2], "big"), data[2:]
                if m[6:38] == AGAIN:
                    if n != 2:
                        return "other"
                elif (
                    len(its_key) < 3
                    or int.from_bytes(its_key[:2], "big") != sizes.get(group, len(its_key) - 2)
                    or n != 4 + int.from_bytes(its_key[:2], "big")
                ):
                    return "other"
                found = [data[:2].hex()]
            if kind == 43:
                versions = [data] if want == 2 else [data[i : i + 2] for i in range(1, n, 2)]
                tls13 = tls13 or b"\x03\x04" in versions
            p += 4 + n
    except (struct.error, IndexError):
        return "other"
    if want == 2 and tls13 and m[5] != 3:
        return "other"
    return (" ".join(found) if found else "none") if tls13 else "tls1.2"


class Reader(Case):
    def read(self, function, *messages, awk="awk"):
        """Give each message to a function in peek.sh, and return one answer for each."""
        script = PEEK.read_text()
        self.assertTrue(script.endswith('\nmain "$@"\n'))
        body = f'export LC_ALL=C\nfor file; do echo "$({function} "$file")"; done\n'
        reader = self.write("reader.sh", script.removesuffix('main "$@"\n') + body)
        names = [self.write(f"message-{i:05}", m) for i, m in enumerate(messages)]
        path = self.path(awk=f'exec {shutil.which(awk.split()[0])} {" ".join(awk.split()[1:])} "$@"')

        def some(names):
            done = subprocess.run([shutil.which("sh"), reader, *names], env={"PATH": path}, capture_output=True, text=True, check=False)
            self.assertEqual(done.stderr, "")
            return [line.strip() for line in done.stdout.splitlines()]

        with ThreadPoolExecutor(6) as pool:
            return sum(pool.map(some, [names[i : i + 50] for i in range(0, len(names), 50)]), [])

    def server(self, *messages, **options):
        return self.read("locks_in 02", *messages, **options)

    def program(self, *messages, **options):
        return self.read("locks_in 01", *messages, **options)


class Locks(Reader):
    def test_every_awk(self):
        for awk in AWKS:
            with self.subTest(awk):
                servers = self.server(reply(NEW), reply(OLD), reply(None), REFUSED, b"", b"HTTP/1.1 400 Bad\r\n", awk=awk)
                self.assertEqual(servers, ["11ec", "001d", "tls1.2", "refused", "unfinished", "other"])
                programs = self.program(hello((NEW, OLD)), hello((0x0A0A, 0x17)), hello(()), reply(NEW), awk=awk)
                self.assertEqual(programs, ["11ec 001d", "0a0a 0017", "none", "other"])

    def test_message_in_many_records(self):
        cut = [reply(NEW, share=b"\x04\x60" + b"k" * 1120, size=n) for n in (1, 3, 50, 700)]
        self.assertEqual(self.server(*cut), ["11ec"] * 4)
        self.assertEqual(self.program(*(hello(size=n) for n in (1, 7, 40))), ["11ec 001d"] * 3)

    def test_half_a_message_is_unfinished(self):
        whole = reply(NEW, share=b"\x04\x60" + b"k" * 1120)
        self.assertEqual(set(self.server(*(whole[:n] for n in range(0, len(whole), 37)))), {"unfinished"})
        two = reply(NEW, size=60)
        self.assertEqual(set(self.server(*(two[:n] for n in range(1, len(two), 5)))), {"unfinished"})

    def test_a_warning_comes_before_the_answer(self):
        warning = b"\x15\x03\x03\x00\x02\x01\x70"
        self.assertEqual(self.server(warning + reply(NEW), warning + REFUSED, warning), ["11ec", "refused", "unfinished"])
        self.assertEqual(set(self.server(*(warning[:n] for n in range(1, 7)))), {"unfinished"})

    def test_the_right_bytes_in_the_wrong_place(self):
        # These bytes mean "I pick the new lock", but only in one place. Here they are random data, a name, or after the end.
        bait = extension(51, struct.pack(">H", NEW))
        baits = [
            reply(OLD, share=key(32), random=(bait * 6)[:32]),
            reply(OLD, before=extension(0xFF01, bait * 3)),
            reply(OLD) + bait,
            reply(OLD) + reply(NEW),
            record(message(2, reply(OLD)[9:])) + record(message(2, reply(NEW)[9:])),
        ]
        self.assertEqual(set(self.server(*baits)), {"001d"})
        self.assertEqual(self.server(reply(None, before=extension(0, bait))), ["tls1.2"])
        lists = [hello((OLD,), before=extension(0, bait)), hello((OLD,), after=extension(51, struct.pack(">HH", NEW, 0)))]
        self.assertEqual(self.program(*lists), ["001d", "001d"])

    def test_the_new_lock_needs_tls_1_3(self):
        self.assertEqual(self.server(reply(NEW, tls13=False), reply(None, tls13=True)), ["tls1.2", "none"])
        self.assertEqual(
            self.program(hello(versions=(0x0303,)), hello(versions=()), hello((NEW,), versions=(0x0A0A, 0x0304))),
            ["tls1.2", "tls1.2", "11ec"],
        )

    def test_more_in_the_same_record(self):
        self.assertEqual(self.program(record(hello()[5:] + b"secret")), ["other"])
        self.assertEqual(self.read("locks_in size", record(hello()[5:] + b"secret")), ["other"])
        self.assertEqual(self.server(record(reply(NEW)[5:] + b"more of the server")), ["11ec"])

    def test_an_answer_that_no_program_accepts(self):
        # A dishonest or broken server must not get GOOD. A real program ends the connection at each of these.
        good, versions, pick = reply(NEW, share=key(1120)), extension(43, b"\x03\x04"), struct.pack(">H", NEW)

        def with_byte(place, value):
            m = bytearray(good)
            m[place] = value
            return bytes(m)

        self.assertEqual(self.server(good, reply(NEW), reply(OLD, share=key(32))), ["11ec", "11ec", "001d"])
        bad = [
            reply(0x11F0, share=key(0)),  # an empty key
            reply(NEW, share=key(1120), before=extension(51, struct.pack(">H", OLD) + key(32))),  # two picks
            reply(NEW, share=key(1120), before=versions),  # two versions
            reply(NEW, share=b"\x04\x60abcd"),  # the length of the key is wrong
            reply(NEW, share=key(1)),  # too short for this lock
            reply(NEW, random=b"R" * 32),  # no key, and it does not ask for one
            reply(NEW, share=key(1120), random=AGAIN),  # a key, and it asks for one
            with_byte(5 + 5, 4),  # another version in the old place
            with_byte(5 + 4 + 2 + 32 + 1 + 32 + 2, 1),  # compression
            record(
                message(
                    2,
                    b"\x03\x03"
                    + b"R" * 32
                    + b"\x21"
                    + b"S" * 33
                    + b"\x13\x01\x00"
                    + struct.pack(">H", len(versions) + 6 + 1122)
                    + versions
                    + extension(51, pick + key(1120)),
                )
            ),
        ]
        self.assertEqual(self.server(*bad), ["other"] * len(bad))

    def test_wrong_lengths_are_not_an_answer(self):
        good = bytearray(reply(NEW))
        longer = bytearray(good)
        longer[-3] += 9
        no_end = record(message(2, good[9:-4]))
        self.assertEqual(self.server(bytes(longer), no_end), ["other", "other"])
        # An answer that ends too early is not a TLS 1.2 answer.
        for n in 0, 2, 34, 36, 67, 69:
            self.assertEqual(self.server(record(message(2, reply(None)[9:-2][:n]))), ["other"], n)
        self.assertEqual(self.server(record(message(2, reply(None)[9:-2]))), ["tls1.2"])
        # A very old server answers with TLS 1.0 or 1.1.
        for minor in 0, 1, 2:
            self.assertEqual(self.server(record(message(2, b"\x03" + bytes([minor]) + reply(None)[11:]))), ["tls1.2"])

    def test_size_of_the_first_message(self):
        for m in hello(), hello(size=50), hello((OLD,), size=1):
            self.assertEqual(self.read("locks_in size", m, m + b"more", m + hello(), m[:-1]), [str(len(m))] * 3 + ["unfinished"])

    def test_agrees_with_a_second_reader(self):
        dice = random.Random(11)
        for want, function, whole in (
            (
                2,
                self.server,
                [reply(NEW), reply(OLD), reply(None), reply(NEW, share=key(1120), size=300), reply(OLD, share=key(32), size=30)],
            ),
            (1, self.program, [hello(), hello((OLD, 0x17)), hello((NEW,), size=70)]),
        ):
            cases = []
            for _ in range(600):
                m = bytearray(dice.choice(whole))
                for _ in range(dice.choice((1, 1, 2, 4))):
                    # Most changes go to the lengths and types, because random bytes there do the most harm.
                    place = dice.choice((dice.randrange(12), dice.randrange(len(m)), dice.randrange(max(0, len(m) - 30), len(m))))
                    m[place] = dice.choice((0, 1, 2, 0x0A, 0x11, 0x16, 0x33, 0xEC, 0xFF, dice.randrange(256)))
                if dice.random() < 0.3:
                    m = m[: dice.randrange(len(m))]
                cases.append(bytes(m))
            answers = function(*cases)
            for case, answer in zip(cases, answers, strict=True):
                self.assertEqual(answer, reference(want, case), case.hex())


def packet(names, *, kind=20, pad=6, cookie=b"C" * 16):
    listed = ",".join(names).encode()
    body = bytes([kind]) + cookie + struct.pack(">I", len(listed)) + listed + struct.pack(">I", 3) + b"rsa" + bytes(20)
    return struct.pack(">IB", 1 + len(body) + pad, pad) + body + bytes(pad)


class SshLists(Reader):
    def lists(self, *messages, **options):
        return self.read("ssh_list_in", *messages, **options)

    def test_every_awk(self):
        names = ["mlkem768x25519-sha256", "curve25519-sha256"]
        for awk in AWKS:
            with self.subTest(awk):
                got = self.lists(b"SSH-2.0-x\r\n" + packet(names), b"", b"SSH-2.0-x\r\n", b"HTTP/1.1 400\r\n\r\n", awk=awk)
                self.assertEqual(got, [",".join(names), "unfinished", "unfinished", "unfinished"])

    def test_lines_before_the_version(self):
        names = ["sntrup761x25519-sha512"]
        welcome = b"Hello there\r\nSSH is nice\nSSH-2.0-OpenSSH_9.9 with a comment\r\n"
        self.assertEqual(self.lists(welcome + packet(names)), names)

    def test_a_list_as_long_as_a_letter(self):
        # The length of the list is a printable letter here. It must not become part of the first name.
        names = ["mlkem768x25519-sha256", "a" * (0x47 - 22)]
        self.assertEqual(self.lists(b"SSH-2.0-x\n" + packet(names)), [",".join(names)])

    def test_a_list_cannot_hold_anything_but_names(self):
        for odd in "a\nmlkem768x25519-sha256", "a\\nb", "\x1b]0;x\x07", "a b", "caf\xe9":
            [line] = self.lists(b"SSH-2.0-x\n" + packet([odd]))
            self.assertEqual(line, "".join(c if "!" <= c <= "~" and c != "\\" else "?" for c in odd.encode().decode("latin-1")))

    def test_other_packets(self):
        lying = bytearray(packet(["mlkem768x25519-sha256"]))
        lying[22] = 0xFF
        self.assertEqual(self.lists(b"SSH-2.0-x\n" + packet(["a"], kind=1), b"SSH-2.0-x\n" + bytes(lying)), ["other", "other"])

    def test_half_a_packet_is_unfinished(self):
        whole = b"SSH-2.0-x\r\n" + packet(["mlkem768x25519-sha256"])
        self.assertEqual(set(self.lists(*(whole[:n] for n in range(0, len(whole), 7)))), {"unfinished"})


if __name__ == "__main__":
    unittest.main()
