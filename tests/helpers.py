"""Shared by the tests: messages, servers and programs that behave well or badly, and a way to run peek.sh."""

import contextlib
import os
import pathlib
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
# Point PEEK at a copy of peek.sh to see which test notices a change.
PEEK = pathlib.Path(os.environ.get("PEEK", ROOT / "peek.sh")).resolve()
SHELLS = [s for s in ("sh", "dash", "bash", "zsh", "ksh", "mksh", "yash", "busybox sh") if shutil.which(s.split()[0])]
# Most shells have [, echo and printf inside. In yash, they work only if the system has them as programs too.
TOOLS = "sh awk od tr cat date mkdir mkfifo sleep rm grep head cut uname sed env printf echo [".split()
NEW, OLD = 0x11EC, 0x1D


def extension(kind, data):
    return struct.pack(">HH", kind, len(data)) + data


def record(message, size=16384):
    """Wrap a message for TLS, cut into records of this size."""
    parts = [message[i : i + size] for i in range(0, len(message), size)]
    return b"".join(b"\x16\x03\x03" + struct.pack(">H", len(p)) + p for p in parts)


def message(kind, body):
    return bytes([kind]) + len(body).to_bytes(3, "big") + body


def hello(groups=(NEW, OLD), *, before=b"", after=b"", versions=(0x0304, 0x0303), size=16384):
    """The first message of a program."""
    after += extension(43, bytes([2 * len(versions)]) + b"".join(struct.pack(">H", v) for v in versions)) if versions else b""
    offer = b"".join(struct.pack(">H", g) for g in groups)
    listed = extension(10, struct.pack(">H", len(offer)) + offer) if groups is not None and groups != () else b""
    extensions = before + listed + after
    body = b"\x03\x03" + b"R" * 32 + b"\x20" + b"S" * 32 + b"\x00\x04\x13\x01\x13\x02\x01\x00"
    return record(message(1, body + struct.pack(">H", len(extensions)) + extensions), size)


# A server without a key in its answer puts this in place of the random bytes. It asks the program to send a key first.
AGAIN = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


def key(n):
    """A key of n bytes, with its length in front."""
    return struct.pack(">H", n) + b"k" * n


def reply(group=NEW, *, share=b"", before=b"", random=None, tls13=None, size=16384):
    """The first message of a server. Without a group, it is a TLS 1.2 server."""
    random = random or (b"R" * 32 if share or group is None else AGAIN)
    extensions = before
    if tls13 if tls13 is not None else group is not None:
        extensions += extension(43, b"\x03\x04")
    if group is not None:
        extensions += extension(51, struct.pack(">H", group) + share)
    body = b"\x03\x03" + random + b"\x20" + b"S" * 32 + b"\x13\x01\x00"
    return record(message(2, body + struct.pack(">H", len(extensions)) + extensions), size)


REFUSED = b"\x15\x03\x03\x00\x02\x02\x28"


def read_exactly(line, n):
    data = b""
    while len(data) < n:
        more = line.recv(n - len(data))
        if not more:
            raise EOFError
        data += more
    return data


def read_hello(line):
    """Read one TLS record, and return it with the groups in it."""
    head = read_exactly(line, 5)
    body = read_exactly(line, int.from_bytes(head[3:], "big"))
    return head + body, groups_in(body)


def groups_in(m):
    """Our own reading of a program's first message, to compare with the one in peek.sh."""
    p = 4 + 2 + 32
    p += 1 + m[p]
    p += 2 + int.from_bytes(m[p : p + 2], "big")
    p += 1 + m[p]
    end = p + 2 + int.from_bytes(m[p : p + 2], "big")
    p += 2
    while p < end:
        kind, n = struct.unpack(">HH", m[p : p + 4])
        if kind == 10:
            data = m[p + 6 : p + 4 + n]
            return [int.from_bytes(data[i : i + 2], "big") for i in range(0, len(data), 2)]
        p += 4 + n
    return []


@contextlib.contextmanager
def serve(answer, port=0, family=socket.AF_INET, host="127.0.0.1"):
    """A server on this computer. "answer" gets each connection."""
    if family == socket.AF_INET6 and port:
        # This is the second server for "localhost". If a computer has only ::1, programs can skip IPv6 for a name. Then this is an OSError
        socket.getaddrinfo("localhost", port, family, flags=socket.AI_ADDRCONFIG)
    door = socket.create_server(("::1" if family == socket.AF_INET6 else host, port), family=family)
    lines = []
    over = threading.Event()

    def work():
        while True:
            line, _ = door.accept()
            if over.is_set():
                line.close()
                return
            lines.append(line)
            threading.Thread(target=one, args=(line,), daemon=True).start()

    def one(line):
        with contextlib.suppress(OSError, EOFError):
            line.settimeout(20)
            answer(line)
        with contextlib.suppress(OSError):
            line.close()

    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    try:
        yield f"127.0.0.1:{door.getsockname()[1]}"
    finally:
        # End the thread before the door closes. If not, it can answer for the next server, because that one can get the same file number.
        over.set()
        socket.create_connection(door.getsockname()[:2], timeout=5).close()
        worker.join()
        door.close()
        for line in lines:
            with contextlib.suppress(OSError):
                line.close()


def picks(*wanted, log=None):
    """A server that takes the first group from its own list that the program offers, and refuses all others."""

    def answer(line):
        raw, offered = read_hello(line)
        if log is not None:
            line.settimeout(0.3)
            with contextlib.suppress(OSError):
                raw += line.recv(5000)
            line.settimeout(20)
            log.append(raw)
        for group in wanted:
            if group in offered:
                line.sendall(reply(group))
                line.recv(1)
                return
        line.sendall(REFUSED)

    return answer


def run_steps(folder, steps, *words, timeout=None):
    """The whole script exceeds Linux's limit for one sh -c argument."""
    script = pathlib.Path(folder, "steps.sh")
    script.write_text(PEEK.read_text().removesuffix('main "$@"\n') + steps)
    return subprocess.run(["sh", script, *words], cwd=folder, capture_output=True, text=True, check=False, timeout=timeout)


@contextlib.contextmanager
def client_cpu():
    """Schedule the test client and observer together while Peek reads process files on Linux."""
    restore = None
    if sys.platform == "linux" and os.environ.get("PEEK_TEST_ONE_CPU") == "1":
        try:
            allowed = os.sched_getaffinity(0)
            os.sched_setaffinity(0, {min(allowed)})
        except OSError as error:
            print(f"Using the existing CPU set because Linux refused the change: {error}", file=sys.stderr)
        else:
            restore = allowed
    try:
        yield
    finally:
        if restore is not None:
            # An IPv6 test treats socket errors as a missing loopback address. A cleanup error must fail that test.
            try:
                os.sched_setaffinity(0, restore)
                current = os.sched_getaffinity(0)
            except OSError as error:
                raise RuntimeError("Linux could not restore or check the test CPU set") from error
            if current != restore:
                raise RuntimeError("Linux did not restore the test CPU set")


class Case(unittest.TestCase):
    talkers = ("perl", "nc")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name).resolve()
        (self.dir / "tmp").mkdir()

    def path(self, *extra, **fake):
        """A folder for PATH with only the tools that peek.sh needs, some more, and some fakes."""
        folder = pathlib.Path(tempfile.mkdtemp(prefix="bin", dir=self.dir))
        for tool in [*TOOLS, *extra]:
            if tool not in fake and shutil.which(tool):
                (folder / tool).symlink_to(shutil.which(tool))
        for tool, script in fake.items():
            (folder / tool).write_text(f"#!/bin/sh\n{script}\n")
            (folder / tool).chmod(0o755)
        return str(folder)

    def write(self, name, data):
        path = self.dir / name
        path.write_bytes(data if isinstance(data, bytes) else data.encode())
        return str(path)

    def inside(self, steps, *words):
        """Run steps with the functions of the script, and not the whole script."""
        return run_steps(self.dir, "export LC_ALL=C; " + steps, *words).stdout

    def peek(self, *args, shell="sh", path=None, wait=2, stdin=None, script=PEEK, **env):
        clean = {k: v for k, v in os.environ.items() if "proxy" not in k.lower() and k not in ("JAVA_TOOL_OPTIONS", "DOCKER_HOST")}
        clean |= {"TMPDIR": str(self.dir / "tmp"), "PEEK_WAIT": str(wait), **env}
        if path:
            clean["PATH"] = path
        words = shell.split()
        args = tuple(map(str, args))
        command = [shutil.which(words[0]), *words[1:], str(script), *args]
        mode = args[2:3] if args[:1] == ("expect",) else args[:1]
        with client_cpu() if mode == ("all",) else contextlib.nullcontext():
            return subprocess.run(command, env=clean, cwd=self.dir, capture_output=True, text=True, timeout=90, input=stdin, check=False)

    def check(self, want, done, *texts):
        """The answer has the right word, the right exit code and these texts, and it leaves nothing behind."""
        code = {"GOOD": 0, "BAD": 1, "STOP": 2}[want]
        seen = f"exit {done.returncode}\n{done.stdout}{done.stderr}"
        words = [line.split(":")[0] for line in done.stdout.splitlines() if line.startswith(("GOOD: ", "BAD: ", "STOP: "))]
        self.assertEqual((words, done.returncode), ([want], code), seen)
        for text in texts:
            self.assertIn(text, done.stdout)
        self.assertEqual(done.stderr, "")
        self.assertEqual(list((self.dir / "tmp").iterdir()), [], "it left files behind")

    def client(self, first=None):
        """A program that uses the proxy settings to reach a server, and sends this first message."""
        self.write("first", first or hello())
        return (
            sys.executable,
            self.write(
                "client.py",
                """
import os, socket, sys
where = sys.argv[1]
data = open(sys.argv[2], "rb").read()
proxy = os.environ.get("https_proxy")
if proxy:
    host, port = proxy.split("//")[1].split(":")
    s = socket.create_connection((host, int(port)), 5)
    s.sendall(f"CONNECT {where} HTTP/1.1\\r\\nHost: {where}\\r\\nUser-Agent: a test\\r\\n\\r\\n".encode())
    head = b""
    while b"\\r\\n\\r\\n" not in head:
        head += s.recv(1)
    assert b" 200 " in head
else:
    host, port = where.split(":")
    s = socket.create_connection((host, int(port)), 5)
s.sendall(data)
print("got", s.recv(10))
""",
            ),
        )
