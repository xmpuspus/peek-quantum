"""Test destinations and reports on local connections."""

import socket
import unittest

from tests.helpers import NEW, OLD, Case, hello, picks, serve


class Reports(Case):
    def test_application(self):
        self.check("GOOD", self.peek("expect", "my.service:0443", "app", "my.service", "11ec"))
        self.check("STOP", self.peek("app", "my.service", "11ec", PEEK_REPORT="/dev/null"))
        for group in ("0100", "0101"):
            self.check("BAD", self.peek("app", "my.service", group, PEEK_REPORT=group))
        self.check("BAD", self.peek("compare", "0100", "0101"), "CHANGED", "0100", "0101")
        self.check("GOOD", self.peek("expect", "my.service", "app", "my.service", "11ec", path=self.path()))
        self.check("GOOD", self.peek("app", "my.service", "11ec", PEEK_REPORT="after"), "app reported", "X25519MLKEM768")
        self.check("BAD", self.peek("app", "my.service", "001d", PEEK_REPORT="before"), "X25519")
        self.check("GOOD", self.peek("compare", "before", "after"), "IMPROVED")
        self.check("STOP", self.peek("app", "my.service", "0000"))
        self.check("STOP", self.peek("app", "my.service", "11ec-missing"))
        self.check("STOP", self.peek("expect", "my.service", "app", "other.service", "11ec"))
        self.check("STOP", self.peek("app", "https://me:password@my.service", "11ec"))

    def test_addresses(self):
        for address in ("[bad]", "[1:2]", "[:::1]", "[::1::2]", "[12345::]", "[1:2:3:4:5:6:7:8:9]", "[::ffff:999.0.0.1]", "a:1:2"):
            self.check("STOP", self.peek("app", address, "11ec"))
        self.check("GOOD", self.peek("expect", "[::1]", "app", "[0:0:0:0:0:0:0:1]", "11ec", PEEK_REPORT="v6"))
        self.check("GOOD", self.peek("expect", "[::1]", "app", "[::1]", "11ec", PEEK_REPORT="again"))
        self.check("GOOD", self.peek("compare", "v6", "again"), "UNCHANGED")
        text = (self.dir / "v6").read_text()
        self.write("legacy", text.replace("0:0:0:0:0:0:0:1:443", "::1:443"))
        self.assertNotEqual(text, (self.dir / "legacy").read_text())
        self.check("GOOD", self.peek("compare", "legacy", "again"), "UNCHANGED")
        self.check("STOP", self.peek("expect", "[::1]", "app", "localhost", "11ec"))
        self.check("GOOD", self.peek("expect", "[::FFFF:7f00:1]", "app", "[::ffff:127.0.0.1]", "11ec"))
        self.check("STOP", self.peek("expect", "[::1]", "app", "[::2]", "11ec"))

    @unittest.skipUnless(socket.has_ipv6, "needs IPv6")
    def test_whole_ipv6(self):
        try:
            with serve(picks(NEW), family=socket.AF_INET6) as host:
                port = host.split(":")[1]
                run = ["expect", f"[0:0:0:0:0:0:0:1]:{port}", "all", *self.client(), f"[::1]:{port}", self.dir / "first"]
                self.check("GOOD", self.peek(*run, PEEK_REPORT="six", wait=10))
        except OSError:
            self.skipTest("this computer has no ::1")
        self.assertIn(f"\t0:0:0:0:0:0:0:1:{port}\tGOOD", (self.dir / "six").read_text())

    def test_unconfirmed(self):
        def quiet(line):
            line.recv(4096)

        with serve(quiet) as host:
            run = ["run", *self.client(hello((OLD,))), host, self.dir / "first"]
            self.check("BAD", self.peek(*run, PEEK_REPORT="unknown"))
            unknown = (self.dir / "unknown").read_text()
            self.assertIn(f"{host}\tBAD\tunconfirmed\t1\tprogram side at least", unknown)
            self.assertIn("end\t-\tpartial\t1", unknown)
            self.check("STOP", self.peek("compare", "unknown", "unknown"))
            run = ["run", *self.client(b"GET / HTTP/1.0\r\n\r\n"), host, self.dir / "first"]
            self.check("BAD", self.peek(*run, PEEK_REPORT="http"))
            self.assertIn(f"{host}\tBAD\tHTTP", (self.dir / "http").read_text())

        with serve(picks()) as host:
            run = ["run", *self.client(hello((OLD,))), host, self.dir / "first"]
            self.check("BAD", self.peek(*run, PEEK_REPORT="twice"))
            self.assertIn("end\t-\tpartial\t1", (self.dir / "twice").read_text())
            self.check("STOP", self.peek("compare", "twice", "twice"))

    def test_plain_tunnel(self):
        def web(line):
            line.recv(4096)
            line.sendall(b"HTTP/1.0 200 OK\r\n\r\n")

        with serve(web) as host:
            for mode in ("run", "all"):
                request = b"OPTIONS /private-path HTTP/1.0\r\n\r\n"
                self.check("BAD", self.peek(mode, *self.client(request), host, self.dir / "first", PEEK_REPORT=mode), "plain HTTP")
                text = (self.dir / mode).read_text()
                self.assertIn(f"{host}\tBAD\t", text)
                self.assertNotIn("private-path", text)
                for word, request in (
                    ("STOP", b"OPTIONS * RTSP/1.0\r\n\r\n"),
                    ("BAD", b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
                    ("BAD", b"VERSION-CONTROL / HTTP/1.1\r\n\r\n"),
                ):
                    self.check(word, self.peek(mode, *self.client(request), host, self.dir / "first"))

            data = b"x\nGET / HTTP/1.0\r\n\r\n"
            self.check("STOP", self.peek("run", *self.client(data), host, self.dir / "first"))

    def test_split_method(self):
        signal = self.dir / "sent"

        def web(line):
            line.recv(3)
            signal.touch()
            line.recv(4096)
            line.sendall(b"HTTP/1.0 200 OK\r\n\r\n")

        with serve(web) as host:
            python, script = self.client(b"OPTIONS / HTTP/1.0\r\n\r\n")
            pause = f"""import os, time
s.sendall(data[:3])
for attempt in range(100):
    if os.path.exists({str(signal)!r}):
        break
    time.sleep(0.05)
else:
    raise RuntimeError("server never received the prefix")
s.sendall(data[3:])"""
            path = self.dir / script
            path.write_text(path.read_text().replace("s.sendall(data)", pause))
            self.check("BAD", self.peek("all", python, script, host, self.dir / "first", PEEK_REPORT="split"), "plain HTTP")
            self.assertIn(f"{host}\tBAD\t", (self.dir / "split").read_text())

    def test_split_replay(self):
        for method in (b"POST", b"HEAD", b"PROPFIND"):
            python, script = self.client(method + b" / HTTP/1.1\r\n\r\n")
            path = self.dir / script
            pause = 'import time\ns.sendall(data.split(b" ")[0])\ntime.sleep(0.45)\ns.sendall(b" / HTTP/1.1\\r\\n\\r\\n")'
            path.write_text(path.read_text().replace("s.sendall(data)", pause))
            self.check("BAD", self.peek("run", python, script, "localhost:443", self.dir / "first"), "plain HTTP")

    def test_expected_service(self):
        with serve(picks(NEW)) as host:
            old = ["expect", host, "run", *self.client(hello((OLD,))), host, self.dir / "first"]
            self.check("BAD", self.peek(*old, PEEK_REPORT="refused"), "accepted the new lock in a separate check")
            self.assertIn("end\t-\tpartial\t1", (self.dir / "refused").read_text())
            self.check("STOP", self.peek("compare", "refused", "refused"))
            self.write("legacy", (self.dir / "refused").read_text().replace("partial", "complete"))
            self.check("STOP", self.peek("compare", "legacy", "legacy"))
            run = ["run", *self.client(), host, self.dir / "first"]
            self.check("STOP", self.peek("expect", "metrics.example", *run), "metrics.example:443", host)
            done = self.peek("expect", host, *run, PEEK_REPORT="new.tsv", plain_web="yes")
            self.check("GOOD", done, "I replayed the first message", "X25519MLKEM768", "before the connection completed")
            data = (self.dir / "new.tsv").read_text()
            self.assertIn("X25519MLKEM768", data)
            self.assertNotIn("client.py", data)
            self.check("STOP", self.peek("expect", host, *run, PEEK_REPORT="new.tsv"), "new report")
            self.assertEqual((self.dir / "new.tsv").read_text(), data)
            self.check("STOP", self.peek("expect", host, "run", *self.client(), "PEEK", self.dir / "first"))
            self.check("STOP", self.peek("expect", "name:password@example.com", *run))
            self.check("STOP", self.peek("expect", host, "image", "local"))
            self.check("STOP", self.peek("expect", host, "run", "true", PEEK_REPORT="missing"))
            self.check("STOP", self.peek("compare", "new.tsv", "missing"))

    def test_no_connections(self):
        done = self.peek("expect", "api.example", "all", "sh", "-c", "exit 7", PEEK_REPORT="empty")
        self.check("STOP", done, "expected api.example:443", "Command exit code 7")
        self.assertEqual((self.dir / "empty").read_text().splitlines()[-1], "end\t7\tpartial\t0")
        self.check("STOP", self.peek("compare", "empty", "empty"))

    def test_plain_request(self):
        send = 'printf "GET http://metrics.example/ HTTP/1.0\\r\\n\\r\\n" | nc 127.0.0.1 "${http_proxy##*:}"'
        run = ["run", "sh", "-c", send]
        self.check("STOP", self.peek("expect", "api.example", *run), "metrics.example:80")
        self.check("BAD", self.peek("expect", "metrics.example:80", *run, PEEK_REPORT="plain"), "plain HTTP")
        self.assertIn("metrics.example:80\tBAD\tHTTP", (self.dir / "plain").read_text())

    def test_replayed_comparison(self):
        groups = [OLD]

        def respond(line):
            picks(*groups)(line)

        with serve(respond) as host:
            run = ["expect", host, "run", *self.client(), host, self.dir / "first"]
            self.check("BAD", self.peek(*run, PEEK_REPORT="old"), "I replayed the first message")
            self.assertIn("server side", (self.dir / "old").read_text())
            groups[0] = NEW
            self.check("GOOD", self.peek(*run, PEEK_REPORT="new"))
            self.check("GOOD", self.peek("compare", "old", "new"), "IMPROVED", "X25519MLKEM768")
            self.check("BAD", self.peek("compare", "new", "old"), "REGRESSION", "X25519")
            self.check("BAD", self.peek("compare", "old", "old"))
            self.check("GOOD", self.peek("compare", "new", "new"), "UNCHANGED")
            self.write("partial", (self.dir / "new").read_text().split("end\t")[0])
            self.check("STOP", self.peek("compare", "new", "partial"))
            self.check("STOP", self.peek("compare", "absent", "new"))

    def test_image(self):
        from tests import test_checks

        digest = "sha256:" + "f" * 64
        docker = test_checks.Tools.DOCKER.replace("DIR", str(self.dir)).replace(
            "case $* in *own-proxy)",
            f'case $* in *Architecture*"{{{{with .Variant}}}}/{{{{.}}}}{{{{end}}}}"*) echo "{digest} linux/arm/v7";; *own-proxy)',
        )
        path = self.path("perl", "nc", "true", docker=docker, uname="echo Linux")
        with serve(picks(NEW)) as host:
            run = ["expect", host, "image", "has-tools", *self.client(), host, self.dir / "first"]
            self.check("GOOD", self.peek(*run, path=path, wait=5, PEEK_REPORT="image"))
            podman = self.path("perl", "nc", "true", podman=docker.replace("sha256:", ""), uname="echo Linux")
            self.check("GOOD", self.peek(*run, path=podman, wait=5, PEEK_REPORT="podman"))
            self.check("GOOD", self.peek("compare", "image", "podman"), "UNCHANGED", digest)
            legacy = 'case "$*" in *Variant*) exit 1;; *Architecture*) echo "' + digest[7:] + ' linux/arm"; exit 0;; esac\n' + docker
            path = self.path("perl", "nc", "true", podman=legacy, uname="echo Linux")
            self.check("GOOD", self.peek(*run, path=path, wait=5, PEEK_REPORT="basic"))
            self.assertIn(f"\tlinux/arm\t{digest}", (self.dir / "basic").read_text())
            self.check("STOP", self.peek("compare", "image", "basic"))
        self.check("GOOD", self.peek("compare", "image", "image"), digest)
        text = (self.dir / "image").read_text()
        self.assertIn(f"\tlinux/arm/v7\t{digest}", text.splitlines()[0])
        for platform in ("linux/amd64", "linux/arm", "linux/arm/v6"):
            self.write("other", text.replace("linux/arm/v7", platform))
            self.check("STOP", self.peek("compare", "image", "other"))

    def test_whole(self):
        with serve(picks(NEW)) as host, serve(picks(OLD)) as other:
            client = " ".join(self.client())
            first = f"{client} {host} {self.dir}/first"
            last = f"{client} {other} {self.dir}/first"

            def follow(name, steps, expect=host):
                return self.peek("expect", expect, "all", "sh", "-c", steps, PEEK_REPORT=name, wait=10)

            self.check("GOOD", follow("one", first), "the first server reply selected a post-quantum group on each observed connection.")
            self.check("GOOD", follow("two", f"echo secret-text; {first}; {first}"))
            self.assertNotIn("secret-text", (self.dir / "two").read_text())
            self.check("GOOD", self.peek("compare", "one", "two"), "UNCHANGED")
            self.check("STOP", follow("missing", first, other), "expected", other)
            self.check("BAD", follow("failed", f"{first}; {last}; exit 7"), "code 7")
            self.check("STOP", self.peek("compare", "one", "failed"))
            self.check("BAD", follow("both", f"{last}; {first}"))
            self.check("BAD", self.peek("compare", "one", "both"), "ADDED")
            self.check("STOP", self.peek("compare", "both", "one"), "MISSING")
            lines = (self.dir / "both").read_text().splitlines(keepends=True)
            self.write("dropped", "".join(lines[:1] + lines[2:]))
            self.check("STOP", self.peek("compare", "one", "dropped"))
