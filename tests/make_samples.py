"""Collect the first messages of real programs for tests/samples. Needs docker and a Mac.

    python3 -m tests.make_samples

Each program connects to a small server on this computer that never answers. Nothing else is in the message:
a list of locks, random bytes, and the name of this computer as the program sees it.
"""

import json
import socket
import subprocess
import time

from tests.helpers import NEW, OLD, REFUSED, ROOT, groups_in, read_hello, reply

OUT = ROOT / "tests/samples"
PYTHON = "import urllib.request as r; r.urlopen('https://{}/', timeout=5)"
JAVA = (
    "cd /tmp && echo 'class P {{ public static void main(String[] a) throws Exception {{"
    ' new java.net.URL("https://{}/").openStream(); }} }}\' >P.java && javac P.java && java P'
)
PROGRAMS = [
    ("openssl-3.0", "Python 3.12 with OpenSSL 3.0 on Debian 12", "python:3.12-slim-bookworm", ["python", "-c", PYTHON]),
    ("openssl-3.5", "Python 3.13 with OpenSSL 3.5 on Debian 13", "python:3.13-slim-trixie", ["python", "-c", PYTHON]),
    ("node-24", "Node.js 24", "node:24-trixie-slim", ["node", "-e", "require('https').get('https://{}/').on('error', () => {{}})"]),
    ("go-1.27", "Go 1.27", "golang:1.27-trixie", ["env", "GOPROXY=https://{}", "go", "list", "-m", "example.com/x@latest"]),
    ("java-21", "Java 21 (Temurin)", "eclipse-temurin:21-jdk", ["sh", "-c", JAVA]),
    ("java-25", "Java 25 (Temurin)", "eclipse-temurin:25-jdk", ["sh", "-c", JAVA]),
    ("busybox", "wget in busybox", "busybox:latest", ["wget", "-O-", "https://{}/"]),
    ("curl-macos", "curl with LibreSSL on macOS 15", None, ["/usr/bin/curl", "-sk", "https://{}/"]),
]


def main():
    OUT.mkdir(exist_ok=True)
    listed = []
    for name, source, image, command in PROGRAMS:
        with socket.create_server(("127.0.0.1", 0)) as door:
            door.settimeout(60)
            host = f"{'host.docker.internal' if image else 'localhost'}:{door.getsockname()[1]}"
            words = [w.format(host) for w in command]
            if image:
                words = ["docker", "run", "--rm", "--init", image, *words]
            program = subprocess.Popen(words, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            line, _ = door.accept()
            line.settimeout(20)
            message, groups = read_hello(line)
            line.close()
            time.sleep(0.2)
            program.terminate()
            program.wait(30)
        (OUT / name).write_bytes(message)
        listed.append({"file": name, "from": source, "new": NEW in groups})
        print(name, [f"{g:04x}" for g in groups], groups_in(message[5:]) == groups)
    (OUT / "list.json").write_text(json.dumps(listed, indent=2) + "\n")
    # Three short answers of a server, and a request without a lock. We write these ourselves.
    (OUT / "server-new").write_bytes(reply(NEW))
    (OUT / "server-old").write_bytes(reply(OLD))
    (OUT / "server-refuses").write_bytes(REFUSED)
    (OUT / "plain-http").write_bytes(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")


if __name__ == "__main__":
    main()
