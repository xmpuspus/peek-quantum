"""Real TLS on this computer. OpenSSL makes the whole connection, and peek.sh must name the same lock from two messages."""

import json
import os
import re
import shutil
import socket
import subprocess
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

from tests.helpers import ROOT, Case, groups_in
from tests.test_messages import Reader, reference

OPENSSL = os.environ.get("OPENSSL") or shutil.which("openssl")
NAMES = {"secp256r1": "P-256", "prime256v1": "P-256", "secp384r1": "P-384", "x25519": "X25519"}
SERVERS = {
    "the new lock only": ["-groups", "X25519MLKEM768"],
    "new first": ["-groups", "X25519MLKEM768:X25519:P-256"],
    "old first": ["-serverpref", "-groups", "X25519/X25519MLKEM768:P-256"],
    "old only": ["-groups", "P-256:X25519"],
    "TLS 1.2": ["-tls1_2"],
}
PROGRAMS = {
    "its usual list": [],
    "new and old": ["-groups", "X25519MLKEM768:X25519"],
    "old only": ["-groups", "X25519:P-256"],
    "another new one": ["-groups", "SecP256r1MLKEM768:P-256"],
}


def has_new_lock():
    if not OPENSSL:
        return False
    done = subprocess.run([OPENSSL, "list", "-kem-algorithms"], capture_output=True, text=True, check=False)
    return "X25519MLKEM768" in done.stdout


@unittest.skipUnless(has_new_lock() or os.environ.get("PEEK_NEED_ALL"), "needs OpenSSL 3.5 or newer")
class OpenSSL(Case):
    def start(self, options):
        with socket.create_server(("127.0.0.1", 0)) as free:
            port = free.getsockname()[1]
        command = [OPENSSL, "s_server", "-accept", f"127.0.0.1:{port}", "-key", self.key, "-cert", self.cert, "-quiet", *options]
        server = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(server.communicate)
        self.addCleanup(server.kill)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                return f"127.0.0.1:{port}"
            except OSError:
                time.sleep(0.05)
        self.fail("the server did not start")

    def truth(self, host, options):
        """What OpenSSL itself says after the whole connection."""
        command = [OPENSSL, "s_client", "-connect", host, *options]
        text = subprocess.run(command, input="", capture_output=True, text=True, timeout=30, check=False).stdout
        if "Cipher is (NONE)" in text:
            return None
        if "TLSv1.2" in text:
            return "that of TLS 1.2"
        found = re.search(r"Negotiated TLS1.3 group: (\S+)|Peer Temp Key: (?:ECDH, )?(\w+)", text)
        name = found[1] or found[2]
        return NAMES.get(name.lower(), name)

    def test_same_lock_as_the_real_connection(self):
        self.key, self.cert = str(self.dir / "key"), str(self.dir / "cert")
        make = [OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=test"]
        subprocess.run([*make, "-keyout", self.key, "-out", self.cert], check=True, capture_output=True)
        hosts = {name: self.start(options) for name, options in SERVERS.items()}

        def one(pair):
            server, program = pair
            options = PROGRAMS[program]
            script = f'exec "$0" s_client -proxy "${{https_proxy#http://}}" -connect {hosts[server]} "$@"'
            seen = self.peek("run", "sh", "-c", script, OPENSSL, *options, wait=20)
            return server, program, self.truth(hosts[server], options), seen

        pairs = [(s, p) for s in SERVERS for p in PROGRAMS]
        with ThreadPoolExecutor(4) as pool:
            results = list(pool.map(one, pairs))
        words = set()
        for server, program, lock, seen in results:
            with self.subTest(server=server, program=program, lock=lock):
                if lock is None:
                    # They cannot talk at all. The answer must not be GOOD.
                    self.assertNotEqual(seen.returncode, 0, seen.stdout)
                    continue
                words.add(lock)
                self.assertIn(f"lock, {lock}.", seen.stdout)
                self.assertEqual(seen.returncode, 0 if "MLKEM" in lock else 1, seen.stdout)
        self.assertEqual(words, {"X25519MLKEM768", "X25519", "P-256", "that of TLS 1.2"}, "each kind of answer must come up")

        for name, host in hosts.items():
            self.assertEqual(self.peek("server", host, wait=20).returncode, 1 if name in ("old only", "TLS 1.2") else 0, name)


class Samples(Reader):
    """First messages of real programs. samples/list.json says where each one is from."""

    def test_real_programs(self):
        samples = json.loads((ROOT / "tests/samples/list.json").read_text())
        self.assertGreater(len(samples), 6)
        messages = [(ROOT / "tests/samples" / s["file"]).read_bytes() for s in samples]
        answers = self.program(*messages)
        for sample, message, answer in zip(samples, messages, answers, strict=True):
            with self.subTest(sample["from"]):
                self.assertEqual(answer, reference(1, message))
                if answer != "tls1.2":
                    self.assertEqual(answer.split(), [f"{g:04x}" for g in groups_in(message[5:])])
                self.assertEqual("11ec" in answer.split(), sample["new"])


if __name__ == "__main__":
    unittest.main()
