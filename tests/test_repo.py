"""The locked files in a git repo. Most repos here are small and made up, and no file in them has a real secret.

samples/locked.bundle has real files from sops, age and gpg. make_locked.sh makes it again. So these tests need only git and Perl."""

import base64
import gzip
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import unittest

from tests.helpers import PEEK, ROOT, SHELLS, Case

BUNDLE = ROOT / "tests/samples/locked.bundle"
NEW, OLD = "mlkem768x25519", "X25519"
INNER = "SOPS seals the values with an inner key, and a new list of keys does not"
REPAIR = "Repair it in this order: move to a new key. For SOPS, run sops rotate.\n  Then change the passwords"


def noise(size, seed=None):
    """Bytes without a meaning. The same seed gives the same ones."""
    return hashlib.shake_256(repr(seed).encode()).digest(size) if seed is not None else os.urandom(size)


def b64(data):
    return base64.b64encode(data).decode()


def armor(kind, data):
    text = b64(data)
    lines = "\n".join(text[i : i + 64] for i in range(0, len(text), 64))
    return f"-----BEGIN {kind}-----\n{lines}\n-----END {kind}-----\n"


def age(*locks, text=False, size=40, seed=None):
    """A file that looks like one of age, with these locks."""
    part = lambda *more: b64(noise(32, seed and (seed, *more)))[:43]  # noqa: E731
    lines = "".join(f"-> {lock} {part(lock, 1)}\n{part(lock, 2)}\n" for lock in locks)
    data = f"age-encryption.org/v1\n{lines}--- {part(3)}\n".encode() + noise(size, seed)
    return armor("AGE ENCRYPTED FILE", data) if text else data


def gpg(*kinds, end=b"\xd2\x2d\x01"):
    """The start of a PGP message, with one part for each key that opens it."""
    return b"".join(b"\x85\x01\x0c\x03" + noise(8) + bytes([kind]) + noise(258) for kind in kinds) + end + noise(44)


def seal(inner, name, value):
    """One sealed value of SOPS. After "sops rotate", the start value (iv) can be the same, but the seal (tag) is not."""
    iv, tag = b64(noise(32, (name, value))), b64(noise(16, (inner, name, value)))
    return f"ENC[AES256_GCM,data:{b64(noise(9, (inner, value)))},iv:{iv},tag:{tag},type:str]"


def key(text, *more):
    """One entry in the list of keys. "text" is the locked copy of the inner key."""
    return {**dict(more), "enc": text}


def gpg_key(*kinds, **more):
    return key(armor("PGP MESSAGE", gpg(*kinds, **more)))


def sops(inner, values, *locks, copies=0, form="yaml", kind="age"):
    """A file that looks like one of SOPS. For new copies of the same inner key, as "sops updatekeys" makes them, change "copies"."""
    keys = [
        lock if isinstance(lock, dict) else key(age(lock, text=True, seed=(inner, lock, copies)), ("recipient", "age1xyz"))
        for lock in locks
    ]
    body = {name: seal(inner, name, value) for name, value in values.items()}
    mac = seal(inner, "mac", (inner, repr(values)))  # each change gives it another start value too
    body["sops"] = {kind: keys, "lastmodified": "2026-01-01T00:00:00Z", "mac": mac, "version": "3.13.3"}
    if form == "json":
        return json.dumps(body)
    lines = [f"{name}: {value}" for name, value in body.items() if name != "sops"] + ["sops:", f"    {kind}:"]
    for entry in keys:
        for i, (name, value) in enumerate(entry.items()):
            value = "|\n" + re.sub("^", " " * 12, value.rstrip("\n"), flags=re.M) if "\n" in value else value
            lines.append(f"        {'- ' if i == 0 else '  '}{name}: {value}")
    lines += [f'    lastmodified: "{body["sops"]["lastmodified"]}"', f"    mac: {body['sops']['mac']}", "    version: 3.13.3"]
    return "\n".join(lines) + "\n"


def sealed(size=512, name="a", start=" "):
    """A manifest of Sealed Secrets, with a key of this many bytes."""
    value = b64(size.to_bytes(2, "big") + noise(size + 60))
    return f"kind: SealedSecret\nspec:\n  encryptedData:\n    {name}:{start}{value}\n"


ONE, TWO = {"a": "made-up-1"}, {"a": "made-up-1", "b": "made-up-2"}
CURRENT = {"current.age": age(NEW)}


@unittest.skipUnless(shutil.which("perl") and shutil.which("git"), "needs Perl and git")
class Repo(Case):
    def setUp(self):
        super().setUp()
        config = '[user]\nname = a\nemail = a@example.com\n[init]\ndefaultBranch = main\n[protocol "file"]\nallow = always\n'
        self.env = {"GIT_CONFIG_GLOBAL": self.write("config", config), "GIT_CONFIG_NOSYSTEM": "1"}
        self.repo = self.dir / "r"
        self.start()

    def git(self, *words, repo=None, stdin=None, **env):
        command = ["git", "-C", str(repo or self.repo), *map(str, words)]
        done = subprocess.run(command, env=os.environ | self.env | env, input=stdin, capture_output=True, check=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.decode(errors="replace").strip()

    def start(self, files=None):
        """A new repo. With files, it has one commit."""
        shutil.rmtree(self.repo, ignore_errors=True)
        self.repo.mkdir()
        self.git("init", "-q")
        self.day = 0
        return self.save(files) if files else None

    def save(self, files):
        """Write these files, and make a commit. None removes a file."""
        for name, data in files.items():
            path = os.path.join(os.fsencode(self.repo), os.fsencode(name))
            if data is None:
                os.unlink(path)
                continue
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as file:
                file.write(data if isinstance(data, bytes) else data.encode())
        self.git("add", "-A")
        return self.commit()

    def commit(self, *words):
        self.day += 1
        date = f"2026-01-{self.day:02}T12:00:00Z"
        self.git("commit", "-q", "--allow-empty", "-m", "x", *words, GIT_AUTHOR_DATE=date, GIT_COMMITTER_DATE=date)
        return self.git("rev-parse", "HEAD")

    def clone(self, *words, source=None):
        copy = self.dir / "copy"
        shutil.rmtree(copy, ignore_errors=True)
        subprocess.run(
            ["git", "clone", "-q", *words, source or f"file://{self.repo}", copy],
            env=os.environ | self.env,
            check=True,
            capture_output=True,
        )
        return copy

    def look(self, want, *texts, commit=None, repo=None, never=(), **more):
        done = self.peek("repo", repo or self.repo, *([commit] if commit else []), **(self.env | more))
        self.check(want, done, *texts)
        for text in never:
            self.assertNotIn(text, done.stdout)
        answer = ("\n" + done.stdout).rpartition(f"\n{want}: ")[2]
        self.assertLessEqual(max(len(line.replace(str(self.dir), "")) for line in answer.splitlines()), 80, answer)
        return done.stdout

    def each(self, want, cases, start=""):
        """Each case is a file in its own folder, next to one with a new lock. Its line must have this text."""
        self.start(CURRENT | {f"{i}/{name}": data for i, (_, name, data, _) in enumerate(cases)})
        seen = self.look(want, "\n  GOOD  current.age: new lock, ML-KEM\n")
        for i, (what, name, _, text) in enumerate(cases):
            with self.subTest(what):
                self.assertIn(f"\n  {want:<4}  {i}/{name}: {start}{text}\n", seen)
        self.assertEqual(len(re.findall("^  (GOOD|BAD|STOP) ", seen, re.M)), len(cases) + 1)


class OneFile(Repo):
    def test_an_old_lock(self):
        two = age(NEW, text=True) + "\n" + age(OLD, text=True)
        value = b64(b"\2\0" + noise(560))
        lines = {wide: "\n".join(f"      {value[i : i + wide]}" for i in range(0, len(value), wide)) for wide in (76, 64, 40, 20)}
        small = f"kind: SealedSecret\nspec:\n  encryptedData:\n    a: {b64(bytes([0, 128]) + noise(145))}\n"
        in_json = json.dumps({"kind": "SealedSecret", "spec": {"encryptedData": {"a": value}}}, indent=1)
        comment = re.sub("^", "# ", age(OLD, text=True), flags=re.M)
        self.each(
            "BAD",
            [
                ("SOPS", "app.yaml", sops("k", ONE, OLD), "old lock, X25519"),
                ("SOPS in one line of JSON", "app.json", sops("k", ONE, OLD, form="json"), "old lock, X25519"),
                ("both locks", "app.yaml", sops("k", ONE, OLD, NEW), "old lock, X25519"),
                ("the new one first", "app.yaml", sops("k", ONE, NEW, OLD), "old lock, X25519"),
                ("the second part of a YAML file", "app.yaml", sops("k", ONE, NEW) + "---\n" + sops("l", ONE, OLD), "old lock, X25519"),
                ("SOPS with RSA of gpg", "app.yaml", sops("k", ONE, gpg_key(1), kind="pgp"), "old lock, PGP"),
                ("two keys of gpg", "app.yaml", sops("k", ONE, gpg_key(8, 18), kind="pgp"), "old lock, PGP"),
                ("SOPS and an old block of age", "app.yaml", sops("k", ONE, NEW) + age(OLD, text=True), "old lock, X25519"),
                (
                    "SOPS and eyaml",
                    "app.yaml",
                    "b: ENC[PKCS7,MIIBeQYJKoZIhvcNAQcDoIIBajCC]\n" + sops("k", ONE, NEW),
                    "old lock, RSA of eyaml",
                ),
                ("one of two groups is enough", "app.yaml", sops("k", ONE, OLD, NEW) + "    shamir_threshold: 1\n", "old lock, X25519"),
                (".age", "key.age", age(OLD), "old lock, X25519"),
                ("an SSH key", "key.age", age("ssh-ed25519"), "old lock, ssh-ed25519"),
                ("an RSA key", "key.age", age("ssh-rsa"), "old lock, ssh-rsa"),
                *((f"the lock {lock}", "key.age", age(lock), f"old lock, {lock}") for lock in ("piv-p256", "p256tag", "p256tagv2")),
                *((f"the lock {lock}", "key.age", age(lock), f"old lock, {lock}") for lock in ("tpm-ecc", "tlock", "ledger-k256")),
                ("age with both locks", "key.age", age(NEW, OLD), "old lock, X25519"),
                ("another name", "archive.bin", age(OLD), "old lock, X25519"),
                ("a file in a tar file", "all.tar", b"key.age".ljust(512, b"\0") + age(OLD), "old lock, X25519"),
                ("the same with many locks", "all.tar", b"key.age".ljust(512, b"\0") + age(*[NEW] * 900, OLD), "old lock, X25519"),
                ("a big file", "big.age", age(OLD, size=2_500_000), "old lock, X25519"),
                ("a big file of text", "big.asc", age(OLD, text=True, size=2_500_000), "old lock, X25519"),
                ("two blocks, the second one old", "notes.md", two, "old lock, X25519"),
                ("a block in JSON", "a.json", json.dumps({"a": two}), "old lock, X25519"),
                ("a block in JSON in JSON", "a.json", json.dumps({"a": json.dumps({"b": age(OLD, text=True)})}), "old lock, X25519"),
                ("a block in JSON of .NET", "a.json", json.dumps({"a": age(OLD, text=True)}).replace("+", "\\u002B"), "old lock, X25519"),
                ("a block in a comment", "a.sh", "#!/bin/sh\n" + comment, "old lock, X25519"),
                ("a block of Windows", "a.txt", age(OLD, text=True).replace("\n", "\r\n"), "old lock, X25519"),
                ("a block with two bytes for each letter", "a.txt", age(OLD, text=True).encode("utf-16"), "old lock, X25519"),
                ("a Secret of Kubernetes", "s.yaml", f"kind: Secret\ndata:\n  a: {b64(age(OLD))}\n", "old lock, X25519"),
                ("a block in a Secret", "s.yaml", f"kind: Secret\ndata:\n  a: {b64(age(OLD, text=True).encode())}\n", "old lock, X25519"),
                ("SOPS in a Secret", "s.yaml", f"kind: Secret\ndata:\n  a: {b64(sops('k', ONE, OLD).encode())}\n", "old lock, X25519"),
                ("Sealed Secrets", "s.yaml", sealed(), "old lock, RSA of Sealed Secrets"),
                ("a short value with a key of 1024 bits", "s.yaml", small, "old lock, RSA of Sealed Secrets"),
                (
                    "the same in short lines",
                    "s.yaml",
                    re.sub(r"([\w+/]{60})", r"\1\n      ", small.replace("a: ", "a: |-\n      ")),
                    "old lock, RSA of Sealed Secrets",
                ),
                ("a key of 2048 bits", "s.yaml", sealed(256), "old lock, RSA of Sealed Secrets"),
                ("the value on the next line", "s.yaml", sealed(start=" >-\n      "), "old lock, RSA of Sealed Secrets"),
                *(
                    (
                        f"the value in lines of {wide} letters",
                        "s.yaml",
                        f"kind: SealedSecret\nspec:\n  encryptedData:\n    a: |-\n{text}\n",
                        "old lock, RSA of Sealed Secrets",
                    )
                    for wide, text in lines.items()
                ),
                ("a comment", "s.yaml", sealed().replace("Data:", "Data: # by a tool"), "old lock, RSA of Sealed Secrets"),
                ("Sealed Secrets in JSON", "s.json", in_json, "old lock, RSA of Sealed Secrets"),
                ("Sealed Secrets in JSON of PHP", "s.json", in_json.replace("/", "\\/"), "old lock, RSA of Sealed Secrets"),
                ("eyaml", "common.eyaml", "password: ENC[PKCS7,MIIBeQYJKoZIhvcNAQcDoIIBajCC]\n", "old lock, RSA of eyaml"),
                ("dotenvx", ".env", 'DOTENV_PUBLIC_KEY="03aa"\nA="encrypted:BD0a"\n', "old lock, secp256k1 of dotenvx"),
                ("dotenvx with a space", ".env", 'DOTENV_PUBLIC_KEY="03aa"\nA= encrypted:BD0a\n', "old lock, secp256k1 of dotenvx"),
                *(
                    (
                        f"dotenvx without the public key: {start}",
                        ".env",
                        f"{start}encrypted:{b64(bytes([4]) + noise(110))}\n",
                        "old lock, secp256k1 of dotenvx",
                    )
                    for start in ('A="', "A=", "export A = ")
                ),
                (
                    "ejson",
                    "a.ejson",
                    json.dumps({"a": f"EJ[1:{b64(noise(32))}:{b64(noise(24))}:{b64(noise(30))}]"}),
                    "old lock, X25519 of ejson",
                ),
            ],
        )

    def test_a_lock_that_we_cannot_judge(self):
        cloud = key(b64(noise(120)), ("arn", "arn:aws:kms:us-east-1:000000000000:key/x"))
        # In base64, the same words look different for each place in a group of three bytes. Here only one value has them
        one_value = sops("k", ONE, cloud, kind="kms").replace("mac: ENC", "mac: ").encode()
        secrets = [f"kind: Secret\ndata:\n  a: {b64(b'#' * i + one_value)}\n  b: eA==\n" for i in range(3)]
        # The end of a line can be in the middle of these words
        lines = [re.sub(f"(.{{1,{size}}})", r"    \1\n", b64(b"#" * start + one_value)) for size in (64, 76) for start in (0, 42)]
        secrets += [f"kind: Secret\ndata:\n  a: |\n{text}" for text in lines]
        mime = b"\x30\x82\x01\x79\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x03\xa0" + noise(90)
        both = sops("k", ONE, OLD, NEW).replace("    age:", "    shamir_threshold: 2\n    age:")
        block, message, chart = age(NEW, text=True), armor("PGP MESSAGE", gpg(1)), b64(b"\2\0" + noise(560, "chart"))
        other, broken = "a key of a cloud, or one that I do not know", "an age file that I cannot read"
        short = armor("PGP MESSAGE", b"\x84\x5e\x03" + noise(8) + b"\x12" + noise(84) + b"\xd2\x3d" + noise(60))
        eyaml = "password: ENC[PKCS7,MIIBeQYJKoZIhvcNAQcDoIIBajCC]"  # the script reads a big file in parts, and this is on an edge
        self.each(
            "STOP",
            [
                ("a cloud key", "app.yaml", sops("k", ONE, cloud, kind="kms"), other),
                ("a cloud key next to a new lock", "app.yaml", sops("k", ONE, NEW, cloud), other),
                *((f"a cloud key in a Secret, {i}", "s.yaml", secret, other) for i, secret in enumerate(secrets)),
                ("a Secret in a big file", "all.yaml", "\n" * 2_500_000 + secrets[0], "a lock in a file over 2 MB"),
                (
                    "a cloud of another company",
                    "app.yaml",
                    sops("k", ONE, NEW) + "    hckms:\n        - key_id: x\n          enc: bWFkZQ\n",
                    other,
                ),
                ("an empty copy", "app.yaml", sops("k", ONE, NEW, key('""')), other),
                ("groups", "app.yaml", both, "groups of old and new keys"),
                ("SOPS without its keys", "app.yaml", sops("k", ONE, NEW).split("sops:")[0], "SOPS without its keys"),
                ("a new kind of gpg key and one that we do not know", "app.yaml", sops("k", ONE, gpg_key(8, 99), kind="pgp"), "PGP"),
                *((f"the lock {lock}", "key.age", age(lock), f"age with {lock}") for lock in ("piv-p999", "p256mlkem768tag", "yubikey")),
                *((f"the lock {lock}", "key.age", age(lock), f"age with {lock}") for lock in ("gpg-v1", "resign-pkesk-v1")),
                ("a new lock and another one", "key.age", age(NEW, "other"), "age with other"),
                ("age without a lock", "key.age", age(), broken),
                ("only a false lock", "key.age", age("x-grease"), broken),
                ("another version of age", "key.age", age(NEW).replace(b"org/v1", b"org/v2"), broken),
                ("half a file of age", "key.age", age(NEW)[:50], broken),
                ("a block that is not whole", "a.txt", block + block.replace("YWdl", "YWd"), broken),
                ("a block in short lines", "a.txt", re.sub(r"([\w+/]{20})", r"\1\n", block), broken),
                ("the same without its first line", "a.txt", re.sub(r"([\w+/]{20})", r"\1\n", b64(age(OLD))), broken),
                ("a short PGP message in short lines", "a.txt", re.sub(r"([\w+/]{20})", r"\1\n", short), "PGP"),
                ("git-crypt", "a.env", b"\0GITCRYPT\0abc", "git-crypt"),
                ("a PGP message", "a.asc", message, "PGP"),
                ("a PGP message in a Secret", "s.yaml", f"data:\n  a: {b64(message.encode())}\n", "PGP"),
                ("a PGP file with a passphrase", "a.gpg", b"\x8c\x0d\x04\x09\x03\x02" + noise(60), "PGP"),
                *(  # The first two are from gpg 2.4, without and with "--force-aead". The last one is from the standard of 2024
                    (f"one with another name, {start[2]}", "backup", start + noise(60), "PGP")
                    for start in (b"\x8c\x0d\x04\x09\x03\x0a", b"\x8c\x4d\x05\x09\x02\x03\x0a", b"\xc3\x3c\x06\x1a\x09\x02\x14\x04")
                ),
                ("a PGP message in lines that differ", "a.txt", re.sub(r"([\w+/]{9})", r"\1\n", message), "PGP"),
                ("the first part of a PGP message", "a.asc", message.replace("MESSAGE-", "MESSAGE, PART 1/2-", 1), "PGP"),
                ("a PGP file with a passphrase and a name of Windows", "A.GPG", b"\x8c\x0d\x04\x09\x03\x02" + noise(60), "PGP"),
                ("a PGP file with another name", "backup", gpg(1), "PGP"),
                ("one of the standard of 2024", "backup", b"\xc1\x55\x06\x21\x06" + noise(32) + b"\x19" + noise(90), "PGP"),
                ("git-secret", "a.txt.secret", b"\xc1\xc0\x4c\x03" + noise(300), "PGP"),
                (
                    "one more key of gpg, in a form that we do not know",
                    "app.yaml",
                    sops("k", ONE, gpg_key(8, end=b"\x87\3"), kind="pgp"),
                    "PGP",
                ),
                ("eyaml with gpg", "a.eyaml", f"a: ENC[GPG,{b64(gpg(1))}]\n", "eyaml with GPG"),
                ("eyaml with a cloud", "a.eyaml", f"a: ENC[GKMS,{b64(noise(90))}]\n", "eyaml with GKMS"),
                ("S/MIME", "a.p7m", mime, "S/MIME"),
                ("S/MIME as text", "a.pem", armor("CMS", mime), "S/MIME"),
                ("a value for a Helm chart", "values.yaml", f"password: {chart}\n", "a value that looks like Sealed Secrets"),
                ("Git LFS", "db.age", "version https://git-lfs.github.com/spec/v1\noid sha256:0\nsize 9\n", "a file in Git LFS"),
                ("ejson in Git LFS", "a.ejson", "version https://git-lfs.github.com/spec/v1\noid sha256:1\nsize 9\n", "a file in Git LFS"),
                (
                    "the old name of Git LFS",
                    "db.age",
                    "version https://hawser.github.com/spec/v1\noid sha256:0\nsize 9\n",
                    "a file in Git LFS",
                ),
                ("the first name of Git LFS", "db.age", "version http://git-media.io/v/2\noid sha256:0\nsize 9\n", "a file in Git LFS"),
                ("the end of a big file", "all.yaml", "\n" * 2_500_000 + sealed(), "a lock in a file over 2 MB"),
                *(
                    (
                        f"{what} in the middle of a big file",
                        "all.txt",
                        "\n" * 2_999_985 + text + "\n" * 2_500_000,
                        "a lock in a file over 2 MB",
                    )
                    for what, text in (
                        ("eyaml", eyaml),
                        ("PGP", message),
                        ("ejson", f'"a": "EJ[1:{b64(noise(32))}:{b64(noise(24))}:{b64(noise(40))}]"'),
                        ("dotenvx", f'A="encrypted:B{b64(noise(120))}"\n'),
                    )
                ),
            ],
            start="I cannot judge its lock: ",
        )

    def test_a_file_that_is_not_locked(self):
        crd = "kind: CustomResourceDefinition\nspec:\n  names:\n    kind: SealedSecret\n  schema:\n    encryptedData:\n      type: object\n"
        example = age(OLD, size=0).decode() + "[here comes the locked text of the file]\n"
        cases = (
            ("a text about SOPS", "notes.txt", "Write sops, then ENC[AES256_GCM,data:abc,iv:x,tag:y,type:str]\n"),
            ("an example of Sealed Secrets", "README.md", "kind: SealedSecret\nspec:\n  encryptedData:\n    a: AgBy...\n"),
            ("the file that defines Sealed Secrets", "crd.yaml", crd),
            ("a text about age", "format.md", "# How age works\n\n" + example),
            ("a file of dotenvx without a password", ".env", "DOTENV_PUBLIC_KEY=03aa\nA=1\n"),
            ("a public key of gpg", "docker.gpg", b"\x99\x01\x0d\x04" + noise(300)),
            ("source code with the words", "a.py", 'BEGIN = "-----BEGIN PGP MESSAGE-----"\nAGE = "-----BEGIN AGE ENCRYPTED FILE-----"\n'),
            ("a picture in Git LFS", "a.png", "version https://git-lfs.github.com/spec/v1\noid sha256:0\nsize 9\n"),
            ("a text about Git LFS", "lfs.age.txt", "version https://git-lfs is the start of its files\n"),
            ("the big text of a program", "a.js", "x" * 2_500_000),
            ("an empty file", "empty", b""),
            ("words of Sealed Secrets and long paths", "paths.md", crd + "platform/base/databases/customers\n" * 9),
        )
        self.start(CURRENT | {name: data for _, name, data in cases})
        seen = self.look("GOOD", "GOOD: the one locked file here has", "This repo keeps 1 file in Git LFS, and I did not read it.")
        for what, name, _ in cases:
            with self.subTest(what):
                self.assertNotIn(name, seen)
        # Two versions of one file count once, also when the file is only in git history.
        self.save({"a.png": cases[7][2].replace("size 9", "size 8"), "b.png": cases[7][2].replace("size 9", "size 7")})
        self.save({"a.png": None})
        self.look("GOOD", "This repo keeps 2 files in Git LFS, and I did not read them.")

    def test_a_new_lock(self):
        public = "info_unencrypted:\n  recipient: age1xyz\n  enc: x\n"
        self.each(
            "GOOD",
            [
                ("SOPS", "app.yaml", sops("k", ONE, NEW), "new lock, ML-KEM"),
                ("SOPS in one line of JSON", "app.json", sops("k", ONE, NEW, form="json"), "new lock, ML-KEM"),
                ("a field of the app with an old public key", "app.yaml", public + sops("k", ONE, NEW), "new lock, ML-KEM"),
                ("a field of the app with the name enc", "app.yaml", sops("k", {"enc": "made-up"}, NEW), "new lock, ML-KEM"),
                ("the same after the keys", "app.yaml", sops("k", ONE, NEW) + f"enc: {seal('k', 'enc', 'x')}\n", "new lock, ML-KEM"),
                (
                    "a clear field with that name",
                    "app.json",
                    '{"enc": "utf-8", ' + sops("k", ONE, NEW, form="json")[1:],
                    "new lock, ML-KEM",
                ),
                ("SOPS with a new kind of gpg key", "app.yaml", sops("k", ONE, gpg_key(8), kind="pgp"), "new lock, ML-KEM"),
                ("two groups, both new", "app.yaml", sops("k", ONE, NEW, NEW) + "    shamir_threshold: 2\n", "new lock, ML-KEM"),
                ("age as text", "key.age", age(NEW, text=True), "new lock, ML-KEM"),
                ("a new hardware key", "key.age", age("mlkem768p256tag"), "new lock, ML-KEM"),
                ("a newer one", "key.age", age("mlkem768p256tagv2"), "new lock, ML-KEM"),
                ("a big file", "big.age", age(NEW, size=3_000_000), "new lock, ML-KEM"),
                ("a false lock next to it", "key.age", age(NEW, "7x-grease"), "new lock, ML-KEM"),
                ("a passphrase", "key.age", age("scrypt"), "a passphrase"),
            ],
        )

    def test_real_files(self):
        """Files of sops, age and gpg, in each format that sops has."""
        inner = "new lock, but git history has its inner key under X25519"
        past = "new lock, but git history has it with X25519 (2026-01-01)"
        for story, want, text, count in (
            ("old", "BAD", "old lock, X25519", 5),
            ("updatekeys", "BAD", inner, 5),
            ("password", "BAD", inner, 4),
            ("rotated", "STOP", past, 5),
            ("ready", "STOP", past, 5),
            ("new", "GOOD", "new lock, ML-KEM", 5),
            ("two", "BAD", "old lock, X25519", 2),
            ("groups", "STOP", "I cannot judge its lock: groups of old and new keys", 2),
            ("age", "BAD", "old lock, ", 4),
            ("gpg-default", "BAD", "old lock, PGP", 1),
            ("gpg-default-file", "STOP", "I cannot judge its lock: PGP", 1),
            ("gpg-pqc", "GOOD", "new lock, ML-KEM", 1),
            ("gpg-pqc-file", "STOP", "I cannot judge its lock: PGP", 1),
        ):
            with self.subTest(story):
                seen = self.look(want, repo=self.clone("--single-branch", "--branch", story, source=str(BUNDLE)))
                self.assertEqual(len(re.findall(rf"^  {want} +\S+: {re.escape(text)}", seen, re.M)), count, seen)
        repo = self.clone("--single-branch", "--branch", "ready", source=str(BUNDLE))
        self.look("GOOD", "GOOD: all 5 locked files here have only new locks, since that commit.", repo=repo, commit="HEAD~1")
        # In the last commit, sops locked all of app.txt again with another inner key. That does not look like "sops rotate".
        unsure = "STOP  app.txt: new lock, but I cannot see that you ran sops rotate"
        self.look("STOP", unsure, "4 of 5 locked files still have a value from before that commit.", repo=repo, commit="HEAD")


class History(Repo):
    def moved(self, *more):
        """A repo that moved to a new lock in the right way, but did not change its two passwords. The result is that commit."""
        self.start({"app.yaml": sops("k", TWO, OLD)})
        return self.save({"app.yaml": sops("l", TWO, NEW)})

    def test_the_same_inner_key(self):
        row = "BAD   app.yaml: new lock, but git history has its inner key under X25519"
        self.start({"app.yaml": sops("k", TWO, OLD)})
        self.save({"app.yaml": sops("k", TWO, NEW)})
        self.look(
            "BAD",
            row,
            "BAD: an old lock opens 1 of 1 locked files here.",
            INNER,
            REPAIR,
            "RSA and elliptic-curve protection for file keys.",
        )
        # A new password does not help, because the inner key did not change
        first = self.save({"app.yaml": sops("k", {"a": "new", "b": "made-up-2"}, NEW)})
        self.look("BAD", row)
        self.look("BAD", row, commit=first)
        # Not one seal is the same as in the old version. But the copy of the inner key is
        second = self.save({"app.yaml": sops("k", {"a": "new", "b": "too"}, NEW)})
        self.look("BAD", row)
        self.look("BAD", row, commit=second)
        self.save({"app.yaml": None, "prod.yaml": sops("k", {"a": "new", "b": "too"}, NEW)})
        self.look("BAD", row.replace("app", "prod"), commit=second)
        self.save({"prod.yaml": sops("l", {"a": "new", "b": "too"}, NEW)})
        self.look(
            "STOP",
            "GOOD  prod.yaml: new lock, ML-KEM",
            "STOP  app.yaml: not locked here now, but git history has it with X25519",
            never=["BAD  "],
        )

    def test_a_new_name_first(self):
        self.start({"app.yaml": sops("k", ONE, OLD)})
        self.save({"app.yaml": None, "prod.yaml": sops("k", ONE, OLD)})
        self.save({"prod.yaml": sops("k", ONE, NEW)})
        self.look(
            "BAD",
            "BAD   prod.yaml: new lock, but git history has its inner key under X25519",
            "STOP  app.yaml: not locked here now",
            "I could not judge 1 more.",
        )

    def test_a_copy_of_the_file(self):
        """An old lock on a copy opens this file too."""
        self.start({"app.yaml": sops("k", ONE, NEW), "copy.yaml": sops("k", ONE, OLD)})
        self.look(
            "BAD", "BAD   app.yaml: new lock, but git history has its inner key under X25519", "BAD   copy.yaml: old lock", "opens 2 of 2"
        )

    def test_a_cloud_key_in_the_past(self):
        cloud = key(b64(noise(120)), ("arn", "arn:aws:kms:x"))
        self.start({"app.yaml": sops("k", ONE, cloud, kind="kms")})
        mark = self.save({"app.yaml": sops("k", ONE, NEW)})
        row = "STOP  app.yaml: I cannot judge its lock in git history: a key of a cloud, or one that I do not know"
        self.look("STOP", row, "STOP: I cannot judge the lock of 1 file.")
        self.look("STOP", "STOP  app.yaml: it still has a value from before that commit", commit=mark)
        self.save({"app.yaml": sops("k", {"a": "new"}, NEW)})  # the inner key did not change
        self.look("STOP", row, commit=mark)
        self.save({"app.yaml": sops("l", {"a": "new"}, NEW)})
        self.save({"app.yaml": sops("l", {"a": "newer"}, NEW)})
        self.look("STOP", row)
        self.look("GOOD", commit=self.git("rev-parse", "HEAD~1"))
        self.save({"app.yaml": None, **CURRENT})
        self.look(
            "STOP",
            "STOP  app.yaml: not locked here now, and I cannot judge its lock in git history",
            "STOP: I cannot judge the lock of 1 file.",
        )

    def test_a_cloud_key_now_and_an_old_lock_before(self):
        """The lock of today is not a new one. It is one that we cannot judge."""
        cloud = key(b64(noise(120)), ("arn", "arn:aws:kms:x"))
        today = "app.yaml: I cannot judge its lock of today, and"
        old, unsure = {"app.yaml": sops("k", ONE, OLD)}, "I cannot judge the lock of 1 file."
        self.start(old)
        self.save({"app.yaml": sops("k", ONE, cloud, kind="kms")})
        self.look("BAD", f"BAD   {today} git history has its inner key under X25519", "BAD: an old lock opens 1 of 1", never=[unsure])
        self.start(old)
        self.save({"app.yaml": sops("l", {"a": "new"}, cloud, kind="kms")})
        self.look("STOP", f"STOP  {today} git history has it with X25519 (", "STOP: an old lock opens 1 file in git history.", unsure)

    def test_all_steps(self):
        mark = self.moved()
        text = (
            "STOP: an old lock opens 1 file in git history.",
            "run sops rotate first",
            "before sops rotate is still open",
            "sh peek.sh repo DIR COMMIT",
        )
        self.look("STOP", "STOP  app.yaml: new lock, but git history has it with X25519 (2026-01-01)", *text)
        kept = "STOP: 1 of 1 locked files still have a value from before that commit."
        self.look("STOP", kept, "Change each password", "SOPS locks comments too.", commit=mark)
        self.save({"app.yaml": sops("l", {"a": "new", "b": "made-up-2"}, NEW)})
        self.look("STOP", kept, commit=mark)
        self.save({"app.yaml": sops("l", {"a": "new", "b": "too"}, NEW)})
        self.look("STOP", *text)
        note = "I cannot see if each new value is also a new password. If one is not,\n  an old lock in git history still opens it."
        self.look("GOOD", "GOOD: the one locked file here has only new locks, since that commit.", note, commit=mark)
        self.look("GOOD", commit=mark[:8])

    def test_a_new_inner_key_is_not_a_new_password(self):
        """After that commit, only "sops rotate" ran. Each seal is another one, but the start value of a value stays."""
        self.start({"app.yaml": sops("k", TWO, OLD)})
        mark = self.save({"app.yaml": sops("k", TWO, NEW)})
        self.save({"app.yaml": sops("l", TWO, NEW)})
        self.look("STOP", "STOP  app.yaml: it still has a value from before that commit", commit=mark)
        self.save({"app.yaml": sops("l", {"a": "new", "b": "made-up-2"}, NEW)})
        self.look("STOP", "STOP  app.yaml: it still has a value from before that commit", commit=mark)
        repo = self.clone("--single-branch", "--branch", "rotated", source=str(BUNDLE))  # the same with real files
        seen = self.look("STOP", repo=repo, commit="HEAD~1")
        self.assertEqual(seen.count("it still has a value from before that commit"), 5, seen)

    def test_a_new_name_does_not_hide_an_old_password(self):
        mark = self.moved()
        self.save({"app.yaml": None, "prod.yaml": sops("l", TWO, NEW)})
        self.look("STOP", "STOP  prod.yaml: it still has a value from before that commit", commit=mark)
        # The new name, the new lock and the new inner key came in one step. After it, no password changed
        self.start({"app.yaml": sops("k", TWO, OLD)})
        mark = self.save({"app.yaml": None, "prod.yaml": sops("l", TWO, NEW)})
        self.look("STOP", "STOP  prod.yaml: it still has a value from before that commit", commit=mark)
        self.save({"prod.yaml": None, "live.yaml": sops("m", TWO, NEW)})
        self.look("STOP", "STOP  live.yaml: it still has a value from before that commit", commit="HEAD")
        self.save({"live.yaml": sops("m", {"a": "new", "b": "too"}, NEW)})
        self.look("GOOD", commit="HEAD~1")

    def test_a_file_that_went_away_can_have_the_same_password(self):
        """Nothing in git connects two files with other names. So if an old one went away, each value must be new after that commit."""
        row = "STOP  b.age: it has a value from before that commit, and an old file that went away can have it too"
        first, other = {"a.age": age(OLD)}, {"a.age": age(OLD), "b.age": age(NEW)}
        steps = (
            ("one step", [first, {"a.age": None, "b.age": age(NEW)}]),
            ("two steps", [first, {"b.age": age(NEW)}, {"a.age": None}]),
            ("the old one goes first", [first, {"a.age": None}, {"b.age": age(NEW)}]),
            ("in place of a file that is there already", [other, {"a.age": None, "b.age": age(NEW)}]),
            ("two new names", [first, {"a.age": None, "c.age": age(NEW)}, {"c.age": None, "b.age": age(NEW)}]),
            ("it does not have a lock now", [first, {"a.age": "x", "b.age": age(NEW)}]),
            ("it was in clear text for a while", [first, {"a.age": "x", "b.age": age(NEW)}, {"a.age": age(NEW)}]),
            ("from SOPS to age", [{"a.yaml": sops("k", ONE, OLD)}, {"b.age": age(NEW)}, {"a.yaml": None}]),
            ("a lock that we do not know", [{"a.age": age("other")}, {"a.age": None, "b.age": age(NEW)}]),
        )
        for what, saves in steps:
            with self.subTest(what):
                self.start()
                for files in saves:
                    self.save(files)
                self.look(
                    "STOP", row, " locked files have a value from before that commit.\n  A file with an old lock went away", commit="HEAD"
                )
                again = "a.age" in saves[-1] and saves[-1]["a.age"] not in (None, "x")
                self.save({"b.age": age(NEW)} | ({"a.age": age(NEW)} if again else {}))
                self.look("GOOD", commit="HEAD~1")
        with self.subTest("only one of two passwords is new"):
            self.start({"a.age": age(OLD)})
            self.save({"a.age": None, "b.yaml": sops("k", TWO, NEW)})
            self.save({"b.yaml": sops("k", {"a": "new", "b": "made-up-2"}, NEW)})
            self.look("STOP", row.replace("b.age", "b.yaml"), commit="HEAD~1")
            self.save({"b.yaml": sops("k", {"a": "new", "b": "too"}, NEW)})
            self.look("GOOD", commit="HEAD~2")
        with self.subTest("the old file is still on another branch"):
            self.start(CURRENT)
            self.git("checkout", "-q", "-b", "side")
            self.save({"a.age": age(OLD)})
            mark = self.git("rev-parse", "HEAD")
            self.git("checkout", "-q", "main")
            self.look("STOP", row.replace("b.age", "current.age"), commit=mark)
        with self.subTest("no old file went away"):
            self.start({"a.age": age(OLD), "b.age": age(NEW)})
            mark = self.save({"a.age": age(NEW)})
            self.save({"a.age": age(NEW)})
            self.look("GOOD", "GOOD  b.age", commit=mark)
        with self.subTest("the file that went away had a new lock"):
            self.start({"a.age": age(NEW), "b.age": age(NEW)})
            self.save({"a.age": None})
            self.look("GOOD", "GOOD  b.age", commit="HEAD")

    def test_another_file_in_place_of_the_old_one(self):
        """After that commit, somebody copied a file over it. That file is older than the commit, so its password is not a new one."""
        row = "STOP  prod.{0}: it still has a value from before that commit"
        for kind, old, new, other in (
            ("age", age(OLD), age(NEW), age(NEW)),
            ("yaml", sops("k", ONE, OLD), sops("l", ONE, NEW), sops("s", {"a": "the same, but sealed on its own"}, NEW)),
        ):
            with self.subTest(kind):
                prod, staging = f"prod.{kind}", f"staging.{kind}"
                self.start({staging: other})
                self.save({prod: old})
                mark = self.save({prod: new})
                self.save({prod: other})
                self.look("STOP", row.format(kind), f"GOOD  {staging}", "STOP: 1 of 2 locked files still have", commit=mark)
                self.save({prod: age(NEW) if kind == "age" else sops("s", {"a": "new"}, NEW)})
                self.look("GOOD", commit=mark)

    def test_two_locked_values_in_one_file(self):
        """Each value of this file is an age file of its own. One new password does not make the other one new."""

        def both(*values):
            return "".join(f"{name}: |\n" + re.sub("^", "  ", value, flags=re.M) + "\n" for name, value in zip("ab", values, strict=True))

        mail = age(NEW, text=True)
        self.start({"app.yaml": both(age(OLD, text=True), age(OLD, text=True))})
        mark = self.save({"app.yaml": both(age(NEW, text=True), mail)})
        self.save({"app.yaml": both(age(NEW, text=True), mail)})
        self.look("STOP", "STOP  app.yaml: it still has a value from before that commit", commit=mark)
        self.save({"app.yaml": both(age(NEW, text=True), age(NEW, text=True))})
        self.look("GOOD", commit=mark)

    def test_an_old_file_moves_and_another_one_takes_its_name(self):
        """All in one commit. The old contents are in the new name, but git shows only that app.yaml changed."""
        row = "STOP  moved.yaml: new lock, but I cannot see that you ran sops rotate"
        for inner, value in ("k", {"a": "2"}), ("l", ONE):  # without "sops rotate", and with it
            with self.subTest(inner):
                self.start({"app.yaml": sops("k", ONE, OLD)})
                self.save({"moved.yaml": sops(inner, value, NEW), "app.yaml": sops("x", {"b": "1"}, NEW)})
                mark = self.save({"app.yaml": sops("y", {"b": "1"}, NEW)})
                self.save({"moved.yaml": sops(inner, {"a": "3"}, NEW), "app.yaml": sops("y", {"b": "2"}, NEW)})
                if inner == "k":
                    self.look("STOP", row, "GOOD  app.yaml", commit=mark)
                    mark = self.save({"moved.yaml": sops("m", {"a": "3"}, NEW)})
                    self.save({"moved.yaml": sops("m", {"a": "4"}, NEW), "app.yaml": sops("y", {"b": "3"}, NEW)})
                self.look("GOOD", commit=mark)
        with self.subTest("two files change their names"):
            self.start({"app.yaml": sops("k", ONE, OLD), "moved.yaml": sops("x", {"b": "1"}, NEW)})
            self.save({"moved.yaml": sops("k", {"a": "2"}, NEW), "app.yaml": sops("x", {"b": "1"}, NEW)})
            mark = self.save({"app.yaml": sops("y", {"b": "1"}, NEW)})
            self.save({"moved.yaml": sops("k", {"a": "3"}, NEW), "app.yaml": sops("y", {"b": "2"}, NEW)})
            self.look("STOP", row, "GOOD  app.yaml", commit=mark)
        with self.subTest("a new file next to the right steps"):  # it can be a copy of the old one, with another password
            self.start({"app.yaml": sops("k", ONE, OLD)})
            self.save({"app.yaml": sops("k", ONE, NEW), "z.yaml": sops("z", {"z": "1"}, NEW)})
            mark = self.save({"app.yaml": sops("l", ONE, NEW)})
            self.save({"app.yaml": sops("l", {"a": "new"}, NEW), "z.yaml": sops("z", {"z": "2"}, NEW)})
            self.look("STOP", row.replace("moved", "z"), "GOOD  app.yaml", commit=mark)
            mark = self.save({"z.yaml": sops("y", {"z": "2"}, NEW)})
            self.save({"app.yaml": sops("l", {"a": "newer"}, NEW), "z.yaml": sops("y", {"z": "3"}, NEW)})
            self.look("GOOD", commit=mark)

    def test_a_password_that_is_older_than_sops_rotate(self):
        """The wrong order: a new list of keys, then a new password, then "sops rotate". The old inner key opens that password."""
        row = "STOP  app.yaml: it has a value from before you ran sops rotate"
        first = self.start({"app.yaml": sops("k", ONE, OLD)})
        second = self.save({"app.yaml": sops("k", ONE, NEW)})
        self.save({"app.yaml": sops("k", {"a": "new"}, NEW)})
        self.save({"app.yaml": sops("l", {"a": "new"}, NEW)})
        for mark in first, second:
            self.look("STOP", row, "STOP: 1 of 1 locked files have a value from before you ran sops rotate.", commit=mark)
        self.save({"app.yaml": sops("l", {"a": "newer"}, NEW)})
        self.look("GOOD", commit="HEAD~1")
        # The new list of keys and the new password came in one step. Not one seal or key is the same, so only the start value shows it
        self.start({"app.yaml": sops("k", ONE, OLD)})
        self.save({"app.yaml": sops("k", {"a": "new"}, NEW)})
        self.save({"app.yaml": sops("l", {"a": "new"}, NEW)})
        self.look("STOP", row, commit="HEAD~2")
        self.save({"app.yaml": sops("l", {"a": "newer"}, NEW)})
        self.look("GOOD", commit="HEAD~1")

    ROTATE = "STOP  app.yaml: new lock, but I cannot see that you ran sops rotate"

    def test_all_in_one_step(self):
        """A new list of keys and all new passwords in one commit. In git, that looks the same with "sops rotate" and without it."""
        for inner in "k", "l":
            for start in ONE, TWO:
                self.start({"app.yaml": sops("k", start, OLD)})
                self.save({"app.yaml": sops(inner, {name: "new" for name in start}, NEW)})
                self.look("STOP", self.ROTATE, "STOP: I cannot see that you ran sops rotate for 1 of 1 locked files.", commit="HEAD~1")
                self.save({"app.yaml": sops(inner, {name: "newer" for name in start}, NEW)})  # a new password alone does not help
                self.look("STOP", self.ROTATE, commit="HEAD~1")
        # The way out: sops rotate, commit, change the passwords, commit
        self.save({"app.yaml": sops("m", {"a": "newer", "b": "newer"}, NEW)})
        mark = self.git("rev-parse", "HEAD")
        self.look("STOP", "STOP  app.yaml: it still has a value from before that commit", commit=mark)
        self.save({"app.yaml": sops("m", {"a": "newest", "b": "newest"}, NEW)})
        self.look("GOOD", commit=mark)
        # Later, one step can have a new list of keys and all new passwords, because the version before it is not open
        self.save({"app.yaml": sops("m", {"a": "5", "b": "5"}, NEW, copies=1)})
        self.look("GOOD", commit=mark)

    def test_a_step_that_hides_the_inner_key(self):
        """All these files can have the inner key of the old one, and no seal shows it."""
        new, old = sops("k", {"a": "new"}, NEW), sops("k", ONE, OLD)
        newer = sops("k", {"a": "newer"}, NEW, copies=1)
        more = sops("k", {"a": "new", "b": "2"}, NEW)
        for what, saves in (
            ("two such steps", [{"app.yaml": old}, {"app.yaml": new}, {"app.yaml": newer}]),
            ("it went away, and it came back", [{"app.yaml": old}, {"app.yaml": None}, {"app.yaml": new}]),
            ("it was in clear text for a while", [{"app.yaml": old}, {"app.yaml": "x"}, {"app.yaml": new}]),
            ("a new name", [{"old.yaml": old}, {"old.yaml": None, "app.yaml": new}]),
            ("the name of another file", [{"old.yaml": old, "app.yaml": sops("x", ONE, NEW)}, {"old.yaml": None, "app.yaml": new}]),
            ("a new name first", [{"old.yaml": old}, {"app.yaml": new}, {"old.yaml": None}]),
            ("both names from the first day", [{"old.yaml": old, "app.yaml": new}, {"old.yaml": None}]),
            ("two new names", [{"old.yaml": old}, {"old.yaml": None, "b.yaml": new}, {"b.yaml": None, "app.yaml": newer}]),
            # The value that stays is not a sign of "sops rotate", because both versions have the same inner key
            ("a new name, and then one more value", [{"old.yaml": old}, {"old.yaml": None, "app.yaml": new}, {"app.yaml": more}]),
        ):
            with self.subTest(what):
                self.start()
                for files in saves:
                    self.save(files)
                self.look("STOP", self.ROTATE, commit="HEAD~1")
                self.look("STOP", self.ROTATE, commit="HEAD")
                last = {"a": "newer" if saves[-1].get("app.yaml") == newer else "new"}
                self.save({"app.yaml": sops("m", last, NEW)})
                self.save({"app.yaml": sops("m", {"a": "newest"}, NEW)})
                self.look("GOOD", commit="HEAD~1")

    def test_a_new_file_after_the_repair(self):
        """The old file went away before that commit. So a file that comes later is not the old one with another name."""
        self.start({"old.yaml": sops("k", ONE, OLD)})
        mark = self.save({"old.yaml": None})
        self.save({"app.yaml": sops("l", {"a": "new"}, NEW)})
        self.look("GOOD", commit=mark)
        self.look("STOP", self.ROTATE, commit="HEAD")
        self.look("STOP", self.ROTATE, commit="HEAD~2")

    def test_a_copy_that_got_a_new_password_at_once(self):
        """Somebody copies an old file, moves only the copy to the new key, and changes its password. All that is one commit.
        The old file stays as it is. So git does not show that both have one inner key."""
        self.start({"app.yaml": sops("k", ONE, OLD)})
        self.save({"copy.yaml": sops("k", {"a": "copy"}, NEW, copies=1)})
        self.save({"app.yaml": sops("k", ONE, NEW)})
        mark = self.save({"app.yaml": sops("l", ONE, NEW)})
        self.save({"app.yaml": sops("l", {"a": "new"}, NEW), "copy.yaml": sops("k", {"a": "new copy"}, NEW, copies=1)})
        row = "STOP  copy.yaml: new lock, but I cannot see that you ran sops rotate"
        self.look("STOP", row, "GOOD  app.yaml: new lock, ML-KEM", commit=mark)
        # After "sops rotate" and one more password, it is clear.
        mark = self.save({"copy.yaml": sops("m", {"a": "new copy"}, NEW)})
        self.look("STOP", "STOP  copy.yaml: it has a value from before you ran sops rotate", commit=mark)
        self.save({"copy.yaml": sops("m", {"a": "newest"}, NEW), "app.yaml": sops("l", {"a": "newest"}, NEW)})
        self.look("GOOD", commit=mark)

    def test_a_copy_on_a_branch_beside_that_commit(self):
        """The branch began before that commit, so its copy can still have the old inner key. A merge brings it in later."""
        self.start({"app.yaml": sops("k", ONE, OLD)})
        self.git("checkout", "-q", "-b", "side")
        self.save({"copy.yaml": sops("k", {"a": "copy"}, NEW, copies=1)})
        self.git("checkout", "-q", "main")
        mark = self.save({"app.yaml": sops("l", ONE, NEW)})
        self.save({"app.yaml": sops("l", {"a": "new"}, NEW)})
        self.git("merge", "-q", "--no-edit", "side")
        self.look("STOP", "STOP  copy.yaml: new lock, but I cannot see that you ran sops rotate", "GOOD  app.yaml: new lock", commit=mark)

    def test_a_copy_of_an_old_file_that_stayed(self):
        """After that commit, the old file is still there for a while. So a new file can be a copy of it, with its inner key."""
        copy = "STOP  copy.yaml: new lock, but I cannot see that you ran sops rotate"
        old, relocked = {"app.yaml": sops("k", ONE, OLD)}, {"app.yaml": sops("k", TWO, NEW, copies=1)}
        for before in (old,), (old, relocked):
            for together in False, True:
                with self.subTest(steps=len(before), together=together):
                    mark = [self.start(before[0]), *map(self.save, before[1:])][-1]
                    files = {"copy.yaml": sops("k", {"a": "copy"}, NEW, copies=2)}
                    if not together:
                        self.save(files)
                        files = {}
                    self.save(files | {"app.yaml": sops("l", TWO if before[1:] else ONE, NEW)})
                    self.save({"app.yaml": sops("l", {"a": "new"}, NEW)})
                    self.look("STOP", copy, "GOOD  app.yaml: new lock", commit=mark)

    def test_a_new_file_after_the_old_one_went(self):
        """The old file goes after that commit, and a new file comes later. A branch that still has the old file does not change that."""
        mark = self.start({"app.yaml": sops("k", ONE, OLD)})
        self.git("branch", "side")
        self.save({"app.yaml": sops("l", ONE, NEW)})
        self.save({"app.yaml": sops("l", {"a": "new"}, NEW)})
        self.save({"other.yaml": sops("m", {"b": "other"}, NEW)})
        self.look("GOOD", commit=mark)
        self.git("checkout", "-q", "side")
        self.save({"notes.txt": "hi"})
        self.git("checkout", "-q", "main")
        self.git("merge", "-q", "--no-edit", "side")
        self.look("GOOD", commit=mark)
        # The same if another branch began before that commit, and somebody repairs the file there only after the new file came
        self.start({"app.yaml": sops("k", ONE, OLD)})
        self.git("branch", "side")
        mark = self.save({"app.yaml": sops("l", ONE, NEW)})
        self.save({"app.yaml": sops("l", {"a": "new"}, NEW)})
        self.save({"other.yaml": sops("m", {"b": "other"}, NEW)})
        self.git("checkout", "-q", "side")
        self.save({"app.yaml": sops("n", ONE, NEW)})
        self.save({"app.yaml": sops("n", {"a": "side"}, NEW)})
        self.git("checkout", "-q", "main")
        note = "1 of these files came after that commit. If one began as a copy of an\n  old version from git history, run sops"
        self.look("GOOD", note, commit=mark)
        # Without an old lock in the whole repo, a new file cannot be such a copy
        mark = self.start({"app.yaml": sops("k", ONE, NEW)})
        self.save({"app.yaml": sops("k", {"a": "new"}, NEW), "other.yaml": sops("m", {"b": "other"}, NEW)})
        self.look("GOOD", commit=mark, never=("came after that commit",))
        # A new file that comes on a branch with the old one can be a copy of it, also if this branch is ready
        mark = self.start({"app.yaml": sops("k", ONE, OLD)})
        self.git("branch", "side")
        self.save({"app.yaml": sops("l", ONE, NEW)})
        self.save({"app.yaml": sops("l", {"a": "new"}, NEW)})
        self.look("GOOD", commit=mark, never=("came after that commit",))
        self.git("checkout", "-q", "side")
        self.save({"copy.yaml": sops("k", {"a": "copy"}, NEW, copies=1)})
        self.git("checkout", "-q", "main")
        self.look("STOP", "STOP  copy.yaml on side: new lock, but I cannot see that you ran sops rotate", commit=mark)

    def test_a_new_file_from_before_the_old_one(self):
        """There was no old file at that time, so this one cannot be a copy of it."""
        self.start({"first.yaml": sops("x", ONE, NEW)})
        self.save({"app.yaml": sops("k", ONE, OLD)})
        self.save({"app.yaml": sops("k", ONE, NEW)})
        mark = self.save({"app.yaml": sops("l", ONE, NEW)})
        self.save({"app.yaml": sops("l", {"a": "new"}, NEW), "first.yaml": sops("x", {"a": "2"}, NEW)})
        self.look("GOOD", commit=mark)

    def test_an_old_file_that_comes_back(self):
        """After that commit, another branch takes the file from before it. So "since that commit" is not true for its lock."""
        for old, new in ((age(OLD), age(NEW)), (sops("k", ONE, OLD), sops("l", ONE, NEW))):
            name = "s.age" if isinstance(old, bytes) else "app.yaml"
            self.start({name: old})
            mark = self.save({name: new})
            last = age(NEW) if isinstance(old, bytes) else sops("l", {"a": "new"}, NEW)
            self.save({name: last})
            self.look("GOOD", commit=mark)
            self.git("checkout", "-q", "-b", "side", mark)
            self.save({name: old})
            self.git("checkout", "-q", "main")
            self.look("STOP", f"STOP  {name}: new lock, but git history has it with X25519", commit=mark)
            self.git("merge", "-q", "-s", "ours", "--no-edit", "side")
            self.look("STOP", f"STOP  {name}: new lock, but git history has it with X25519", commit=mark)

    def test_an_old_branch_that_stays_as_it_was(self):
        """A branch from before that commit still has the old file. Its new commits do not touch it."""
        self.start({"app.yaml": sops("k", ONE, OLD)})
        self.git("branch", "side")
        mark = self.save({"app.yaml": sops("l", ONE, NEW)})
        self.save({"app.yaml": sops("l", {"a": "new"}, NEW)})
        self.git("checkout", "-q", "side")
        self.save({"other": "x"})
        self.git("checkout", "-q", "main")
        self.git("merge", "-q", "--no-edit", "side")
        self.look("GOOD", commit=mark)

    def test_sops_rotate_on_another_branch(self):
        """It is a proof for the versions of that branch only."""
        self.start({"app.yaml": sops("k", ONE, OLD)})
        self.git("checkout", "-q", "-b", "side")
        self.save({"app.yaml": sops("l", ONE, NEW)})
        self.git("checkout", "-q", "main")
        self.save({"app.yaml": sops("k", {"a": "new"}, NEW)})
        self.look("STOP", self.ROTATE, commit="HEAD~1")
        # Also if a merge connects the two branches, and keeps the file of this one
        self.git("merge", "-q", "-s", "ours", "--no-edit", "side")
        self.look("STOP", self.ROTATE, commit="HEAD~2")

    def test_the_right_steps_on_a_branch(self):
        """Compared with the other parent, a merge has all steps in one. But the branch shows each step."""
        for steps in (["l", "l"], ["l", "l", "m", "m"]):
            self.start({"app.yaml": sops("k", ONE, OLD)})
            self.git("checkout", "-q", "-b", "side")
            value, marks = "made-up-1", []
            for i, inner in enumerate(steps):
                value = f"new-{i}" if i % 2 else value
                marks.append(self.save({"app.yaml": sops(inner, {"a": value}, NEW)}))
            self.git("checkout", "-q", "main")
            self.save({"other": "x"})
            self.git("merge", "-q", "--no-edit", "side")
            self.look("GOOD", commit=marks[-2])
            # Another branch from before the repair takes these steps later. One more branch takes only the last file
            self.git("checkout", "-q", "-b", "late", "main~1")
            self.save({"z": "z"})
            self.git("merge", "-q", "--no-edit", "main")
            self.git("checkout", "-q", "-b", "pick", "main~1")
            self.save({"app.yaml": sops(steps[-1], {"a": value}, NEW)})
            self.git("checkout", "-q", "main")
            self.look("GOOD", commit=marks[-2])

    def test_the_last_version_on_another_branch(self):
        """On this branch, the repair is right. Another branch or a tag has its own steps, and people can still use it."""
        relocked = sops("k", TWO, NEW, copies=2)
        wrong = sops("k", {"a": "new-3", "b": "new-4"}, NEW, copies=2)
        kept = "STOP  app.yaml on %s: it still has a value from before that commit"
        for files, want, text in (
            ([], "GOOD", ""),
            ([relocked, wrong], "BAD", "BAD   app.yaml on %s: new lock, but git history has its inner key under X25519"),
            ([sops("m", TWO, NEW)], "STOP", kept),
            ([sops("m", TWO, NEW), sops("m", {"a": "new-3", "b": "new-4"}, NEW)], "GOOD", ""),
            # One more step can make it right, or take the file away
            ([relocked, wrong, sops("m", {"a": "new-3", "b": "new-4"}, NEW), sops("m", {"a": "new-5", "b": "new-6"}, NEW)], "GOOD", ""),
            ([relocked, wrong, None], "GOOD", ""),
        ):
            for place in "release", "v1":
                with self.subTest(text, place=place, steps=len(files)):
                    self.start({"app.yaml": sops("k", TWO, OLD)})
                    self.git("checkout", "-q", "-b", "release")
                    for data in files:
                        self.save({"app.yaml": data})
                    self.save({"notes.txt": "hi"})
                    if place == "v1":
                        self.git("tag", "-a", "-m", "x", "v1")
                    self.git("checkout", "-q", "main")
                    if place == "v1":
                        self.git("branch", "-q", "-D", "release")
                    self.save({"app.yaml": sops("k", TWO, NEW, copies=1)})
                    mark = self.save({"app.yaml": sops("l", TWO, NEW)})
                    self.save({"app.yaml": sops("l", {"a": "new-1", "b": "new-2"}, NEW)})
                    never = () if text else (f" on {place}",)
                    self.look(want, "GOOD  app.yaml: new lock", text and text % place, commit=mark, never=never)
        # A branch from that commit still has the old value, and nobody worked on the file there
        self.git("checkout", "-q", "-b", "quiet", mark)
        self.save({"notes.txt": "hi"})
        self.git("checkout", "-q", "main")
        self.look("GOOD", commit=mark, never=(" on quiet",))
        # A merge that keeps the file of this branch does not repair the other one. People can still use it, until somebody deletes it
        self.start({"app.yaml": sops("k", TWO, OLD)})
        self.git("checkout", "-q", "-b", "release")
        self.save({"app.yaml": relocked})
        self.save({"app.yaml": wrong})
        self.git("checkout", "-q", "main")
        mark = self.save({"app.yaml": sops("l", TWO, NEW)})
        self.save({"app.yaml": sops("l", {"a": "new-1", "b": "new-2"}, NEW)})
        self.git("merge", "-q", "-s", "ours", "--no-edit", "release")
        row = "app.yaml on release: new lock, but git history has its inner key under X25519"
        self.look("BAD", "GOOD  app.yaml: new lock", f"BAD   {row}", commit=mark)
        self.git("update-ref", "refs/remotes/origin/release", "release")
        self.git("branch", "-q", "-D", "release")
        self.look("BAD", "GOOD  app.yaml: new lock", f"BAD   {row.replace('release', 'origin/release')}", commit=mark)
        self.git("update-ref", "-d", "refs/remotes/origin/release")
        self.look("GOOD", commit=mark)
        # A tag can also point at one file, without a commit. Git does not show when that file came
        self.git("tag", "file", self.git("hash-object", "-w", "--stdin", stdin=sops("k", {"a": "x", "b": "y"}, NEW).encode()))
        self.look("STOP", "STOP  a file behind a tag: new lock, but I cannot see that you ran sops rotate", commit=mark)
        another = sops("k", TWO, NEW, copies=3)
        self.git("tag", "-f", "file", self.git("hash-object", "-w", "--stdin", stdin=another.encode()))
        self.git("tag", "file2", self.git("hash-object", "-w", "--stdin", stdin=sops("k", ONE, NEW, OLD, copies=2).encode()))
        self.look("BAD", "BAD   a file behind a tag: new lock, but git history has its inner key under X25519", commit=mark)

    def test_a_merge_that_takes_the_file_of_the_other_branch(self):
        """Then the last file there is an older version of the file here, so the other branch does not get a line."""
        first = self.start({"app.yaml": sops("k", TWO, OLD)})
        self.git("checkout", "-q", "-b", "topic")
        self.save({"app.yaml": sops("k", TWO, NEW, copies=2)})
        self.save({"app.yaml": sops("k", {"a": "new-1", "b": "new-2"}, NEW, copies=2)})
        self.git("checkout", "-q", "main")
        self.save({"notes.txt": "hi"})
        self.git("merge", "-q", "--no-edit", "topic")
        self.save({"app.yaml": sops("l", {"a": "new-1", "b": "new-2"}, NEW)})
        self.save({"app.yaml": sops("l", {"a": "new-3", "b": "new-4"}, NEW)})
        self.look("GOOD", commit=first, never=(" on topic",))

    def test_a_merge_that_keeps_the_right_file(self):
        """The other branch changed the password without "sops rotate". The merge does not take that file, so it is not a step of ours."""
        for first in "main", "side":
            self.start({"app.yaml": sops("k", ONE, OLD)})
            self.git("branch", "side")
            for branch in (first, "side" if first == "main" else "main"):
                self.git("checkout", "-q", branch)
                if branch == "side":
                    self.save({"app.yaml": sops("k", {"a": "without rotate"}, NEW)})
                else:
                    mark = self.save({"app.yaml": sops("l", ONE, NEW)})
                    self.save({"app.yaml": sops("l", {"a": "new"}, NEW)})
            self.git("checkout", "-q", "main")
            self.git("merge", "-q", "-s", "ours", "--no-edit", "side")
            self.look(
                "STOP", "GOOD  app.yaml: ", "STOP  app.yaml on side: new lock, but I cannot see that you ran sops rotate", commit=mark
            )
            self.git("branch", "-q", "-D", "side")
            self.look("GOOD", commit=mark)

    def test_an_old_inner_key_that_comes_back(self):
        """After "sops rotate", somebody takes a file from before it. The value that both have does not make its inner key a new one."""
        self.start({"app.yaml": sops("k", ONE, OLD)})
        self.save({"app.yaml": sops("k", {"a": "2"}, NEW)})
        self.save({"app.yaml": sops("l", {"a": "2"}, NEW)})
        self.save({"app.yaml": sops("k", {"a": "2", "b": "3"}, NEW)})
        self.save({"app.yaml": sops("k", {"a": "4", "b": "5"}, NEW)})
        self.look("STOP", self.ROTATE, commit="HEAD~1")

    def test_a_file_from_before_the_old_one(self):
        """An old file that came later and went away is not the start of this file."""
        self.start({"app.yaml": sops("x", ONE, NEW)})
        first = self.save({"old.yaml": sops("k", {"z": "another one"}, OLD)})
        second = self.save({"old.yaml": None})
        self.look("STOP", "STOP  app.yaml: it has a value from before that commit, and an old file", commit=second)
        self.save({"app.yaml": sops("x", {"a": "new"}, NEW)})
        for mark in first, second:
            self.look("GOOD", commit=mark)

    def test_a_file_that_is_open_next_to_others(self):
        """Next to a BAD, the answer counts each file that we cannot judge."""
        new = {"a": "new"}
        files = {"r.yaml": sops("r", ONE, OLD), "e.yaml": sops("e", ONE, OLD), "gone.age": age(OLD), "m.age": age(NEW)}
        mark = self.start({"bad.age": age(OLD)} | files)
        self.save({"r.yaml": sops("r", new, NEW), "e.yaml": sops("e", new, NEW), "gone.age": None})
        self.save({"e.yaml": sops("f", new, NEW)})
        rows = (
            "BAD   bad.age: old lock",
            "STOP  r.yaml: new lock, but I cannot see that you ran sops rotate",
            "STOP  e.yaml: it has a value from before you ran sops rotate",
            "STOP  m.age: it has a value from before that commit, and an old file",
        )
        self.look("BAD", *rows, "BAD: an old lock opens 1 of 4 locked files here.\n  I could not judge 3 more.\n", commit=mark)

    def test_a_step_in_the_merge_itself(self):
        self.start({"app.yaml": sops("k", ONE, OLD)})
        self.git("checkout", "-q", "-b", "side")
        self.save({"x": "x"})
        self.git("checkout", "-q", "main")
        self.save({"y": "y"})
        self.git("merge", "-q", "--no-commit", "side")
        self.save({"app.yaml": sops("k", {"a": "new"}, NEW)})
        self.look("STOP", self.ROTATE, commit="HEAD~1")

    def test_an_old_key_that_comes_later(self):
        """Another branch gives the file to an old key, with all new values. So that key also opens the file of this branch."""
        self.start({"app.yaml": sops("k", ONE, NEW)})
        self.git("checkout", "-q", "-b", "side")
        self.save({"app.yaml": sops("k", {"a": "x"}, NEW, copies=1)})
        self.save({"app.yaml": sops("k", {"a": "y"}, OLD, copies=2)})
        mark = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "main")
        self.look("STOP", self.ROTATE, commit=mark)

    def test_a_merge_does_not_hide_an_old_password(self):
        """A branch from before the change comes back later. For git, the file of today then looks new."""
        self.start({"app.yaml": sops("k", TWO, OLD)})
        self.git("branch", "late")
        mark = self.save({"app.yaml": sops("l", TWO, NEW)})
        self.git("checkout", "-q", "late")
        self.save({"other": "x"})
        self.git("checkout", "-q", "main")
        self.git("merge", "-q", "--no-edit", "late")
        self.look("STOP", "STOP  app.yaml: it still has a value from before that commit", commit=mark)

    def test_an_age_file(self):
        self.start({"key.age": age(OLD)})
        self.look("BAD", "BAD   key.age: old lock, X25519", "For an .age file, it also needs your public key.")
        mark = self.save({"key.age": age(NEW)})
        self.look("STOP", "STOP  key.age: new lock, but git history has it with X25519 (2026-01-01)")
        self.look("STOP", "STOP  key.age: it still has a value from before that commit", commit=mark)
        self.save({"key.age": age(NEW)})
        self.look("GOOD", commit=mark)

    def test_a_file_that_went_away(self):
        self.start({"old.age": age(OLD)})
        self.save({"old.age": None, **CURRENT})
        self.look("STOP", "STOP  old.age: not locked here now, but git history has it with X25519 (2026-01-01)", "GOOD  current.age")
        self.save({"old.age": "in clear text"})
        self.look("STOP", "STOP  old.age: not locked here now")
        big = json.dumps({"data": seal("k", "a", "b" * 9)}) + " " * 2_500_000 + sops("k", ONE, OLD)
        self.start({"big.json": big})
        self.save({"big.json": None, **CURRENT})
        self.look(
            "STOP",
            "STOP  big.json: not locked here now, and I cannot judge its lock in git history: SOPS without its keys, a lock in a file",
        )

    def test_new_from_the_first_day(self):
        self.start({"app.yaml": sops("k", ONE, NEW)})
        self.save({"app.yaml": sops("k", {"a": "new"}, NEW)})
        never = ["git fetch", "I cannot see"]
        self.look(
            "GOOD",
            "GOOD: the one locked file here has only new locks, also in git history.",
            "I read only what is in a commit",
            never=never,
        )

    def test_other_places_in_git(self):
        """A branch, a tag, a tag that points at a file, a note and a stash can each hold an old lock."""
        old = age(OLD)
        for place in "branch", "tag", "file", "note", "stash", "merge":
            with self.subTest(place):
                self.start(CURRENT)
                if place in ("branch", "tag"):
                    self.git("checkout", "-q", "--orphan", "side")
                    self.save({"s.age": old})
                    self.git("tag", "v1")
                    self.git("checkout", "-q", "main")
                    self.git(*(("tag", "-d", "v1") if place == "branch" else ("branch", "-D", "side")))
                elif place == "file":
                    self.git("tag", "s.age", self.git("hash-object", "-w", "--stdin", stdin=old))
                elif place == "note":
                    self.git("notes", "add", "-m", age(OLD, text=True))
                elif place == "stash":
                    self.save({"s.age": age(NEW)})
                    (self.repo / "s.age").write_bytes(old)
                    self.git("stash", "-q")
                else:  # only the merge itself has this version
                    self.git("checkout", "-q", "-b", "side")
                    self.save({"x": "x"})
                    self.git("checkout", "-q", "main")
                    self.save({"y": "y"})
                    self.git("merge", "-q", "--no-commit", "side")
                    (self.repo / "s.age").write_bytes(old)
                    self.git("add", "s.age")
                    self.commit()
                    self.save({"s.age": None})
                seen = self.look("STOP", "STOP: an old lock opens 1 file in git history.", "GOOD  current.age")
                self.assertEqual("(an unknown day)" in seen, place == "file", seen)

    def test_the_line_that_gets_all_branches(self):
        self.start(CURRENT)
        self.git("checkout", "-q", "-b", "side")
        self.save({"s.age": age(OLD)})
        self.git("update-ref", "refs/pull/7/head", "HEAD")
        self.git("checkout", "-q", "main")
        self.git("branch", "-D", "side")
        for remote in "origin", "upstream", "work+mirror":
            with self.subTest(remote):
                copy = self.clone("--single-branch", "--branch", "main", "--origin", remote)
                seen = self.look("GOOD", "Other branches and pull requests can have more.", repo=copy)
                line = shlex.split(re.search(r"^ +git (fetch .*)$", seen, re.M)[1])
                self.git(*line, repo=copy)
                self.look("STOP", "STOP  s.age: not locked here now, but git history has it with X25519", repo=copy)
        copy = self.clone("--single-branch", "--branch", "main")
        for more in "a-fork", "z-fork":
            self.git("remote", "add", more, "https://a.invalid/x", repo=copy)
        self.assertIn("\n    git fetch origin '+refs/", self.look("GOOD", repo=copy))
        # Somebody else can choose the name in a folder that you got. It must not become an option, or a command of the shell.
        copy = self.clone("--single-branch", "--branch", "main")
        config = copy / ".git/config"
        text = config.read_text()
        for remote in "--upload-pack=touch ran;", "-c", "it's&me", "$(touch ran)", "a b":
            with self.subTest(remote):
                config.write_text(text.replace('[remote "origin"]', f'[remote "{remote}"]'))
                self.assertIn(remote, self.git("remote", repo=copy))
                self.assertIn("\n    git fetch REMOTE '+refs/", self.look("GOOD", repo=copy))


class Hostile(Repo):
    def test_an_odd_name(self):
        """Somebody else can choose the name of a file. It must not hide the file, and it must not control the terminal."""
        names = {
            b"a\tb.age": r"a\011b.age",
            b"a\nGOOD: all.age": r"a\012GOOD: all.age",
            b"\x1b[2J\x1b[32mGOOD\x07.age": r"\033[2J\033[32mGOOD\007.age",
            b"\x01 2026.age": r"\001 2026.age",
            b':100644 100644 1 2 A "x".age': ':100644 100644 1 2 A "x".age',
            "\u202ered.age".encode(): r"\342\200\256red.age",
            b" $(touch x) `id` %s %n.age": " $(touch x) `id` %s %n.age",
            b"-n": "-n",
            b"--all": "--all",
        }  # fmt: skip
        self.start(CURRENT)
        for name, shown in names.items():
            with self.subTest(shown):
                try:
                    self.save({name: age(OLD)})
                except OSError:  # macOS does not take each name
                    self.skipTest("this disk does not take that name")
                seen = self.look("BAD", f"\n  BAD   {shown}: old lock, X25519\n", "BAD: an old lock opens 1 of 2")
                self.assertRegex(seen, r"\A[\n -~]*\Z")
                self.save({name: None})
                self.look("STOP", f"\n  STOP  {shown}: not locked here now, but git history has it with X25519")
                self.start(CURRENT)

    def test_a_name_that_git_does_not_like(self):
        """Git can store a name that is not valid UTF-8. A disk of a Mac cannot, so make the tree by hand."""
        self.start(CURRENT)
        blob = self.git("hash-object", "-w", "--stdin", stdin=age(OLD))
        tree = self.git("mktree", "-z", stdin=f"100644 blob {blob}\t".encode() + b"\xff\n\x9b.age\0")
        self.git("update-ref", "HEAD", self.git("commit-tree", tree, "-m", "x"))
        seen = self.look("BAD", "\n  BAD   \\377\\012\\233.age: old lock, X25519\n")
        self.assertRegex(seen, r"\A[\n -~]*\Z")

    def test_settings_that_start_a_program(self):
        """The settings of a repo can start a program in many ways. Not one of them may run."""
        trap = self.dir / "trap"
        trap.write_text(f"#!/bin/sh\necho \"$0 $*\" >>'{self.dir}/ran'\ncat 2>/dev/null\n")
        trap.chmod(0o755)
        gpgsig = "-----BEGIN PGP SIGNATURE-----\n \n abc\n -----END PGP SIGNATURE-----"
        version = tuple(map(int, re.findall(r"\d+", self.git("version"))[:2]))
        self.start({"app.yaml": sops("k", ONE, NEW), ".gitattributes": "* diff=x merge=x filter=x\n"})
        self.git("checkout", "-q", "-b", "side")
        self.save({"app.yaml": sops("k", {"a": "x"}, NEW)})
        self.git("checkout", "-q", "main")
        self.save({"app.yaml": sops("k", {"a": "y"}, NEW)})
        self.git("merge", "-q", "-s", "ours", "--no-edit", "side")
        raw = self.git("cat-file", "commit", "HEAD") + "\n"
        signed = raw.replace("\n\n", f"\ngpgsig {gpgsig}\n\n", 1)
        self.git("update-ref", "HEAD", self.git("hash-object", "-t", "commit", "-w", "--stdin", stdin=signed.encode()))
        for name in "post-index-change", "reference-transaction", "post-checkout", "fsmonitor-watchman":
            hook = self.repo / ".git/hooks" / name
            hook.unlink(missing_ok=True)
            hook.symlink_to(trap)
        for setting in (
            *(
                "core.fsmonitor",
                "core.pager",
                "core.editor",
                "core.sshCommand",
                "core.askPass",
                "core.gitProxy",
                "core.alternateRefsCommand",
            ),
            *("pager.log", "pager.rev-list", "alias.log", "credential.helper", "gpg.program", "gpg.ssh.program", "diff.external"),
            *("diff.x.command", "diff.x.textconv", "merge.x.driver", "filter.x.smudge", "filter.x.clean", "filter.x.process"),
            *("uploadpack.packObjectsHook", "remote.origin.uploadpack", "remote.origin.vcs"),
        ):
            self.git("config", setting, f"!{trap}" if setting.startswith(("alias", "credential")) else trap)
        for setting, value in (
            ("log.showSignature", "true"),
            ("log.diffMerges", "remerge" if version >= (2, 35) else "combined"),
            ("diff.trustExitCode", "true"),
            ("color.ui", "always"),
            ("remote.origin.url", "ssh://x/y"),
        ):
            self.git("config", setting, value)
        for name in "GIT_EXTERNAL_DIFF", "GIT_PAGER", "GIT_SSH_COMMAND":
            self.look("GOOD", "GOOD: the one locked file", **{name: str(trap)})
        self.assertFalse((self.dir / "ran").exists(), (self.dir / "ran").read_text() if (self.dir / "ran").exists() else "")
        # The trap itself works: the same git runs it, if you do not switch it off
        self.git("log", "-1", "--raw")
        self.assertIn("trap", (self.dir / "ran").read_text())

    def test_settings_that_hide_a_file(self):
        for setting, value in (
            ("log.showRoot", "false"),
            ("log.diffMerges", "off"),
            ("diff.relative", "true"),
            ("diff.renames", "copies"),
            ("core.quotePath", "true"),
            ("log.follow", "true"),
        ):
            with self.subTest(setting):
                self.start({"old.age": age(OLD)})
                self.save({"old.age": None, "in/current.age": age(NEW)})
                self.git("config", setting, value)
                self.look(
                    "STOP", "STOP  old.age: not locked here now, but git history has it with X25519 (2026-01-01)", repo=self.repo / "in"
                )

    def test_other_ways_to_hide_a_file(self):
        old = {"old.age": age(OLD)}
        with self.subTest("a commit in place of another one"):
            self.start(old)
            last = self.save({"old.age": None, **CURRENT})
            clean = self.git("commit-tree", f"{last}^{{tree}}", "-m", "x")
            self.git("replace", last, clean)
            self.assertNotIn("old.age", self.git("log", "--raw", "main"))
            self.look("STOP", "STOP  old.age: not locked here now")
        with self.subTest("a file in place of another one"):
            self.start(old | CURRENT)
            self.git("replace", self.git("rev-parse", "HEAD:old.age"), self.git("rev-parse", "HEAD:current.age"))
            self.look("BAD", "BAD   old.age: old lock, X25519")
        with self.subTest("a list of other parents"):
            self.start(old)
            last = self.save({"old.age": None, **CURRENT})
            (self.repo / ".git/info").mkdir(exist_ok=True)
            (self.repo / ".git/info/grafts").write_text(f"{last}\n")
            self.assertNotIn("old.age", self.git("log", "--raw", "main"))
            self.look("STOP", "STOP  old.age: not locked here now")
        with self.subTest("a list of commits without parents"):
            self.start(old)
            self.save({"old.age": None, **CURRENT})
            self.git("commit-graph", "write", "--reachable")
            path = self.repo / ".git/objects/info/commit-graph"
            raw = bytearray(path.read_bytes())
            parts = {bytes(raw[i : i + 4]): int.from_bytes(raw[i + 4 : i + 12], "big") for i in range(8, 8 + 12 * raw[6], 12)}
            for i in 0, 1:  # two commits, each with 20 bytes for its tree, and then its first parent
                at = parts[b"CDAT"] + 36 * i + 20
                raw[at : at + 4] = b"\x70\0\0\0"
            path.unlink()
            path.write_bytes(raw)
            # Some versions of git do not believe this list, for example 2.34. For the newer ones, the commit is hidden now.
            self.look("STOP", "STOP  old.age: not locked here now")

    def quick(self, want, *texts):
        """The answer must come soon. If it does not, stop the whole group, because Perl or git can still run."""
        env = os.environ | self.env | {"TMPDIR": str(self.dir / "tmp")}
        run = subprocess.Popen(
            ["sh", str(PEEK), "repo", self.repo], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True
        )
        try:
            out, err = run.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            os.killpg(run.pid, signal.SIGKILL)
            run.communicate()
            shutil.rmtree(self.dir / "tmp")
            (self.dir / "tmp").mkdir()
            self.fail("it hangs")
        self.check(want, subprocess.CompletedProcess(run.args, run.returncode, out, err), *texts)

    def test_a_setting_that_never_ends(self):
        """Never use /dev/zero here. If git reads it, git takes 50 GB of memory in seconds, and that can stop the whole computer.

        Nobody writes to this pipe, so git waits, and that shows the same fault."""
        pipe = self.dir / "pipe"
        os.mkfifo(pipe)
        for setting in "diff.orderFile", "mailmap.file", "core.attributesFile", "core.excludesFile":
            for path in pipe, self.dir / "none":
                with self.subTest(setting, path=path):
                    self.start(CURRENT)
                    self.git("config", setting, path)
                    self.quick("GOOD", "GOOD  current.age: new lock, ML-KEM")

    def test_a_file_that_takes_long(self):
        """A small file can keep a pattern busy for hours. Each one here has 1.9 MB."""
        value = seal("k", "a", "x")
        head, mark = "age-encryption.org/v1\n", b64(b"age-encryption.org/v1\n")[:24]
        many = lambda text: text * (1_900_000 // len(text))  # noqa: E731
        for what, text in {
            "empty lines": value + many("\n"),
            "spaces and brackets": value + many("{  "),
            "blocks without an end": value + "\nsops:\n" + many("enc: -----BEGIN A-----\n"),
            "one block without an end": value + "\nsops:\nenc: -----BEGIN A-----\n" + many("abcd\n"),
            "keys without a value": value + "\nsops:\n" + many("enc "),
            "a key of gpg with many small parts": value
            + "\nsops:\nenc: -----BEGIN PGP MESSAGE-----\n\n"
            + b64(b"\x84\0" * 700_000)
            + "\n-----END PGP MESSAGE-----\n",
            "seals without an end": many("ENC[AES256_GCM,data:,iv:" + "A" * 44 + " "),
            "seals without an iv": many("ENC[AES256_GCM,data:"),
            "starts of age": "x" + many(head + "-> a\n"),
            "starts of age in the lines of the locks": "x" + many("age-encryption.org/v1\n-> "),
            "starts of age in one line": "x" + many("age-encryption.org/v1 "),
            "starts of age as text, in one line": many(mark + " "),
            "starts of age as text, over two lines": many(mark[:12] + "\n" + mark[12:] + "\n"),
            "blocks of age": many("-----BEGIN AGE ENCRYPTED FILE-----\n"),
            "messages of PGP": many("-----BEGIN PGP MESSAGE-----\n"),
            "messages of PGP with spaces": many("-----BEGIN PGP MESSAGE-----\nabcd")[:950_000] + many(" ")[:950_000],
            "short words": "-----BEGIN PGP MESSAGE-----\n" + many("abc "),
            "backslashes": many("\\"),
            # A real value has at least 190 letters
            "a Sealed Secret with spaces": "kind: SealedSecret\nencryptedData:\n  a: " + many("a" * 189 + " " * 700),
            "the same with one long space": "kind: SealedSecret\nencryptedData:\n  a: " + "a" * 189 + many(" "),
            "kinds": many("kind   "),
        }.items():
            with self.subTest(what):
                self.start(CURRENT | {"long.txt": text})
                # Many short words after the first line of a PGP message can be one, with a line end after each word
                can_be_locked = any(part in text for part in (value, mark, mark[:12], "MESSAGE-----\nabc "))
                if text.count("-----BEGIN AGE") + text.count("-----BEGIN PGP") > 1000:
                    self.quick("STOP", "STOP  long.txt: I cannot judge its lock: it has more than 1,000 locks")
                elif can_be_locked:
                    self.quick("STOP", "STOP  long.txt: I cannot judge its lock: ")
                else:
                    self.quick("GOOD")

    def test_an_old_file_in_place_of_a_folder(self):
        self.start({"a": age(OLD)})
        self.save({"a": None})
        self.save({"a/b.age": age(NEW)})
        self.look("STOP", "STOP  a: not locked here now, but git history has it with X25519")

    def test_a_submodule(self):
        for hide in "", '[submodule "sub"]\n\tpath = sub\n\turl = ./x\n\tignore = all\n':
            self.start(CURRENT)
            (self.repo / ".gitmodules").write_text(hide)
            self.git("add", ".gitmodules")
            self.git("update-index", "--add", "--cacheinfo", "160000," + "1" * 40 + ",sub")
            self.commit()
            self.look("STOP", "STOP: I did not read the submodules of this repo.", "GOOD  current.age")
            self.git("rm", "-q", "--cached", "sub")
            self.commit()
            self.look("STOP", "STOP: I did not read the submodules of this repo.")

    def test_a_clone_that_is_not_whole(self):
        self.start({"old.age": age(OLD)})
        self.save({"old.age": None, **CURRENT})
        self.git("config", "uploadpack.allowFilter", "true")
        trap = self.dir / "trap"
        trap.write_text(f"#!/bin/sh\ntouch '{self.dir}/ran'\nexit 1\n")
        trap.chmod(0o755)
        for words, text in (
            (["--depth", "1"], "STOP: this clone does not have the full history. Run: git fetch --unshallow"),
            (["--filter=blob:none"], "STOP: this clone does not have 1 of the old files. Make a full clone."),
            (["--filter=tree:0"], "STOP: I could not read every file of this repo.\n  Make a full clone, and run this again."),
        ):
            with self.subTest(text):
                copy = self.clone(*words)
                self.look("STOP", text, repo=copy)
                # Git would get the file that is not there, with a program that the repo can choose
                self.git("config", "remote.origin.url", "ssh://x.invalid/y", repo=copy)
                self.git("config", "core.sshCommand", trap, repo=copy)
                self.look("STOP", text, repo=copy)
                self.assertFalse((self.dir / "ran").exists())

    def test_a_file_that_is_gone(self):
        """A tag can point at a folder. git log does not show its files, and one of them is not there any more."""
        self.start(CURRENT)
        blob = self.git("hash-object", "-w", "--stdin", stdin=age(OLD))
        self.git("tag", "folder", self.git("mktree", stdin=f"100644 blob {blob}\told.age\n".encode()))
        self.look("STOP", "STOP  old.age: not locked here now, but git history has it with X25519 (an unknown day)")
        gone = "STOP: this clone does not have 1 of the old files. Make a full clone."
        # It can also go away while the script reads the list
        real = shutil.which("git")
        fake = f'case " $* " in *" --batch-check "*) {real} "$@" | sed "s/ blob .*/ missing/";; *) exec {real} "$@";; esac'
        self.look("STOP", gone, path=self.path("perl", git=fake))
        (self.repo / ".git/objects" / blob[:2] / blob[2:]).unlink()
        self.look("STOP", gone)

    def test_a_git_that_breaks(self):
        """Half an answer of git must not look like a whole one."""
        self.start(CURRENT | {"app.yaml": sops("k", ONE, NEW)})
        self.git("tag", "s.age", self.git("hash-object", "-w", "--stdin", stdin=age(OLD)))
        real = shutil.which("git")
        cases = (
            ("cat-file --batch-check", "cat >/dev/null"),
            ("cat-file --batch-check", "sed 1d"),
            ("rev-list", "cat >/dev/null"),
            ("rev-list", "sed \\$d"),
            ("cat-file --batch", "head -c 150"),
            ("cat-file --batch", "cat >/dev/null"),
            ("cat-file --batch", "{ cat; exit 9; }"),
            ("cat-file --batch-check", "{ cat; exit 9; }"),
            ("log", "{ cat; exit 9; }"),
            ("rev-list", "{ cat; exit 9; }"),
            ("ls-tree", "{ cat; exit 9; }"),
            ("log", "sed s/^:/x/"),
        )
        for command, end in cases:
            with self.subTest(command, end=end):
                fake = f'case " $* " in *" {command} "*) {real} "$@" | {end};; *) exec {real} "$@";; esac'
                self.look("STOP", "STOP: I could not read every file of this repo.", path=self.path("perl", git=fake))

    def test_a_full_disk(self):
        self.start(CURRENT)
        fake = f'{shutil.which("perl")} "$@" | sed \\$d'
        self.look("STOP", "Is the disk full?", path=self.path("git", perl=f"case $2 in 1) ;; *) {fake};; esac"))

    def test_settings_of_the_user(self):
        """Inside a hook of git, these are set to another repo."""
        self.start(CURRENT | {"old.age": age(OLD)})
        other = self.dir / "other"
        other.mkdir()
        self.git("init", "-q", repo=other)
        for name, value in (
            ("GIT_DIR", other / ".git"),
            ("GIT_OBJECT_DIRECTORY", other),
            ("GIT_NAMESPACE", "x"),
            ("GIT_LITERAL_PATHSPECS", "1"),
            ("PERL_UNICODE", "SDA"),
        ):
            with self.subTest(name):
                self.look("BAD", "BAD   old.age: old lock, X25519", "opens 1 of 2", **{name: str(value)})


class Start(Repo):
    def test_without_what_it_needs(self):
        self.start(CURRENT)
        self.look("STOP", "STOP: I need Perl to read a git repo.", path=self.path("git", "nc", perl="exit 1"))
        self.look("STOP", "STOP: this computer has no git.", path=self.path("perl", "nc"))
        self.look("GOOD", path=self.path("perl", "git"))

    @unittest.skipUnless(sys.platform == "darwin", "only a Mac has this kind of git")
    def test_a_mac_without_its_developer_tools(self):
        """Its /usr/bin/git only opens a window that offers to install them."""
        self.start(CURRENT)
        self.look("STOP", "STOP: this computer has no git.", path=self.path("perl", "nc", **{"xcode-select": "exit 2"}) + ":/usr/bin")

    def test_perl_without_more_parts(self):
        """The small Perl of Debian and Fedora does not have each part. This check does not use one."""
        self.start(CURRENT | {"app.yaml": sops("k", ONE, OLD)})
        real = shutil.which("perl")
        self.look(
            "BAD",
            "opens 1 of 2",
            path=self.path("git", perl=f'case $* in *-M*) exit 2;; esac\nPERL5LIB= exec {real} -e "BEGIN {{ @INC = () }}" "$@"'),
        )

    def test_where_there_is_no_repo(self):
        (self.dir / "none").mkdir()
        ceiling = {"GIT_CEILING_DIRECTORIES": str(self.dir)}
        text = 'I cannot read a git repo with a commit in "%s".'
        self.look("STOP", text % (self.dir / "none"), "git says: not a git repository", repo=self.dir / "none", **ceiling)
        self.look("STOP", text % (self.dir / "missing"), repo=self.dir / "missing")
        self.look("STOP", text % self.repo)  # a repo without a commit
        for words in ["https://a.invalid/x?token=Hunter2"], [".", "https://a.invalid/x?token=Hunter2"]:
            done = self.peek("repo", *words, **self.env)
            self.check("STOP", done, "give me a folder, not an address.")
            self.assertNotIn("Hunter2", done.stdout)
        self.start({"a.txt": "hi"})
        self.look("STOP", "STOP: I did not find a locked file.\n  I know SOPS, age, Sealed Secrets, eyaml, dotenvx and ejson.")

    def test_a_commit_that_is_not_there(self):
        self.start(CURRENT)
        for commit in "1234567", "main..main", "HEAD:current.age", "a b", "$(id)":
            with self.subTest(commit):
                self.look("STOP", f"STOP: this repo does not have the commit {commit}.", commit=commit)
        self.look("STOP", 'STOP: "--all" is not a commit.', commit="--all")
        self.check("STOP", self.peek("repo", self.repo, "HEAD", "more", **self.env), "give me one folder and one commit")

    def test_the_folder(self):
        """No folder means this one. A folder inside the repo gives the whole repo."""
        self.start({"a/old.age": age(OLD), "b/current.age": age(NEW)})
        for folder in ".", "a", "b":
            done = subprocess.run(
                ["sh", str(PEEK), "repo"],
                cwd=self.repo / folder,
                env=os.environ | self.env | {"TMPDIR": str(self.dir / "tmp")},
                capture_output=True,
                text=True,
                check=False,
            )
            self.check("BAD", done, "BAD   a/old.age: old lock", "opens 1 of 2")
        (self.dir / "-e").symlink_to(self.repo)
        done = subprocess.run(
            ["sh", str(PEEK), "repo", "-e"],
            cwd=self.dir,
            env=os.environ | self.env | {"TMPDIR": str(self.dir / "tmp")},
            capture_output=True,
            text=True,
            check=False,
        )
        self.check("BAD", done, "opens 1 of 2")

    def test_a_repo_that_is_bare(self):
        self.start(CURRENT | {"old.age": age(OLD)})
        self.look("BAD", "opens 1 of 2", repo=self.clone("--bare"))

    def test_a_repo_with_longer_names(self):
        """Git can use SHA-256 for its own names."""
        shutil.rmtree(self.repo)
        self.repo.mkdir()
        if subprocess.run(
            ["git", "init", "-q", "--object-format=sha256", self.repo], env=os.environ | self.env, capture_output=True, check=False
        ).returncode:
            self.skipTest("this git has no SHA-256")
        self.save({"app.yaml": sops("k", ONE, OLD)})
        self.save({"app.yaml": sops("k", ONE, NEW)})
        self.look("BAD", "BAD   app.yaml: new lock, but git history has its inner key under X25519")

    def test_every_shell(self):
        self.start({"app.yaml": sops("k", ONE, OLD), "a\\nb %s.age": age(OLD)})
        self.save({"app.yaml": sops("k", ONE, NEW), **CURRENT})
        for shell in SHELLS:
            with self.subTest(shell):
                self.look(
                    "BAD",
                    r"BAD   a\nb %s.age: old lock, X25519",
                    "BAD   app.yaml: new lock, but",
                    "GOOD  current.age: new lock",
                    "opens 2 of 3",
                    shell=shell,
                )

    def test_many_files(self):
        """Ten versions of 300 files take a few seconds, and each file gets its line."""
        self.start({f"f{i}.yaml": sops(i, ONE, OLD) for i in range(300)})
        self.save({f"f{i}.yaml": sops(i, ONE, NEW) for i in range(300)})
        for step in range(8):
            self.save({f"f{i}.yaml": sops(i, {"a": step}, NEW) for i in range(300)})
        seen = self.look("BAD", "opens 300 of 300")
        self.assertEqual(seen.count("its inner key under X25519"), 300)


class Unpacked(unittest.TestCase):
    def test_the_bundle_is_small(self):
        data = BUNDLE.read_bytes()
        self.assertLess(len(data), 200_000)
        self.assertGreater(len(gzip.compress(data)), 0.9 * len(data))


if __name__ == "__main__":
    unittest.main()
