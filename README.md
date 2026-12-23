# peek-quantum

**Find the connections that somebody can record today and open later.**

One shell file checks your programs, container images and servers. It tells you which ones still use encryption that a large quantum computer can open. You do not install anything.

Try it on your own computer. This check works offline, and you can [read the file first](peek.sh):

```sh
curl -fsSL https://raw.githubusercontent.com/xmpuspus/peek-quantum/main/peek.sh | sh
```

![The check lists eleven tools on a Mac. Seven say GOOD. ssh, git, curl and ruby say BAD.](assets/hero.gif)

## A recording of today can wait for a bigger computer

When your computer connects to a server, both sides first agree on a secret key. The older ways to do this are safe against the computers of today. A large quantum computer could undo them. As far as the public knows, such a computer does not exist yet.

But somebody can record your traffic now, keep it, and open it when one exists. This matters for data that must stay secret for many years, such as health records, contracts, source code and passwords.

A newer way is designed to stay safe. It became [a US standard in 2024](https://csrc.nist.gov/pubs/fips/203/final). We call it the **new lock** here, and we call the older ways **old locks**. In the words of TLS and SSH, a lock is the key exchange, and the new one has ML-KEM in its name.

Both sides must have the new lock, or they fall back to an old one. You do not see a warning.

## One word in a Dockerfile can fix it

We checked 44 official Docker images of seven languages on 23 December 2026. In 17 of them, the language still uses an old lock.

| Language | Old lock | New lock |
|---|---|---|
| Python 3.11 to 3.15 | on Debian 12 | on Debian 13 |
| Ruby 3.3 to 4.0 | on Debian 12 | on Debian 13 |
| PHP 8.2 to 8.6 | on Debian 12 | on Debian 13 |
| Java | 8, 11, 17 and 21 | 25 and 27 |
| Node.js 22, 24 and 26 | | all |
| Go 1.26 and 1.27 | | all |
| Rust 1 (cargo) | | all |

This table is about the language only. Other tools in an image, such as `git` or `wget`, can still use an old lock.

For Python, Ruby and PHP, the Debian version decides, and not the version of the language:

```diff
-FROM python:3.12-slim-bookworm
+FROM python:3.12-slim-trixie
```

![The image on Debian 12 says BAD. The same Python on Debian 13 says GOOD.](assets/image.gif)

[See all results and how we counted](survey/README.md).

## You can check five things

Get the file once:

```sh
curl -fsSLO https://raw.githubusercontent.com/xmpuspus/peek-quantum/main/peek.sh
```

**A program and the server that it talks to.** Put `run` in front of your command:

```
$ sh peek.sh run git ls-remote https://github.com/git/git
BAD: git and github.com use an old lock, X25519.
  git does not offer the new one, and github.com does not accept it.
  Somebody can record it now, and a quantum computer can open it later.
  Fixes: https://github.com/xmpuspus/peek-quantum/blob/main/docs/fixes.md
```

**A container image.** Without a command, it checks the tools inside. With a command, it checks that command:

```sh
sh peek.sh image python:3.12-slim
sh peek.sh image python:3.12-slim python -c "import urllib.request as r; r.urlopen('https://example.com')"
```

For your own app, use your own image, your own HTTP library and the server that it talks to.

**A server.** This works for HTTPS and for other servers that start with TLS:

```sh
sh peek.sh server example.com
sh peek.sh server db.example.com:8443
```

**Your SSH settings with a server.** Your `git push` may use them too. You can add options of ssh, to try a setting first:

```sh
sh peek.sh ssh github.com
sh peek.sh ssh -o KexAlgorithms=^mlkem768x25519-sha256 github.com
```

**All known tools on this computer.** Run it without words:

```sh
sh peek.sh
```

## It says GOOD, BAD or STOP

| Answer | What it means | Exit code |
|---|---|---|
| GOOD | The connection uses the new lock, or this side is ready for it. | 0 |
| BAD | The connection uses an old lock, or does not have one. It also says which side to fix. | 1 |
| STOP | The script could not tell. For example, the server did not answer, or one of your tools did not connect. | 2 |

For each BAD, [the page with fixes](docs/fixes.md) has the line to change.

## Your command stops at its first message

![The first message of a program is readable, and it lists the locks. The answer of the server shows the lock that it picks.](assets/how-it-works.png)

The first message of a connection is not encrypted yet. It lists the locks that your program offers. The first answer of the server shows which lock it picks. The script needs only those two messages:

1. It starts your command and tells it to use a proxy. The proxy is the script itself, on your own computer.
2. It catches the first message and stops your command there. So your command does not send a password or any data.
3. It shows the same message to the real server, reads the answer, and hangs up.

So the answer is exact for your program and that server. The script does not contain any encryption code. [Read how it works, byte by byte](docs/how-it-works.md).

**Some programs ignore proxy settings.** They connect to the real server, as if you had started them yourself. So try a harmless command first. For such a program, write `PEEK` in place of the server's address, and it connects to the script:

```sh
sh peek.sh run ./my-app --url https://PEEK/
```

## Your build can fail when an old lock comes back

An update of a base image can bring the old lock back, and your app does not notice it. This job does:

```yaml
- uses: xmpuspus/peek-quantum@v0.1.0
  with:
    image: my-app:latest
    run: python -c "import requests; requests.get('https://example.com')"
```

Put your own image, library and server there.

You can also copy `peek.sh` into your repo and call it from any build system. [Here are recipes](docs/ci.md) for GitHub Actions, GitLab and a daily check of your servers.

## It checks one thing, and not everything

| Question | Does it answer? |
|---|---|
| Can somebody record this connection and open it later? | Yes, for the first connection of the command |
| Which side must change, the program or the server? | Yes |
| Are all connections of a big program safe? | No. Check each server that it talks to |
| Is the certificate of the server ready for quantum computers? | No. A recording does not help an attacker there |
| Does a browser use HTTP/3? Is a VPN safe? Is a stored file safe? | No |
| Is the rest of the server set up well? | No. [testssl.sh](https://github.com/testssl/testssl.sh) and [ssh-audit](https://github.com/jtesta/ssh-audit) check much more |

## It runs where sh runs

You need `sh`, the usual small tools such as `awk` and `od`, and Perl or `nc`. They come with macOS, Ubuntu, Debian and Alpine. The Debian images for Python and Node.js have them too. On Fedora, run `dnf install nmap-ncat` first. It does not run on Windows without a Linux shell. For images, you need Docker or Podman.

## Other tools do more, and they need more

- [testssl.sh](https://github.com/testssl/testssl.sh) checks everything about a server. It does not check your programs.
- [PQ-TLS](https://github.com/PelagionRobotics/pelagion-quantum-handshake) is a Python toolkit with a source scan, dashboards and alerts.
- [cdxgen](https://github.com/cdxgen/cdxgen) can wrap a command and write each connection into a report for auditors.

This project is one file that you can read and paste, for any language.

## You can test it yourself

- OpenSSL makes real connections in 20 combinations of settings, and the script reports the same lock each time.
- A second reader, written in Python, agrees on 1,200 damaged messages.
- Servers that hang, answer in pieces, or pick a lock that your program did not offer do not get GOOD.
- All tests run on macOS and Ubuntu. A short version runs on Debian, Fedora and Alpine. [Here is what each one proves](tests/README.md).

```sh
python3 -m unittest
```

If you find a wrong answer, [open an issue](https://github.com/xmpuspus/peek-quantum/issues). A wrong GOOD is the worst kind, so [report it like this](SECURITY.md).

## Questions

**Is a BAD connection unsafe today?** Not as far as the public knows. The risk is a recording that somebody keeps for years.

**Why does github.com say BAD?** On 23 December 2026, it refuses the new lock over HTTPS. It accepts the new lock over SSH, so a `git push` over SSH can use it. [See the one line that you may need](docs/fixes.md#ssh-puts-an-old-lock-first), and [the answers of that day](survey/servers.txt).

**What does the script send?** Without words, it does not send anything to the internet. The other checks send the first message of a connection to the server that you give. It also downloads a container image if you do not have it.

**What if I am behind a company proxy?** If `HTTPS_PROXY` is set, the script cannot follow your program to the server. It checks only your side, and it does not say GOOD. Some networks open your traffic without such a setting. There, you see the lock between you and that network device.

**What about fake downloads?** That is a different risk. The sister project [paste-quantum](https://github.com/xmpuspus/paste-quantum) checks who signed a file.

## Add a tool in one line

Is your tool missing from the list? [Add one line](CONTRIBUTING.md) that makes it connect.

## License

[MIT](LICENSE). Copy the file anywhere.
