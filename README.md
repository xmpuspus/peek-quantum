# peek-quantum

**Find the connections that somebody can record today and open later.**

One shell file checks your servers, your Docker images, your SSH, and the connections that a command makes. The command can be `npm install` or an AI coding agent. You see which connections still use encryption that a large quantum computer could open. It also finds locked password files in a git repo with the same problem. You do not install anything.

```sh
curl -fsSLO https://raw.githubusercontent.com/xmpuspus/peek-quantum/main/peek.sh
sh peek.sh github.com gitlab.com api.openai.com login.microsoftonline.com
```

![The check of four servers. github.com and the Microsoft sign-in say BAD. gitlab.com and api.openai.com say GOOD.](assets/hero.gif)

In technical words, it shows which TLS and SSH connections use post-quantum key exchange (ML-KEM). You can [read the file](peek.sh) before you run it.

## Does your application use the same lock as OpenSSL?

In 7 of 38 images with both tools, OpenSSL and the main language tool gave different answers in [our survey](survey/images.csv). For example, in the Java 21 image OpenSSL offered the new lock and Java did not. Test the app that makes the request.

```sh
PEEK_REPORT=before.tsv sh peek.sh expect api.example.com run python app.py
# After the update, run the same harmless test again.
PEEK_REPORT=after.tsv sh peek.sh expect api.example.com run python app.py
sh peek.sh compare before.tsv after.tsv
```

Use your own host and test. If the first connection goes to a different service, you get STOP. A program can ignore proxy settings and run normally. Use a test without private data or side effects.

[Compare two builds, check a whole command or use a result from Go](docs/reports.md). [Check a signed upgrade](docs/upgrade.md) with a key you already trust.

## A recording of today can wait for a bigger computer

When your computer connects to a server, both sides first agree on a secret key. The older ways to do this are safe against the computers of today. A large quantum computer could undo them. As far as the public knows, such a computer does not exist yet.

But somebody can record your traffic now, keep it, and open it when one exists. This matters for data that must stay secret for many years, such as health records, contracts, source code and passwords.

A newer way is designed to stay safe. It became [a US standard in 2024](https://csrc.nist.gov/pubs/fips/203/final). We call it the **new lock** here, and we call the older ways **old locks**. Both sides must have the new lock, or they fall back to an old one. You do not see a warning.

The NSA wants US national security systems to [make this change now](https://www.csoonline.com/article/4256210/nsa-urges-immediate-post-quantum-shift-after-ai-labs-report-cryptography-breakthroughs.html). It said so on 2 December 2026. Its first step is to list the cryptography that you use.

## GitHub and the Microsoft sign-in still have only an old lock

On 24 December 2026, we checked 40 servers that developers use every day. 31 of them accept the new lock. These 9 do not:

| Owner | Servers |
|---|---|
| GitHub | `github.com`, `api.github.com`, `ghcr.io` |
| Microsoft | `login.microsoftonline.com`, `dev.azure.com`, `mcr.microsoft.com` |
| Red Hat | `quay.io` |
| Ubuntu | `archive.ubuntu.com` |
| Let's Encrypt | `acme-v02.api.letsencrypt.org` |

[See all 40 answers](survey/servers.txt), and [how we chose them](survey/README.md#9-of-40-servers-that-developers-use-still-have-only-an-old-lock).

## Your AI coding agent makes more connections than you see

Put `all` in front of a command. The command runs as always, and at the end you see the servers that it talked to:

```
$ sh peek.sh all npx --yes prettier --version
3.10.3

npx made 1 connection:

  GOOD  node            registry.npmjs.org           X25519MLKEM768

GOOD: every connection that I saw uses the new lock.
  I can miss a program that ignores the proxy, and a service such as Docker.
```

Do not start a service this way. It keeps the address of the proxy, so it cannot connect after the command ends.

We did this with five AI coding agents on 24 December 2026, each in a clean container with a made-up key:

| Agent | Its AI service | Other servers in the same run |
|---|---|---|
| Claude Code 2.1.357 | New lock | 2 with the new lock |
| Codex 0.180.0 | New lock | 2 with the new lock. `git` and `github.com` use an old lock |
| Copilot CLI 1.0.129 | Old lock at `api.githubcopilot.com`, which we checked on its own | Old lock at `api.github.com` |
| Gemini CLI 0.74.1 | New lock | 1 with the new lock |
| OpenCode 1.19.6 | Not reached with this key | 2 that it did not reach before it ended |

With a made-up key, Copilot CLI and OpenCode did not reach an AI service. With a real login, each agent can contact more servers. [See each connection](survey/agents.txt), or [run the test yourself](survey/agents.sh).

## It tries the fix before it shows it

Give it your Dockerfile. For each old image, it starts a newer one, checks it, and prints the change:

```sh
sh peek.sh fix Dockerfile
```

![The script finds two old images in a Dockerfile, tries newer ones, and prints the lines to change.](assets/fix.gif)

It does not change your file. It also gives the numbers of other lines that can belong to the old system. A newer image can change more than the lock, so run your tests.

Often, one word is enough. We checked 44 official Docker images of seven languages on 23 December 2026. In 17 of them, the language still uses an old lock:

| Language | Old lock | New lock |
|---|---|---|
| Python 3.11 to 3.15 | on Debian 12 | on Debian 13 |
| Ruby 3.3 to 4.0 | on Debian 12 | on Debian 13 |
| PHP 8.2 to 8.6 | on Debian 12 | on Debian 13 |
| Java | 8, 11, 17 and 21 | 25 and 27 |
| Node.js 22, 24 and 26 | | all |
| Go 1.26 and 1.27 | | all |
| Rust 1 (cargo) | | all |

This table is about the language in the image, and not about your app. For example, a Go app can keep the old lock because of [one line in its `go.mod`](docs/fixes.md#nodejs-and-go-need-a-newer-version). [See all results and how we counted](survey/README.md).

## Your database can use an old lock, or no lock

Give the script the address that your app uses:

```sh
sh peek.sh server postgres://db.example.com/app
```

```
BAD: db.example.com:5432 accepts only old locks, such as X25519.
  Somebody can record it now, and a quantum computer
  can open it later.
  Only its owner can change that.
  If it is yours, use PostgreSQL 18 or newer with OpenSSL 3.5.
  Set this, and reload it:
    ssl_groups = 'X25519MLKEM768:X25519:prime256v1'
  With an older OpenSSL, the server cannot start again with that line.
```

On 25 December 2026, this was the answer for the official PostgreSQL 18 image with a certificate. Without one, that image does not encrypt at all, and the answer is BAD too. [See what we tried](docs/fixes.md#postgresql-needs-one-line-and-mysql-needs-version-267).

It also works with `mysql://`, `mariadb://`, `smtp://` and `imap://`. The script does not log in, and it does not show the password of an address.

A GOOD here is about the server only. Your app can still use an old lock, or no lock.

## A password in git can stay open to an old key

Some teams keep passwords in git, in **locked files**. A tool such as SOPS or age encrypts the file, and only people with a key can open it. Somebody can copy the repo today, and open such a file when a large quantum computer exists.

```sh
sh peek.sh repo
```

![A repo has a new key. The answer is BAD, because git history has the inner key under the old one. After sops rotate and a new password, the answer is GOOD for the versions since that repair.](assets/repo.gif)

After a repair, give it the last commit before the new passwords, for example `sh peek.sh repo . 1a2b3c4`. Without that, the old versions in git history still give STOP.

This reads each version of each file in the repo, also from old commits. It does not need your key, and it does not send anything.

**With SOPS, a new key is not enough.** SOPS seals the values with an inner key. `sops updatekeys` changes who gets that inner key, but the inner key stays the same. Git history still has a copy of it under the old key.

We tried it. With that copy, the old key also opened passwords that we changed later. So run `sops rotate` first, and then change the passwords. [See the test and each step](docs/repo.md).

A GOOD is about the commits in this copy of the repo. An old version can still be in another branch, or on the computer of somebody else.

## Pick a check

| You want to check | Command |
|---|---|
| The tools on this computer. This works offline | `sh peek.sh` |
| One or more servers, also databases and mail | `sh peek.sh example.com postgres://db.example.com` |
| The first connection of a command. It stops before it sends data | `sh peek.sh run python app.py` |
| The connections of a whole command. It runs to its end | `sh peek.sh all npm install` |
| The tools in a container image, or a command in it | `sh peek.sh image my-app python app.py` |
| The images in a Dockerfile, with a tested fix | `sh peek.sh fix Dockerfile` |
| Your SSH settings with a server. `git push` can use them too | `sh peek.sh ssh github.com` |
| The locked files in a git repo, also in its history | `sh peek.sh repo` |
| [A list of servers and images](docs/ci.md#one-list-checks-all-your-servers-and-images), for a dated record. Write `csv` in place of `list` to get a table for a spreadsheet | `sh peek.sh list all.txt` |

## It says GOOD, BAD or STOP

| Answer | What it means | Exit code |
|---|---|---|
| GOOD | The connection uses the new lock, or this side is ready for it. In a repo, an old lock does not open any locked file that it found. | 0 |
| BAD | The connection uses an old lock, or does not have one. It also says which side to fix. In a repo, an old lock opens a file of today. | 1 |
| STOP | The script could not tell. For example, the server did not answer, or one of your tools did not connect. | 2 |

## Fixes

| The answer blames | The usual fix |
|---|---|
| A program or an image on Debian 12 | Change `bookworm` to `trixie`. `sh peek.sh fix Dockerfile` tries it for you |
| Red Hat 9 | `sudo update-crypto-policies --set DEFAULT:PQ`, then restart |
| `ssh` | Run `sh peek.sh ssh github.com`. It tries a line on your computer, and then it shows you that line |
| `git` | Use an SSH address, such as `git@github.com:you/project.git` |
| `curl`, `python3` or `ruby` on a Mac | Install a newer one, for example with Homebrew |
| `java`, `node` or `go` | Use Java 25, Node.js 22 or Go 1.24, or a newer version |
| Your own server | Use OpenSSL 3.5 for HTTPS and OpenSSH 9.9 for SSH, or a newer version |
| Your own database | PostgreSQL 18 needs OpenSSL 3.5 and [one line](docs/fixes.md#postgresql-needs-one-line-and-mysql-needs-version-267). For MySQL, use version 26.7 or newer |
| A locked file in git | [A new key, then `sops rotate`, then new passwords](docs/repo.md#repair-it-in-this-order-new-key-sops-rotate-new-passwords) |
| Somebody else's server | Only its owner can change it |

[The page with fixes](docs/fixes.md) has the exact lines, and what we tested.

## `run` stops your command before it sends data

![The first message of a program is readable, and it lists the locks. The answer of the server shows the lock that it picks.](assets/how-it-works.png)

The first message of a connection is not encrypted yet. It lists the locks that your program offers. The first answer of the server shows which lock it picks. With `run`, the script needs only those two messages:

1. It starts your command and tells it to use a proxy. The proxy is the script itself, on your own computer.
2. It catches the first message and stops your command there. So your command does not send a password or any data.
3. It shows the same message to the real server, reads the answer, and hangs up.

So you see what your own program and that server picked a moment ago. The script does not contain any encryption code. [Read how it works, byte by byte](docs/how-it-works.md).

With `all`, the same proxy lets everything through, and your command does its real work. The proxy cannot open the traffic. It keeps only the first part of each connection, and it deletes that at the end.

**Some programs ignore proxy settings.** With `run`, they connect to the real server, as if you had started them yourself. So try a harmless command first. For such a program, write `PEEK` in place of the server's address, and it connects to the script:

```sh
sh peek.sh run ./my-app --url https://PEEK/
```

## Your build can fail when an old lock comes back

An update of a base image can bring the old lock back, and your app does not notice it. This job does:

```yaml
- uses: xmpuspus/peek-quantum@v0.5.0
  with:
    image: my-app:latest
    run: python -c "import requests; requests.get('https://example.com')"
```

Put your own image, library and server there.

You can also copy `peek.sh` into your repo and call it from any build system. [Here are recipes](docs/ci.md) for GitHub Actions, GitLab and a daily check of all your servers.

## Your AI assistant can run the checks

| You use | Do this once |
|---|---|
| Claude Code, or another agent that reads skills | Copy the folder [skills/peek-quantum](skills/peek-quantum/SKILL.md) into `~/.claude/skills/` |
| Claude Desktop | Download `peek-quantum.mcpb` from [the newest release](https://github.com/xmpuspus/peek-quantum/releases/latest), and open it |
| Another app with MCP | Let it start `perl mcp/server.pl` from a copy of this repo |

Then ask, for example: "Which of these servers still have an old lock: github.com, gitlab.com, example.com?"

The checks run on your own computer, and not on a server of ours. The MCP server can check servers, SSH, and the tools on this computer. It does not start your own programs or images.

## It checks one thing, and not everything

| Question | Does it answer? |
|---|---|
| Can somebody record this connection and open it later? | Yes |
| Which side must change, the program or the server? | Yes |
| Can a network device in front of the server break the new lock? | Yes. We send a long first message, as programs do. Some devices drop it |
| Did `all` see every connection? | Not always. It shows most programs that go around it. A very short connection, some HTTP/3, or a service such as Docker can escape |
| Does it stop hackers? | No. We looked at [20 real attacks](https://github.com/xmpuspus/paste-quantum/blob/main/docs/attacks.md), and this check would not have stopped one of them |
| Is the certificate of the server ready for quantum computers? | No. A recording does not help an attacker there |
| Is a stored file safe? | Only for [locked files that it knows](docs/repo.md#it-knows-six-kinds-of-locked-files), in a git repo |
| Does a browser use HTTP/3? Is a VPN safe? | No |
| Does a GOOD fulfil a rule such as CNSA 2.0? | No. That one asks for a larger size of the new lock |

## It runs where sh runs

You need `sh`, the usual small tools such as `awk` and `od`, and Perl or `nc`. They come with macOS, Ubuntu, Debian and Alpine. The Debian images for Python and Node.js have them too. On Fedora, run `dnf install nmap-ncat` first.

`all` and the check of a database or a mail server need Perl. `repo` needs Perl and git. For images, you need Docker or Podman. The script does not run on Windows without a Linux shell.

## Other tools do more, and they need more

- [cdxgen](https://github.com/cdxgen/cdxgen) can also catch what a command offers and what the server picks. It writes a report for auditors. You install it first.
- [testssl.sh](https://github.com/testssl/testssl.sh) and [ssh-audit](https://github.com/jtesta/ssh-audit) check much more about a server. They do not check your programs.
- [PQ-TLS](https://github.com/PelagionRobotics/pelagion-quantum-handshake) is a Python toolkit with a source scan, a server check and dashboards.

This project is one file that you can read and paste. It answers in plain words, and it says which side to fix.

## You can test it yourself

- OpenSSL makes real connections in 20 combinations of settings, and the script reports the same lock each time.
- We compared `all` with a packet recorder on 20 real commands. [Both saw the same 205 connections](tests/recorder.txt). In 2 of the commands, the recorder saw more, and `all` warned each time.
- A second reader, written in Python, agrees on 1,200 damaged messages.
- Servers that hang, answer in pieces, or pick a lock that your program did not offer do not get GOOD.
- `repo` gives the right answer for real files of SOPS, age and gpg. It also does so for repos that hide a file or try to start a program.
- The Python tests run on macOS and Ubuntu. The tests with real database and mail servers run only on Ubuntu. A short version runs on Debian, Fedora and Alpine. [Here is what each one proves](tests/README.md).

```sh
python3 -m unittest
```

AI agents reviewed the code. An outside expert has not reviewed it yet.

If you find a wrong answer, [open an issue](https://github.com/xmpuspus/peek-quantum/issues). A wrong GOOD is the worst kind, so [report it like this](SECURITY.md).

## Questions

**Is a BAD connection unsafe today?** With an old lock, not as far as the public knows. The risk is a recording that somebody keeps for years. Without any lock, yes: anybody on the way can read it now. The answer tells you if that is the case.

**Does anybody really record traffic for this?** We did not find public proof. So ask how long your data must stay secret. If the answer is "ten years", look at [the fixes](docs/fixes.md). Many of them are one line.

**Did AI just weaken the new lock?** In December 2026, AI companies published new research against such locks. Britain's NCSC [does not see a threat to the ML-KEM of today](https://www.ncsc.gov.uk/news/ncsc-statement-on-recent-post-quantum-cryptography-research). The usual new lock is X25519MLKEM768. It also keeps an old lock beside the new one, and an attacker must break both.

**Why does github.com say BAD?** On 24 December 2026, it refuses the new lock over HTTPS. It accepts the new lock over SSH, so a `git push` over SSH can use it. [See the one line that you may need](docs/fixes.md#ssh-puts-an-old-lock-first).

**Why does ssh warn me about this?** OpenSSH 10.1 and newer say "connection is not using a post-quantum key exchange algorithm" for an old lock. Run `sh peek.sh ssh HOST` with that host. You see which side must change, and the line for your settings if it is yours.

**What does the script send?** `sh peek.sh` alone does not send anything to the internet, and `sh peek.sh repo` does not either. The other checks send the first message of a connection to the servers that you give. With `all`, your command sends what it always sends. If it offers only old locks to a server, the script then sends that server a first message of its own. The script also downloads container images that you do not have.

**What if I am behind a company proxy?** If `HTTPS_PROXY` is set, the script cannot follow your program to the server. With `run`, it checks only your side, and it does not say GOOD. With `all`, the answer is STOP. Some networks open your traffic without such a setting. There, you see the lock between you and that network device.

**I am not a developer. Is my bank safe?** This tool cannot answer that. A bank's web page can say GOOD here, and a thief can still get your password. Use a password manager, and switch on a second step at login. If somebody calls you, hang up and call your bank on a number that you already have. To see which lock your own browser uses, open [this test page of Cloudflare](https://pq.cloudflareresearch.com/).

**What about fake downloads?** That is a different risk. The sister project [paste-quantum](https://github.com/xmpuspus/paste-quantum) checks who signed a file.

## Add a tool in one line

Is your tool missing from the list? [Add one line](CONTRIBUTING.md) that makes it connect.

## License

[MIT](LICENSE). Copy the file anywhere.
