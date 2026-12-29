# peek-quantum

## Is your app ready for quantum computers?

**Python 3.12. Same pip. Change one word in the Docker tag and the answer flips.**

![pip asks for Requests in two Python images. Peek says BAD on bookworm and GOOD on trixie.](assets/hero.gif)

Both images ran pip 25.0.1 on Linux arm64. [See the exact builds and how to check them](demo/python.md). On `bookworm`, pip offered only older ways to start an encrypted connection. On `trixie`, it offered post-quantum protection too.

Peek checks which method your app and server use to set up an encryption key. It shows which side needs an update. Use it to find connections that someone could record today and read years from now with a powerful enough quantum computer.

[Try it on your app](#did-your-upgrade-work) · [Fix a BAD result](#fixes) · [Read the shell script](peek.sh) · [Check a signed release](docs/upgrade.md)

## Try the two Python images

Run these commands on macOS or Linux with Docker or Podman. For the first check, expect exit code 1.

```sh
curl -fsSLO https://github.com/xmpuspus/peek-quantum/releases/download/v0.5.1/peek.sh
sh peek.sh image python:3.12-slim-bookworm pip index versions requests -i https://PEEK/simple
sh peek.sh image python:3.12-slim-trixie pip index versions requests -i https://PEEK/simple
```

`PEEK` points pip at a local listener. It asks for the versions of Requests. It never installs the package or contacts PyPI. Docker can download the images. The tags can change, so your result can change too.

**What did GOOD prove?** This copy of pip offered a new lock. A real server also has to choose it. Peek calls post-quantum key exchange the *new lock* in its output.

Without Docker or Podman, run `sh peek.sh` to check the tools on your computer offline.

## Did your upgrade work?

In 7 of 38 images with both tools, OpenSSL and the language tool gave different answers in [our survey](survey/images.csv). Java 21 missed the new lock even when OpenSSL offered it. **Test the program that sends the request.**

Use a harmless test of your own service. Replace `api.example.com` and `python app.py` below. Use a private folder and a new file for each report.

```sh
PEEK_REPORT=before.tsv sh peek.sh expect api.example.com run python app.py
# Update the app or its base image, then repeat the same test.
PEEK_REPORT=after.tsv sh peek.sh expect api.example.com run python app.py
sh peek.sh compare before.tsv after.tsv
```

If the app calls a metrics service first, `expect` gives STOP. A good result for that service cannot stand in for your API.

| Result | What to do next | Exit |
|---|---|---|
| GOOD | Check the scope below. A comparison shows IMPROVED if the old lock went away. | 0 |
| BAD | Check the side that Peek names. A REGRESSION means a new BAD appeared. Plain HTTP exposes data today. | 1 |
| STOP | Fix the test and repeat it. A missing destination or a partial report can cause STOP. | 2 |

### How much of the connection did you check?

| Question | Which check to use |
|---|---|
| What can my client offer? | Use `PEEK` as the host, as in the pip demo. |
| What would the server choose? | `run` replays the first TLS message to the server. It stops before the handshake finishes. |
| What did my test suite use? | `sh peek.sh all npm test` lets the command finish and shows the connections that Peek saw. |
| What did my app use on a completed request? | Pass the group from a trusted app test to `app`. The [Go example](example/go/report.go) reads it from an HTTPS response. |

To follow a full test run in a Node.js project you trust, run this from its root.

```sh
sh peek.sh all npm test
```

A program can ignore the proxy and run normally. Use test data and omit passwords. `all` can miss short connections, background services and HTTP/3. Reports can include private host names. [Compare two builds or run the Go test](docs/reports.md).

### Catch a regression in a pull request

Add this step after you build your image. Use your own test command and destination.

```yaml
- uses: xmpuspus/peek-quantum@v0.5.1
  with:
    image: my-app
    run: python app.py --test
    expect: api.example.com
    report: current.tsv
```

[See the full GitHub Actions workflow](docs/ci.md). The job fails on BAD or STOP.

## Fixes

If the base image looks like the problem, ask Peek to try a replacement.

```sh
sh peek.sh fix Dockerfile
```

Peek runs checks in candidate images and prints a suggested change. Your file stays intact. Run your app tests before you switch.

<details>
<summary>See the Dockerfile change in a terminal</summary>

![Peek tries newer images and prints the two lines to change.](assets/fix.gif)

</details>

| The answer blames | The usual fix |
|---|---|
| A program or an image on Debian 12 | Change `bookworm` to `trixie`. `sh peek.sh fix Dockerfile` tries it for you |
| Red Hat 9 | `sudo update-crypto-policies --set DEFAULT:PQ`, then restart |
| `ssh` | Run `sh peek.sh ssh HOST`. It tries a line on your computer, and then it shows you that line |
| `git` | Use an SSH address, such as `git@HOST:you/project.git` |
| `curl`, `python3` or `ruby` on a Mac | Install a newer one, for example with Homebrew |
| `java`, `node` or `go` | Use Java 25, Node.js 22 or Go 1.24, or a newer version |
| Your own server | Use OpenSSL 3.5 for HTTPS and OpenSSH 9.9 for SSH, or a newer version |
| Your own database | PostgreSQL 18 needs OpenSSL 3.5 and [one line](docs/fixes.md#postgresql-needs-one-line-and-mysql-needs-version-267). For MySQL, use version 26.7 or newer |
| A locked file in git | [A new key, then `sops rotate`, then new passwords](docs/repo.md#repair-it-in-this-order-new-key-sops-rotate-new-passwords) |
| Somebody else's server | Only its owner can change it |

[The page with fixes](docs/fixes.md) has the exact lines, and what we tested.

## What else can keep an old lock?

| Check | Command |
|---|---|
| A tool in your app image | `sh peek.sh image my-app` |
| SSH settings for a host you use | `sh peek.sh ssh HOST` |
| A database or mail server you run | `sh peek.sh server postgres://db.example.com/app` |
| Encrypted files in git history | `sh peek.sh repo` |
| A [list of your services](docs/ci.md#one-list-checks-all-your-servers-and-images) | `sh peek.sh list all.txt` or `sh peek.sh csv all.txt` |

<details>
<summary>PostgreSQL can need one extra line</summary>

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

Peek also understands `mysql://`, `mariadb://`, `smtp://` and `imap://`. This check shows what the server accepts. It does not log in.

</details>

<details>
<summary>Changing the SOPS key can leave old copies in git history</summary>

```sh
sh peek.sh repo
```

![Peek checks a SOPS file before and after a key rotation.](assets/repo.gif)

Peek reads the local history without your private key. [See the SOPS test and the repair steps](docs/repo.md). The result covers only the history in your checkout.

</details>

## What we saw in real projects

These results describe specific runs. Images, tools and service settings change.

<details>
<summary>17 of 44 Docker images still used an old lock in the language tool</summary>

We checked 44 official Docker images on 23 December 2026. In 17 of them, the language tool offered only old locks.

| Language | Old lock | New lock |
|---|---|---|
| Python 3.11 to 3.15 | on Debian 12 | on Debian 13 |
| Ruby 3.3 to 4.0 | on Debian 12 | on Debian 13 |
| PHP 8.2 to 8.6 | on Debian 12 | on Debian 13 |
| Java | 8, 11, 17 and 21 | 25 and 27 |
| Node.js 22, 24 and 26 | | all |
| Go 1.26 and 1.27 | | all |
| Rust 1 (cargo) | | all |

Your own app can differ. For example, [one line in go.mod](docs/fixes.md#nodejs-and-go-need-a-newer-version) can affect the result. [See the image digests and commands](survey/README.md).

</details>

<details>
<summary>One coding agent reached its AI service with the new lock and used an old one for git</summary>

We ran five coding agents in clean containers on 24 December 2026. Each got a made-up key.

| Agent | Its AI service | Other servers in the same run |
|---|---|---|
| Claude Code 2.1.357 | New lock | 2 with the new lock |
| Codex 0.180.0 | New lock | 2 with the new lock. `git` and `github.com` use an old lock |
| Copilot CLI 1.0.129 | Old lock at `api.githubcopilot.com`, which we checked on its own | Old lock at `api.github.com` |
| Gemini CLI 0.74.1 | New lock | 1 with the new lock |
| OpenCode 1.19.6 | Not reached with this key | 2 that it did not reach before it ended |

With a made-up key, Copilot CLI and OpenCode did not reach an AI service. With a real login, each agent can contact more servers. [See each connection](survey/agents.txt), or [run the test yourself](survey/agents.sh).

</details>

<details>
<summary>31 of 40 developer services accepted the new lock in December 2026</summary>

We checked 40 servers on 24 December 2026. The results show that 31 of them accept the new lock. These nine accepted only old locks in that run.

| Owner | Servers |
|---|---|
| GitHub | `github.com`, `api.github.com`, `ghcr.io` |
| Microsoft | `login.microsoftonline.com`, `dev.azure.com`, `mcr.microsoft.com` |
| Red Hat | `quay.io` |
| Ubuntu | `archive.ubuntu.com` |
| Let's Encrypt | `acme-v02.api.letsencrypt.org` |

[See all 40 answers](survey/servers.txt), and [how we chose them](survey/README.md#9-of-40-servers-that-developers-use-still-have-only-an-old-lock).

</details>

## Where the answer ends

Peek checks key exchange for TLS and SSH. It cannot certify an entire app, its certificates, your VPN or compliance. A proxy that opens its own TLS connection can change the answer you see. [How Peek reads the handshake](docs/how-it-works.md).

![The first message of a program is readable, and it lists the locks. The answer of the server shows the lock that it picks.](assets/how-it-works.png)

We compared `all` with a packet recorder on 20 commands. [Both saw the same 205 connections](tests/recorder.txt). In 2 of the commands, the recorder saw more. Peek warned both times. [Read the test notes](tests/README.md) or run `python3 -m unittest`.

## Run it locally or from your assistant

Use `sh`, standard Unix tools and Perl or `nc`. Install Perl for `all`, database and mail checks, and Perl plus git for `repo`. Windows users need a Linux shell.

| You use | Do this once |
|---|---|
| Claude Code, or another agent that reads skills | Copy the folder [skills/peek-quantum](skills/peek-quantum/SKILL.md) into `~/.claude/skills/` |
| Claude Desktop | Download `peek-quantum.mcpb` from [the newest release](https://github.com/xmpuspus/peek-quantum/releases/latest), and open it |
| Another app with MCP | Let it start `perl mcp/server.pl` from a copy of this repo |

The local MCP server checks tools, SSH and servers. It cannot run arbitrary app commands or images.

**Can you trust the download itself?** [Paste Quantum](https://github.com/xmpuspus/paste-quantum) checks a release against a signing key you trust.

[Add a tool](CONTRIBUTING.md) · [Report a wrong GOOD](SECURITY.md) · [Release notes](CHANGELOG.md) · [MIT license](LICENSE)
