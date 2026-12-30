# peek-quantum

## Is your app ready for quantum computers?

Peek checks whether your app offers post-quantum key exchange and whether the server accepts it. You can test a command, a container image or an SSH connection.

We ran pip 25.0.1 in the Debian 12 and Debian 13 images for Python 3.12. Only the Debian 13 build offered post-quantum key exchange.

![Peek reports BAD for pip on Debian 12 and GOOD for pip on Debian 13.](assets/hero.gif)

We used the `bookworm` and `trixie` builds for Linux on arm64. [Compare the image IDs and pip versions](demo/python.md).

[Check your app](#compare-your-app-before-and-after-an-upgrade) · [Fix a BAD result](#fixes) · [Read the source](peek.sh) · [Check the release signature](docs/upgrade.md)

<a name="try-the-two-python-images"></a>

## Check the download

Start with a trusted [GitHub CLI](https://cli.github.com/). Sign in with `gh auth login` first. These commands check the immutable release and build record. Only use the folder printed after both checks pass.

```sh
(
  set -u
  work=$(mktemp -d) || exit 1
  unset CDPATH
  cd "$work" || exit 1
  repo=xmpuspus/peek-quantum
  curl -fsSLO https://github.com/xmpuspus/peek-quantum/releases/download/v0.6.0/peek.sh || exit 1
  gh release verify-asset v0.6.0 peek.sh --repo "$repo" || exit 1
  commit=$(gh api "repos/$repo/commits/v0.6.0" --jq .sha) || exit 1
  test "${#commit}" = 40 || exit 1
  gh attestation verify peek.sh --repo "$repo" --source-digest "$commit" --source-ref refs/heads/main \
    --limit 1000 --signer-workflow "$repo/.github/workflows/test.yml" || exit 1
  pwd
)
```

Change into that folder for the pip test. For offline approval with a pinned public key, [check both files with Paste](docs/upgrade.md). Check the desktop bundle before opening it too.

## Reproduce the pip test

On macOS or Linux, run the following commands with Docker or Podman. Use images you trust. The Bookworm check returned exit code 1 in our test. The Trixie check returned 0.

```sh
sh peek.sh image python:3.12-slim-bookworm pip index versions requests -i https://PEEK/simple
sh peek.sh image python:3.12-slim-trixie pip index versions requests -i https://PEEK/simple
```

The command asks pip to list versions of Requests. Peek replaces `PEEK` with a local address and reads pip's first TLS message. The test doesn't contact PyPI or install Requests. Docker or Podman may need to download the images.

Here, GOOD means pip offered a post-quantum group. To see what a server selects in a replay, use `run` with your app and its usual hostname.

Image tags can change. If your results differ, [compare the image IDs](demo/python.md). Without a container engine, run `sh peek.sh` to check your local tools offline.

## Check a completed HTTPS request

The pip test shows what a client offers. A trusted application test can also report the group from a completed request.

![Two local HTTPS requests pass the server identity check. The hybrid passes the group policy.](assets/request.gif)

From a trusted source checkout, use Python 3.15 and OpenSSL 3.5 or later. The example starts its own HTTPS service on this computer. The first command returns 1 and the second returns 0.

```sh
python3.15 example/https_test.py X25519
python3.15 example/https_test.py X25519MLKEM768
```

[Save a private JSON report or CycloneDX inventory](docs/session.md). The optional policy checks a fresh TLS 1.3 request. It distinguishes server identity, handshake signature and key exchange. The shell tool still works without Python. [Check a signed upgrade with Paste](docs/session.md#try-a-signed-upgrade-with-paste).

## What a quantum computer can break

TLS and SSH use key exchange to agree on a secret that protects the session. A sufficiently powerful quantum computer can break classical key exchange such as X25519 or P-256. Someone who recovers the session secret can read the traffic they recorded, even if the certificate was valid.

The hybrid group `X25519MLKEM768` combines X25519 with [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final). Both peers must support it. Peek calls post-quantum groups a “new lock” in some results.

[NIST explains the limits of current quantum computers](https://www.nist.gov/cybersecurity-and-privacy/what-post-quantum-cryptography). A BAD result for classical key exchange doesn't mean anyone decrypted the session. Plain HTTP already exposes the data.

<a name="did-your-upgrade-work"></a>

## Compare your app before and after an upgrade

Test the program that makes the request. In 7 of 38 images we checked, [the language runtime and OpenSSL gave different results](survey/images.csv). For example, Java 21 offered only classical key exchange in an image where OpenSSL offered post-quantum key exchange.

Replace `api.example.com` and `python app.py` with your service and a test command. Save each report to a new file in a private directory.

```sh
PEEK_REPORT=before.tsv sh peek.sh expect api.example.com run python app.py
# Update the app or its base image, then repeat the same test.
PEEK_REPORT=after.tsv sh peek.sh expect api.example.com run python app.py
sh peek.sh compare before.tsv after.tsv
```

`run` checks the first connection it sees. If your app contacts a metrics service first, `expect api.example.com` returns STOP. That prevents a successful metrics connection from passing a check for your API.

| Result | Exit code | What to check |
|---|---|---|
| GOOD | 0 | The connection passed the selected check. In a comparison, IMPROVED marks a destination that now passes. |
| BAD | 1 | The client or server failed the key exchange check, or the connection lacked encryption. Check the client or server named in the output. REGRESSION marks a new BAD result. |
| STOP | 2 | Peek could not finish the check. Check the destination and look for incomplete reports before you retry. |

### Choose what to measure

| What you need to know | How to check it |
|---|---|
| Whether the client offers a supported post-quantum group | Use `PEEK` as the hostname, as in the pip test. |
| Which group a server selects in a replay | `run` replays the first TLS message to the server and stops before the handshake finishes. |
| Which connections a test suite makes | `all` lets the command finish. It reports the first server response for each observed TLS connection. |
| Which group a completed request used | Pass the group from a trusted application test to `app`. The [Go example](example/go/report.go) reads it from an HTTPS response. |

For example, run this from the root of a Node.js project you trust.

```sh
sh peek.sh all npm test
```

Use test data and omit passwords. The command can make real requests. Peek can miss brief connections, background services, HTTP/3 and traffic that bypasses the proxy. Reports can contain private hostnames. See [report examples and the Go test](docs/reports.md).

### Fail a pull request check on BAD or STOP

Add this step after your image build. Set the image, command and destination to match your test.

```yaml
- uses: xmpuspus/peek-quantum@v0.6.0
  with:
    image: my-app
    run: python app.py --test
    expect: api.example.com
    report: current.tsv
```

[See the full GitHub Actions workflow](docs/ci.md). The job fails on BAD or STOP.

## Fixes

To test a newer base image before you change your Dockerfile, run the following command.

```sh
sh peek.sh fix Dockerfile
```

Peek tests candidate images and prints a suggested change. It leaves the Dockerfile untouched. Run your app tests before you switch.

<details>
<summary>Example Dockerfile change</summary>

![Peek tests newer base images and prints two suggested edits.](assets/fix.gif)

</details>

| Component | Change to test |
|---|---|
| A program or an image on Debian 12 | Test the `trixie` variant in place of `bookworm` |
| Red Hat 9 | `sudo update-crypto-policies --set DEFAULT:PQ`, then restart |
| `ssh` | Run `sh peek.sh ssh HOST` to test a local SSH setting and print it |
| `git` | Use an SSH address, such as `git@HOST:you/project.git` |
| `curl`, `python3` or `ruby` on a Mac | Install a newer one, for example with Homebrew |
| `java`, `node` or `go` | Use Java 25, Node.js 22 or Go 1.24, or a newer version |
| Your own server | Use OpenSSL 3.5 for HTTPS and OpenSSH 9.9 for SSH, or a newer version |
| Your own database | PostgreSQL 18 needs OpenSSL 3.5 and [one line](docs/fixes.md#postgresql-needs-one-line-and-mysql-needs-version-267). For MySQL, use version 26.7 or newer |
| A SOPS file in Git | [Create a key, run `sops rotate`, then replace the passwords](docs/repo.md#repair-it-in-this-order-new-key-sops-rotate-new-passwords) |
| A third-party server | Contact the server operator |

See [the configuration examples and test results](docs/fixes.md).

## Check other tools, servers and encrypted files

| Check | Command |
|---|---|
| A tool in your app image | `sh peek.sh image my-app` |
| SSH settings for a host you use | `sh peek.sh ssh HOST` |
| A database or mail server you operate | `sh peek.sh server postgres://db.example.com/app` |
| Encrypted files in git history | `sh peek.sh repo` |
| A [list of your services](docs/ci.md#one-list-checks-all-your-servers-and-images) | `sh peek.sh list all.txt` or `sh peek.sh csv all.txt` |

<details>
<summary>PostgreSQL 18 and OpenSSL 3.5 may need an explicit <code>ssl_groups</code> setting</summary>

```sh
sh peek.sh server postgres://db.example.com/app
```

```
BAD: db.example.com:5432 accepts only old locks, such as X25519.
  A sufficiently powerful quantum computer can break
  classical key exchange such as X25519 or P-256.
  Only its owner can change that.
  If it is yours, use PostgreSQL 18 or newer with OpenSSL 3.5.
  Set this, and reload it:
    ssl_groups = 'X25519MLKEM768:X25519:prime256v1'
  With an older OpenSSL, the server cannot start again with that line.
```

Peek supports `mysql://`, `mariadb://`, `smtp://` and `imap://`. Peek checks the server without logging in.

</details>

<details>
<summary>Key rotation leaves earlier versions in Git history</summary>

```sh
sh peek.sh repo
```

![Peek checks a SOPS file before and after a key rotation.](assets/repo.gif)

Peek reads the Git history in your checkout without using your private key. See [the SOPS test and rotation procedure](docs/repo.md).

</details>

## Results from December 2026

The tables describe specific builds and connections. Retest the versions you deploy.

<details>
<summary>17 of 44 container images offered only classical key exchange in the language tool</summary>

We tested 44 official Docker images on 23 December 2026. In 17 of them, the language tool offered only classical key exchange.

| Language | Classical only | Offered post-quantum key exchange |
|---|---|---|
| Python 3.11 to 3.15 | on Debian 12 | on Debian 13 |
| Ruby 3.3 to 4.0 | on Debian 12 | on Debian 13 |
| PHP 8.2 to 8.6 | on Debian 12 | on Debian 13 |
| Java | 8, 11, 17 and 21 | 25 and 27 |
| Node.js 22, 24 and 26 | | all |
| Go 1.26 and 1.27 | | all |
| Rust 1 (cargo) | | all |

The runtime version alone doesn't determine the result. For example, [the Go version in `go.mod`](docs/fixes.md#nodejs-and-go-need-a-newer-version) can affect which groups an app offers. See [the image digests and commands](survey/README.md).

</details>

<details>
<summary>The first replies to Codex selected X25519MLKEM768 for its API and P-256 for GitHub</summary>

We ran five coding agents in clean containers on 24 December 2026. We used placeholder keys. The table shows the group in the first TLS reply for each destination, except where we note a separate check.

| Agent | API result | Other destinations |
|---|---|---|
| Claude Code 2.1.357 | X25519MLKEM768 | 2 selected X25519MLKEM768 |
| Codex 0.180.0 | X25519MLKEM768 | 2 selected X25519MLKEM768. P-256 for `github.com` via Git |
| Copilot CLI 1.0.129 | X25519 in a separate check of `api.githubcopilot.com` | X25519 for `api.github.com` |
| Gemini CLI 0.74.1 | X25519MLKEM768 | 1 selected X25519MLKEM768 |
| OpenCode 1.19.6 | Not reached | 2 destinations with STOP results |

Copilot CLI and OpenCode didn't reach their API endpoints during the runs. We tested the Copilot endpoint separately. An authenticated session may contact more services. See [the connection log](survey/agents.txt) or [the test script](survey/agents.sh).

</details>

<details>
<summary>31 of 40 developer services accepted post-quantum key exchange</summary>

We checked 40 servers on 24 December 2026. 31 of them accepted post-quantum key exchange. The nine below accepted only classical groups.

| Owner | Servers |
|---|---|
| GitHub | `github.com`, `api.github.com`, `ghcr.io` |
| Microsoft | `login.microsoftonline.com`, `dev.azure.com`, `mcr.microsoft.com` |
| Red Hat | `quay.io` |
| Ubuntu | `archive.ubuntu.com` |
| Let's Encrypt | `acme-v02.api.letsencrypt.org` |

[Results for all 40 servers](survey/servers.txt) · [How we chose the servers](survey/README.md#9-of-40-servers-that-developers-use-still-have-only-an-old-lock)

</details>

## Limits of the check

Peek checks key exchange for TLS and SSH. It doesn't check certificates, VPNs or compliance. A passing result covers only the connections you tested. If a proxy opens its own TLS connection, you may measure the proxy's connection to the server.

![The client lists the key exchange groups it supports. The server selects one.](assets/how-it-works.png)

[How Peek reads the handshake](docs/how-it-works.md)

Across [20 commands](tests/recorder.txt), Peek and a packet recorder both saw 205 connections. The recorder saw 6 more across 2 commands. Peek warned on both commands. Read the [test notes](tests/README.md) or run `python3 -m unittest`.

## Run Peek locally or through MCP

Peek uses `sh`, standard Unix tools and either Perl or `nc`. Install Perl for `all`, database and mail checks. The `repo` command needs Perl and Git. `image` and `fix` need Docker or Podman. On Windows, use a Linux shell.

| You use | Do this once |
|---|---|
| Claude Code, or another agent that reads skills | Copy the folder [skills/peek-quantum](skills/peek-quantum/SKILL.md) into `~/.claude/skills/` |
| Claude Desktop | [Check the signed bundle](docs/upgrade.md), then open `peek-quantum.mcpb` |
| Another app with MCP | Let it start `perl mcp/server.pl` from a copy of this repo |

The local MCP server checks tools, SSH and servers. It cannot run arbitrary app commands or images.

Use [Paste Quantum](https://github.com/xmpuspus/paste-quantum) to [check the signed Peek download](docs/upgrade.md) before installation.

[Add a tool](CONTRIBUTING.md) · [Report a false GOOD](SECURITY.md) · [Release notes](CHANGELOG.md) · [MIT license](LICENSE)
