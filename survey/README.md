# 17 of 44 official language images offered only classical key exchange

On 23 December 2026, we ran `sh peek.sh image` on 44 official Docker images. We checked `python3`, `node`, `ruby`, `php`, `go`, `java` or `cargo` according to the image.

| Images | Classical groups only | Post-quantum group offered |
|---|---|---|
| Python 3.11, 3.12, 3.13, 3.14 and 3.15 | 5 on Debian 12 | 5 on Debian 13 |
| Ruby 3.3, 3.4 and 4.0 | 3 on Debian 12 | 3 on Debian 13 |
| PHP 8.2, 8.3, 8.4, 8.5 and 8.6 | 5 on Debian 12 | 5 on Debian 13 |
| Java 8, 11, 17, 21, 25 and 27 (Temurin, on Ubuntu) | 4 with Java 8 to 21 | 2 with Java 25 and 27 |
| Node.js 22, 24 and 26 | | 6 on Debian 12 and 13 |
| Go 1.26 and 1.27 | | 4 on Debian 12 and 13 |
| Rust 1 | | 2 on Debian 12 and 13 |
| **All 44** | **17** | **27** |

## Python, Ruby and PHP use Debian’s OpenSSL

Python, Ruby and PHP use the system OpenSSL library. Debian 12 ships OpenSSL 3.0. Debian 13 ships OpenSSL 3.5, which supports post-quantum groups.

Node.js, Go, cargo and Java use their own libraries, so the system OpenSSL version does not control their results.

## How we picked the images

Docker keeps [a public list of its official images](https://github.com/docker-library/official-images/tree/9f24735100/library). From that list of 22 December 2026, we took seven languages. For each one, we took every version in the list. If a version came on both Debian 12 and 13, we took both. We took the small builds where they exist.

[images.txt](images.txt) has all 44 image tags. [images.csv](images.csv) records each result and exact image digest, plus checks for tools such as `curl` and `openssl`.

## These results cover the default settings on one day

- The results show what the default runtime offers. An app that uses a different library can offer different groups.
- The results describe the image versions in the December 23 run. The images change weekly.

## Repeat the image checks

Install Docker and allow about 6 GB of space.

```sh
sh survey/run.sh > survey/images.csv
```

## 9 of 40 servers that developers use still have only an old lock

On 24 December 2026, we checked 40 servers used for code, packages, images, system downloads, sign-in and AI.

| Owner | Only an old lock |
|---|---|
| GitHub | `github.com`, `api.github.com`, `ghcr.io` |
| Microsoft | `login.microsoftonline.com`, `dev.azure.com`, `mcr.microsoft.com` |
| Red Hat | `quay.io` |
| Ubuntu | `archive.ubuntu.com` |
| Let's Encrypt | `acme-v02.api.letsencrypt.org` |

The other 31 accepted post-quantum key exchange. [Full server results](servers.txt)

- We chose the 40 servers by hand. The results apply to those servers.
- Two runs gave the same results. OpenSSL 4.1 gave the same results for the nine listed servers.
- A hostname can route your connection to a different server and return a different result.
- A sufficiently powerful quantum computer can break classical key exchange such as X25519, P-384 and P-521. That can expose recorded sessions.
- The file has the words of version 0.3.1, such as "only an old lock, X25519". That server can have more old locks. Newer versions say "only old locks, such as X25519".

The server checks take less than a minute to repeat.

```sh
sh survey/servers.sh
```

## Two of five AI coding agents used classical key exchange

On 24 December 2026, we ran five agents with `sh peek.sh all`, each in a clean container for up to 25 seconds. We used a dummy key to prevent real work. [Recorded connections](agents.txt)

- For Copilot CLI, `api.github.com` offered only classical groups.
- For Codex, `git` made the two connections using classical key exchange. Git offered only classical groups, and the separate check of `github.com` found only classical support.
- Copilot CLI and OpenCode did not reach an AI service with this key. We checked the Copilot CLI endpoint separately.
- "Did not connect" means Peek did not record the server’s group choice.
- Compare results by server because the agent can retry a connection.
- With a real login, an agent can contact more servers. We did not test that.
- The programs change weekly. The counts describe this run only.

```sh
sh survey/agents.sh
```

## An old key opens a password that you change after `sops updatekeys`

On 25 December 2026, we made a small repo with sops 3.13.3 and age 1.4.0. We made up the passwords and the keys. [The result is here](sops.txt), and [this page](../docs/repo.md) explains it.

At the start of the test, the file held two passwords encrypted for an old key. After `sops updatekeys` changed the recipient, we changed both passwords.
SOPS refused the old key against the current file. The test showed that the original recipient entry in git history still exposed the same file key and both new passwords.
After `sops rotate` and another password change, the old key could no longer access the new passwords.

The test used the old recipient key. Without that key, the file in git history is still encrypted. A sufficiently powerful quantum computer can break the older X25519 key exchange.

Repeating the test takes a few seconds and needs git, sops and age.

```sh
sh survey/sops.sh
```
