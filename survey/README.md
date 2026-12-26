# 17 of 44 official language images still use an old lock

We ran `sh peek.sh image` on 44 official Docker images on 23 December 2026. In each image, we looked at the language itself: `python3`, `node`, `ruby`, `php`, `go`, `java` or `cargo`.

| Images | Old lock | New lock |
|---|---|---|
| Python 3.11, 3.12, 3.13, 3.14 and 3.15 | 5 on Debian 12 | 5 on Debian 13 |
| Ruby 3.3, 3.4 and 4.0 | 3 on Debian 12 | 3 on Debian 13 |
| PHP 8.2, 8.3, 8.4, 8.5 and 8.6 | 5 on Debian 12 | 5 on Debian 13 |
| Java 8, 11, 17, 21, 25 and 27 (Temurin, on Ubuntu) | 4: Java 8 to 21 | 2: Java 25 and 27 |
| Node.js 22, 24 and 26 | | 6 on Debian 12 and 13 |
| Go 1.26 and 1.27 | | 4 on Debian 12 and 13 |
| Rust 1 | | 2 on Debian 12 and 13 |
| **All 44** | **17** | **27** |

## Why Debian decides for some languages

Python, Ruby and PHP use the OpenSSL library of the system. Debian 12 has OpenSSL 3.0, which does not know the new lock. Debian 13 has OpenSSL 3.5, which does.

Node.js, Go and cargo bring their own library, so the system does not matter for them. Java also brings its own.

## How we picked the images

Docker keeps [a public list of its official images](https://github.com/docker-library/official-images/tree/9f24735100/library). From that list of 22 December 2026, we took seven languages. For each one, we took every version in the list. If a version came on both Debian 12 and 13, we took both. We took the small builds where they exist.

[images.txt](images.txt) has all 44, and [images.csv](images.csv) has every answer with the exact digest of the image. The CSV also has the other tools that we found in the images, such as `curl` and `openssl`.

## These results cover the default settings on one day

- It shows what the language offers without any settings. An app can bring its own library and give another answer.
- It is a picture of one day. The images change every week.
- An old lock does not mean that an image is unsafe today.

## Do it again

You need Docker and about 6 GB of space:

```sh
sh survey/run.sh > survey/images.csv
```

## 9 of 40 servers that developers use still have only an old lock

On 24 December 2026, we also checked 40 servers. Developer tools and developers use them every day: for code, packages, images, system downloads, sign-in and AI.

| Owner | Only an old lock |
|---|---|
| GitHub | `github.com`, `api.github.com`, `ghcr.io` |
| Microsoft | `login.microsoftonline.com`, `dev.azure.com`, `mcr.microsoft.com` |
| Red Hat | `quay.io` |
| Ubuntu | `archive.ubuntu.com` |
| Let's Encrypt | `acme-v02.api.letsencrypt.org` |

The other 31 accept the new lock. [All answers are here](servers.txt).

- We chose the 40 by hand, so this is not a share of the internet.
- Two runs gave the same answers, and OpenSSL 4.1 agrees for each of the nine.
- A large service has many computers. Yours can reach another one and get another answer.
- An old lock does not mean that a server is unsafe today. It means that a recording can be opened later.
- The file has the words of version 0.3.1, such as "only an old lock, X25519". That server can have more old locks. Newer versions say "only old locks, such as X25519".

You can do it again in less than a minute:

```sh
sh survey/servers.sh
```

## Two of five AI coding agents have a connection with an old lock

On 24 December 2026, we ran five agents with `sh peek.sh all`, each in a clean container for 25 seconds at most. The key was made up, so the agents could not do real work. [All connections are here](agents.txt).

- For Copilot CLI, the old lock is on the side of `api.github.com`.
- For Codex, `git` makes the two old connections. Both sides must change there, because `github.com` has only an old lock too.
- Copilot CLI and OpenCode did not reach an AI service with this key. So we checked the one of Copilot CLI on its own.
- "Did not connect" means that the script did not see the pick of a server. It does not show a fault of that server.
- Compare the servers, and not the number of connections. An agent can try again many times.
- With a real login, an agent can contact more servers. We did not test that.
- The programs change every week. The numbers are from one day.

```sh
sh survey/agents.sh
```

## An old key opens a password that you change after `sops updatekeys`

On 25 December 2026, we made a small repo with sops 3.13.3 and age 1.4.0. We made up the passwords and the keys. [The result is here](sops.txt), and [this page](../docs/repo.md) explains it.

1. We locked two passwords with an old key.
2. We moved the file to a new key with `sops updatekeys`, and then we changed both passwords.
3. We gave the old key the file of today. SOPS could not open it.
4. We put the old lock from git history into that file. Then the old key opened both new passwords.
5. We ran `sops rotate` and changed the passwords again. After that, step 4 did not work any more.

This shows what a person with the old key can do. A person without it must first undo the old lock, and that needs a large quantum computer.

It needs git, sops and age, and it takes a few seconds:

```sh
sh survey/sops.sh
```
