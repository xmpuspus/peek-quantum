# Restore post-quantum key exchange

If Peek reports BAD, use its output to find which client or server needs an update. Repeat the same check after the update.

| Peek reports a problem with | Instructions |
|---|---|
| An image or a program on Debian 12 | [Debian 12 has an old OpenSSL](#debian-12-has-an-old-openssl) |
| A program on Red Hat 9 | [Red Hat 9 needs one setting](#red-hat-9-needs-one-setting) |
| `git` on Debian or Ubuntu | [git uses another library there](#git-uses-another-library-on-debian-and-ubuntu) |
| `java` | [Java needs version 25](#java-needs-version-25) |
| `ssh` | [SSH puts an old lock first](#ssh-puts-an-old-lock-first) |
| `git`, `curl`, `python3` or `ruby` on a Mac | [macOS has its own old library](#macos-has-its-own-old-library) |
| `node` or `go` | [Node.js and Go need a newer version](#nodejs-and-go-need-a-newer-version) |
| Your server | [nginx](#nginx-needs-openssl-35), [cloud](#a-cloud-load-balancer-has-its-own-setting) or [SSH](#an-ssh-server-needs-a-newer-openssh) |
| Your database | [PostgreSQL needs one line, and MySQL needs version 26.7](#postgresql-needs-one-line-and-mysql-needs-version-267) |
| A locked file in git | [A new key, then `sops rotate`, then new passwords](repo.md#repair-it-in-this-order-new-key-sops-rotate-new-passwords) |
| Somebody else's server | [Only its owner can change it](#only-the-owner-can-change-a-server) |

## Debian 12 has an old OpenSSL

Python, Ruby, PHP and curl use the system OpenSSL library. OpenSSL 3.5 added post-quantum key exchange support. Debian 12 uses OpenSSL 3.0 and Debian 13 uses 3.5.

Peek can test a newer image and print the Dockerfile lines to change.

```sh
sh peek.sh fix Dockerfile
```

For these Debian images, change `bookworm` to `trixie`.

```diff
-FROM python:3.12-slim-bookworm
+FROM python:3.12-slim-trixie
```

Run your tests after the change because the image now uses Debian 13 packages.

Ubuntu 22.04 and 24.04 use OpenSSL 3.0. Ubuntu 26.04 supports post-quantum key exchange.

## Red Hat 9 needs one setting

Red Hat Enterprise Linux 9.9 supports post-quantum key exchange with the following system-wide setting. Restart the computer after applying it.

```sh
sudo update-crypto-policies --set DEFAULT:PQ
```

We tried it in the official `ubi9` image on 24 December 2026. Before the line, `ssh`, `git`, `curl`, `openssl` and `python3` got BAD. After it, all five got GOOD. In the `ubi10` image, version 10.3, all five got GOOD without a change. [Red Hat explains the setting](https://www.redhat.com/en/blog/whats-new-post-quantum-cryptography-rhel-101).

## git uses another library on Debian and Ubuntu

On Debian and Ubuntu, Git uses GnuTLS for HTTPS. In the 24 December 2026 tests, Git offered only classical groups on Debian 13 and Ubuntu 26.04. We found no setting to enable post-quantum key exchange.

Use an SSH address for your projects, for example `git@github.com:you/project.git`. Then [check SSH](#ssh-puts-an-old-lock-first).

## Java needs version 25

In the survey, Java 8, 11, 17 and 21 offered only classical groups. Java 25 and 27 offered a post-quantum group.

```diff
-FROM eclipse-temurin:21-jdk
+FROM eclipse-temurin:25-jdk
```

If you cannot update Java, use a proxy such as nginx to make the external connections.

## SSH puts an old lock first

SSH uses the first key exchange algorithm in the client’s list that the server supports. The macOS 15 SSH client supports post-quantum key exchange but prefers a classical algorithm by default.

OpenSSH 10.1 and newer warn when a connection uses classical key exchange.

```
** WARNING: connection is not using a post-quantum key exchange algorithm.
```

Then run `sh peek.sh ssh HOST` with the same host. If the server offers only classical algorithms, its owner must update it. If your side is the cause, the script shows the line to add. [The OpenSSH team explains the warning](https://www.openssh.com/pq.html).

Check your client version with `ssh -V`. If the settings include a name that the client does not recognise, the connection fails.

| Your version | For example | Value for `KexAlgorithms` |
|---|---|---|
| 9.9 or newer | macOS 15, Debian 13, Ubuntu 26.04 | `^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com` |
| 8.5 to 9.8 | Debian 12, Ubuntu 22.04 and 24.04 | `^sntrup761x25519-sha512@openssh.com` |
| Older | Ubuntu 20.04 | Update ssh first |

Test the value on one connection before editing your settings.

```sh
sh peek.sh ssh -o KexAlgorithms=^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com github.com
```

If Peek returns GOOD, add the line above the first `Host` in `~/.ssh/config`. This line works with SSH 9.9 or newer.

```
KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com
```

The `^` moves these algorithms to the front and keeps the rest of the list. The older `sntrup761` algorithm supports post-quantum key exchange.

On 24 December 2026, the first value worked with GitHub, GitLab and Bitbucket. The second one worked with GitHub only. GitLab and Bitbucket had only the newer design, so they need ssh 9.9 or newer on your side.

## macOS has its own old library

The system `git`, `curl`, `python3` and `ruby` on macOS 15 use a library that offers only classical groups. Homebrew Git uses the same library.

- For Git, use an SSH address such as `git@github.com:you/project.git`. Then add [the line for SSH](#ssh-puts-an-old-lock-first).
- Install Python with `brew install python`. This gave GOOD on our Mac on 23 December 2026.
- Install Ruby with `brew install ruby` and repeat the check.
- Install curl with `brew install curl`. Use its full path to avoid running the system curl.

```sh
sh peek.sh run "$(brew --prefix)/opt/curl/bin/curl" https://example.com
```

## Node.js and Go need a newer version

- Node.js 20 offers only classical groups. Node.js 22, 24 and 26 offer a post-quantum group.
- Go supports post-quantum key exchange [since version 1.24](https://go.dev/doc/go1.24#cryptotlspkgcryptotls).

A `go` line of 1.23 or lower in `go.mod` keeps the older defaults. A newer Go compiler can still produce an app that offers only classical groups.

| `go.mod` says | An app from Go 1.26 |
|---|---|
| `go 1.22` or `go 1.23` | BAD |
| `go 1.24` or `go 1.26` | GOOD |

We ran each case three times on 24 December 2026. Update the `go` line, then rebuild the app.

```sh
go mod edit -go=1.24
```

`GODEBUG=tlsmlkem=0` disables post-quantum key exchange. Check for that setting if a newer build gets BAD.

## nginx needs OpenSSL 3.5

nginx supports post-quantum key exchange by default with OpenSSL 3.5. An older `ssl_ecdh_curve` list can exclude it. Remove that line or put the post-quantum group first.

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```

[This script](../survey/nginx.sh) repeats the checks with official images.

| Image | Default settings | Classical groups only | Post-quantum group first |
|---|---|---|---|
| `nginx:alpine` | GOOD | BAD | GOOD |
| `nginx:stable-bookworm` | BAD | BAD | Its OpenSSL 3.0 lacks post-quantum support |

The nginx team explains it [in their blog](https://blog.nginx.org/blog/pqc-nginx).

## PostgreSQL needs one line, and MySQL needs version 26.7

PostgreSQL 18 and 19 support post-quantum key exchange with OpenSSL 3.5. The default group list omits it. Add this line to `postgresql.conf` and reload PostgreSQL.

```
ssl_groups = 'X25519MLKEM768:X25519:prime256v1'
```

Before editing the settings, run `openssl version` on the server. Older OpenSSL versions cause a reload to keep the old settings. The server then cannot start with this line. We saw this with `postgres:18-bookworm` and OpenSSL 3.0.

PostgreSQL 16 and 17 do not know this setting, and we did not find another one that works.

MySQL 26.7 supports post-quantum key exchange by default. Version 9.7 offers only classical groups. MariaDB uses the system OpenSSL library and needs version 3.5.

These results are from checks of official images on 25 December 2026.

| Image | Result |
|---|---|
| `postgres:16`, `17`, `18` and `19` | TLS requires a certificate. With a certificate, the default settings offer only classical groups |
| `postgres:18` and `19`, with a certificate and the line above | GOOD |
| `postgres:18-bookworm`, with a certificate and the line above | It does not start, because the image has OpenSSL 3.0 |
| `mysql:8.0`, `8.4` and `9.7` | Classical groups only |
| `mysql:26.7` and `26.10` | GOOD |
| `mariadb:10.6` and `10.11` | It does not encrypt |
| `mariadb:11.4`, `11.8` and `12.3` | Classical groups only with OpenSSL 3.0 |
| `mariadb:13.1` | GOOD. The image has OpenSSL 3.5 |

[This script](../tests/databases.sh) tries the main ones again.

The app must offer a post-quantum group to negotiate one. Some apps need settings changes to use TLS. PostgreSQL’s `pg_stat_ssl` shows which connections use TLS and omits the key exchange group.

For a database of a cloud provider, look for `ssl_groups` in its settings. We did not test one.

## Postfix and Dovecot support post-quantum key exchange with OpenSSL 3.5

On 25 December 2026, Postfix 3.11.8 and Dovecot 2.4.5 from Alpine Linux gave GOOD with their default settings. Both use the system OpenSSL library. An older Postfix `tls_eecdh_auto_curves` list can exclude post-quantum groups.

## A cloud load balancer has its own setting

We did not test these ourselves. Follow the page of your provider, and then run `sh peek.sh server your-host`.

- On AWS, choose a security policy with `PQ` in its name. A load balancer created through the CLI or CloudFormation gets an older policy. [AWS security policies](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html)
- For Google Cloud, see [Post-quantum TLS](https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls).

## An SSH server needs a newer OpenSSH

OpenSSH 9.0 added post-quantum key exchange. OpenSSH 10.0 puts ML-KEM first. If a newer server offers only classical algorithms, check `KexAlgorithms` in `/etc/ssh/sshd_config`. [OpenSSH version details](https://www.openssh.com/pq.html)

## Only the owner can change a server

Send the Peek result to the server owner. Check another protocol if the service supports one. For example, github.com accepts post-quantum key exchange over SSH and declines it over HTTPS.
