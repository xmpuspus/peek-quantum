# How to fix a BAD answer

Find the part that the answer blames, and change it. Then run the same check again.

| The answer blames | Go to |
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

Python, Ruby, PHP, curl and many other programs use the OpenSSL library of the system. The new lock came with OpenSSL 3.5. Debian 12 has version 3.0, and Debian 13 has 3.5.

The script can find the change for you. It tries a newer image first, and then it prints the lines to change:

```sh
sh peek.sh fix Dockerfile
```

Often, you only change `bookworm` to `trixie`:

```diff
-FROM python:3.12-slim-bookworm
+FROM python:3.12-slim-trixie
```

Your own packages then come from Debian 13 too, so run your tests.

Ubuntu 22.04 and 24.04 have version 3.0 as well, and Ubuntu 26.04 has the new lock.

## Red Hat 9 needs one setting

Red Hat Enterprise Linux 9.9 has the new lock, but it is off. This line switches it on for the whole system. Restart the computer after it:

```sh
sudo update-crypto-policies --set DEFAULT:PQ
```

We tried it in the official `ubi9` image on 24 December 2026. Before the line, `ssh`, `git`, `curl`, `openssl` and `python3` got BAD. After it, all five got GOOD. In the `ubi10` image, version 10.3, all five got GOOD without a change. [Red Hat explains the setting](https://www.redhat.com/en/blog/whats-new-post-quantum-cryptography-rhel-101).

## git uses another library on Debian and Ubuntu

There, `git` uses GnuTLS for HTTPS, and not OpenSSL. In our tests on 24 December 2026, it offered only old locks, also on Debian 13 and Ubuntu 26.04. We do not know a setting that fixes it.

Use an SSH address for your projects, for example `git@github.com:you/project.git`. Then [check SSH](#ssh-puts-an-old-lock-first).

## Java needs version 25

In our survey, Java 8, 11, 17 and 21 offer only old locks. Java 25 and 27 offer the new one:

```diff
-FROM eclipse-temurin:21-jdk
+FROM eclipse-temurin:25-jdk
```

If you cannot change the version, put a proxy such as nginx in front, and let the proxy make the outside connections.

## SSH puts an old lock first

SSH uses the first lock of your list that the server has too. The ssh of macOS 15 has the new lock, but its settings put an old one first.

OpenSSH 10.1 and newer show this warning when a connection uses an old lock:

```
** WARNING: connection is not using a post-quantum key exchange algorithm.
```

Then run `sh peek.sh ssh HOST` with the same host. If the server has only old locks, its owner must update it. If your side is the cause, the script shows the line to add. [The OpenSSH team explains the warning](https://www.openssh.com/pq.html).

**The right line depends on your version of ssh.** If ssh does not know a name in the line, it stops. Then you cannot connect at all. So look at your version first, with `ssh -V`:

| Your version | For example | Value for `KexAlgorithms` |
|---|---|---|
| 9.9 or newer | macOS 15, Debian 13, Ubuntu 26.04 | `^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com` |
| 8.5 to 9.8 | Debian 12, Ubuntu 22.04 and 24.04 | `^sntrup761x25519-sha512@openssh.com` |
| Older | Ubuntu 20.04 | Update ssh first |

Try the value before you change a file. This command leaves your settings alone:

```sh
sh peek.sh ssh -o KexAlgorithms=^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com github.com
```

If it says GOOD, add the line at the top of `~/.ssh/config`, above the first `Host`. This is the line for version 9.9 or newer:

```
KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com
```

The `^` moves these names to the front and keeps the rest of the list. The name with `sntrup761` is an older design that is also made to stay safe.

On 24 December 2026, the first value worked with GitHub, GitLab and Bitbucket. The second one worked with GitHub only. GitLab and Bitbucket had only the newer design, so they need ssh 9.9 or newer on your side.

## macOS has its own old library

The `git`, `curl`, `python3` and `ruby` of macOS 15 use a library that offers only old locks. The `git` of Homebrew uses the same library.

- **git:** use an SSH address, for example `git@github.com:you/project.git`. Then add [the line for SSH](#ssh-puts-an-old-lock-first).
- **python3:** install Python with `brew install python`. It got GOOD on our Mac on 23 December 2026.
- **ruby:** install it with `brew install ruby`, and check it again.
- **curl:** install it with `brew install curl`. Your Mac still starts the old one, so use the full path of the new one:

```sh
sh peek.sh run "$(brew --prefix)/opt/curl/bin/curl" https://example.com
```

## Node.js and Go need a newer version

- Node.js 20 offers only old locks. Node.js 22, 24 and 26 offer the new one.
- Go has the new lock [since version 1.24](https://go.dev/doc/go1.24#cryptotlspkgcryptotls).

**Look at your `go.mod` too.** Go keeps the old settings if the `go` line in that file says 1.23 or lower. So an app that you build with the newest Go can still offer only old locks:

| `go.mod` says | An app from Go 1.26 |
|---|---|
| `go 1.22` or `go 1.23` | BAD |
| `go 1.24` or `go 1.26` | GOOD |

We ran each one three times on 24 December 2026. This command changes the line. Then build the app again:

```sh
go mod edit -go=1.24
```

`GODEBUG=tlsmlkem=0` also turns the new lock off. Look for that setting if a new version gets BAD.

## nginx needs OpenSSL 3.5

With OpenSSL 3.5, nginx has the new lock and does not need a setting. An old `ssl_ecdh_curve` line can still turn it off. Remove that line, or put the new lock first:

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```

We tried this with the official images, and [this script](../survey/nginx.sh) does it again:

| Image | Without the line | With an old list | With the new lock first |
|---|---|---|---|
| `nginx:alpine` | GOOD | BAD | GOOD |
| `nginx:stable-bookworm` | BAD | BAD | Its OpenSSL 3.0 does not know the new lock |

The nginx team explains it [in their blog](https://blog.nginx.org/blog/pqc-nginx).

## PostgreSQL needs one line, and MySQL needs version 26.7

With OpenSSL 3.5, PostgreSQL 18 and 19 can use the new lock, but their default list leaves it out. Put this line into `postgresql.conf`, and reload the server:

```
ssl_groups = 'X25519MLKEM768:X25519:prime256v1'
```

**Check the version of OpenSSL first.** Run `openssl version` on the server. With an older one, the reload keeps the old settings, and the server cannot start again with that line. We saw this with `postgres:18-bookworm`, which has OpenSSL 3.0.

PostgreSQL 16 and 17 do not know this setting, and we did not find another one that works.

MySQL 26.7 has the new lock and does not need a setting. Version 9.7 does not have it. MariaDB uses the OpenSSL library of the system, so it needs OpenSSL 3.5.

We tried these official images on 25 December 2026:

| Image | As it comes |
|---|---|
| `postgres:16`, `17`, `18` and `19` | It does not encrypt until you give it a certificate. With one, it has only old locks |
| `postgres:18` and `19`, with a certificate and the line above | GOOD |
| `postgres:18-bookworm`, with a certificate and the line above | It does not start, because the image has OpenSSL 3.0 |
| `mysql:8.0`, `8.4` and `9.7` | Only old locks |
| `mysql:26.7` and `26.10` | GOOD |
| `mariadb:10.6` and `10.11` | It does not encrypt |
| `mariadb:11.4`, `11.8` and `12.3` | Only old locks, because the image has OpenSSL 3.0 |
| `mariadb:13.1` | GOOD. The image has OpenSSL 3.5 |

[This script](../tests/databases.sh) tries the main ones again.

**A GOOD server is only one half.** The app must offer the new lock too. Some apps connect without encryption until you change their settings. In PostgreSQL, the table `pg_stat_ssl` shows which connections use encryption. It does not show the lock.

For a database of a cloud provider, look for `ssl_groups` in its settings. We did not test one.

## Mail servers have the new lock with OpenSSL 3.5

On 25 December 2026, Postfix 3.11.8 and Dovecot 2.4.5 from Alpine Linux got GOOD without a setting for the lock. Both use the OpenSSL library of the system. In Postfix, an old `tls_eecdh_auto_curves` line can turn the new lock off.

## A cloud load balancer has its own setting

We did not test these ourselves. Follow the page of your provider, and then run `sh peek.sh server your-host`.

- **AWS:** choose a security policy with `PQ` in its name. [The AWS page](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html) lists them. A load balancer that you make with the command line or CloudFormation gets an older policy.
- **Google Cloud:** see [Post-quantum TLS](https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls).

## An SSH server needs a newer OpenSSH

OpenSSH has a new lock since version 9.0, and it uses ML-KEM first since version 10.0. [The OpenSSH team explains both](https://www.openssh.com/pq.html). If your server is new enough and still has only old locks, look for a `KexAlgorithms` line in `/etc/ssh/sshd_config`.

## Only the owner can change a server

Ask the owner, and show them the answer of the script. Until they change it, look for another way in. For example, github.com refuses the new lock over HTTPS and accepts it over SSH.
