# How to fix a BAD answer

Find the part that the answer blames, and change it. Then run the same check again.

| The answer blames | Go to |
|---|---|
| An image or a program on Debian 12 | [Debian 12 has an old OpenSSL](#debian-12-has-an-old-openssl) |
| `java` | [Java needs version 25](#java-needs-version-25) |
| `ssh` | [SSH puts an old lock first](#ssh-puts-an-old-lock-first) |
| `git`, `curl`, `python3` or `ruby` on a Mac | [macOS has its own old library](#macos-has-its-own-old-library) |
| `node` or `go` | [Node.js and Go need a newer version](#nodejs-and-go-need-a-newer-version) |
| Your server | [nginx](#nginx-needs-openssl-35), [cloud](#a-cloud-load-balancer-has-its-own-setting) or [SSH](#an-ssh-server-needs-a-newer-openssh) |
| Somebody else's server | [Only its owner can change it](#only-the-owner-can-change-a-server) |

## Debian 12 has an old OpenSSL

Python, Ruby, PHP, curl and many other programs use the OpenSSL library of the system. The new lock came with OpenSSL 3.5. Debian 12 has version 3.0, and Debian 13 has 3.5.

In a Dockerfile, change `bookworm` to `trixie`:

```diff
-FROM python:3.12-slim-bookworm
+FROM python:3.12-slim-trixie
```

Your own packages then come from Debian 13 too, so run your tests.

## Java needs version 25

In our survey, Java 8, 11, 17 and 21 offer only old locks. Java 25 and 27 offer the new one:

```diff
-FROM eclipse-temurin:21-jdk
+FROM eclipse-temurin:25-jdk
```

If you cannot change the version, put a proxy such as nginx in front, and let the proxy make the outside connections.

## SSH puts an old lock first

SSH uses the first lock of your list that the server has too. The ssh of macOS 15 has the new lock, but its settings put an old one first.

Add this line at the top of `~/.ssh/config`, above the first `Host`:

```
KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512
```

The `^` moves these two to the front and keeps the rest of the list. [This worked](../survey/servers.txt) with GitHub, GitLab and Bitbucket. You can try it before you change the file:

```sh
sh peek.sh ssh -o KexAlgorithms=^mlkem768x25519-sha256 github.com
```

An old ssh may not know one of the two and stop with an error. Then remove the one that it shows. The second one, with `sntrup761`, is an older design that is also made to stay safe.

## macOS has its own old library

The `git`, `curl`, `python3` and `ruby` of macOS 15 use a library that offers only old locks. The `git` of Homebrew uses the same library.

- **git:** use an SSH address, for example `git@github.com:you/project.git`. Add the line for SSH above.
- **python3:** install Python with `brew install python`. It got GOOD on our Mac on 23 December 2026.
- **curl and ruby:** install them with Homebrew too, and check the new copy before you trust it:

```sh
sh peek.sh run "$(brew --prefix)/opt/curl/bin/curl" https://example.com
```

## Node.js and Go need a newer version

- Node.js 20 offers only old locks. Node.js 22, 24 and 26 offer the new one.
- Go has the new lock [since version 1.24](https://go.dev/doc/go1.24#cryptotlspkgcryptotls).
- `GODEBUG=tlsmlkem=0` turns it off in Go. Look for that setting if a new version gets BAD.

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

## A cloud load balancer has its own setting

We did not test these ourselves. Follow the page of your provider, and then run `sh peek.sh server your-host`.

- **AWS:** choose a security policy with `PQ` in its name. [The AWS page](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html) lists them. A load balancer that you make with the command line or CloudFormation gets an older policy.
- **Google Cloud:** see [Post-quantum TLS](https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls).

## An SSH server needs a newer OpenSSH

OpenSSH has a new lock since version 9.0, and it uses ML-KEM first since version 10.0. [The OpenSSH team explains both](https://www.openssh.com/pq.html). If your server is new enough and still has only old locks, look for a `KexAlgorithms` line in `/etc/ssh/sshd_config`.

## Only the owner can change a server

Ask the owner, and show them the answer of the script. Until they change it, look for another way in. For example, github.com refuses the new lock over HTTPS and accepts it over SSH.
