# Changelog

## 0.6.0

- Check the script and desktop bundle before use. The release job now builds the same bytes from separate checkouts.
- Use the optional application policy to check a fresh HTTPS request. Export a private JSON report or a CycloneDX inventory.
- Existing shell commands and TSV reports still work.

## 0.5.2

- The pip demo shows which Python 3.12 image offers post-quantum key exchange.
- Client checks distinguish an offer from a server's choice. The terminal and MCP output explain what a BAD result means.
- The guides explain key exchange, file encryption and the limits of each check.

## 0.5.1

- Compare pip in the Bookworm and Trixie Python images.
- Peek marks interrupted reports as partial and shows connections that skip the proxy.
- Peek matches equivalent IPv6 addresses and checks the CPU variant when you compare images.
- Reports now show plain HTTP inside a tunnel and flag an incomplete replay.

## 0.5.0

- Use `expect` to check that your test reached the right service.
- Set `PEEK_REPORT` to a new file, then use `compare` to see what changed between builds.
- Give the GitHub Action a destination with `expect` and an output file with `report`.
- Use `app` with the group from a trusted application test. See [the Go example](docs/reports.md).
- A whole command can fail and have a BAD connection. The answer now shows both.
- [Check a signed release](docs/upgrade.md) before replacing your copy.

## 0.4.0

New checks:

- `sh peek.sh server postgres://db.example.com/app` checks a database. It also works for MySQL, MariaDB and mail servers (`smtp://` and `imap://`), and with the addresses that apps use.
- If such a server does not encrypt, the answer is BAD, and it comes at once.
- The page with fixes has the line for PostgreSQL, and the versions of MySQL and MariaDB that we tried.
- The MCP server can check databases and mail servers too.
- `sh peek.sh repo` finds the locked files in a git repo that an old lock opens, also in git history. It knows SOPS, age, Sealed Secrets, eyaml, dotenvx and ejson.
- The page about that check shows a test with real files. After `sops updatekeys` alone, the old key still opens a password that you change later.

Repaired:

- Before, `sh peek.sh server postgres://db.example.com/app` checked the web server of `db.example.com`, and it could say GOOD. For a kind of server that the script does not know, the answer is STOP now.
- That is also the answer for `rediss://` and `amqps://`. Give only the name and the port of such a server, for example `redis.example.com:6380`.
- The table of `csv` repeated a password from an address. Now no answer of a check repeats one. The table shows the kind of server, its name and its port.
- If another program printed an address with a token, or a setting such as `password=`, the answer of `run` repeated it. Now it shows only the server of an address, and `...` after such a setting.
- `fix` printed whole lines of the Dockerfile, and such a line can have a token. Now it shows only the lines that change, without their commands. For other lines, it gives the number and the old name.
- If a password had a space, the Action took a part of it for the name of a server. It connected to that name and showed it in the log. Now the answer is STOP, and it does not show the words. GitHub itself still shows the inputs of a step in the log.
- If a server name has several IPv4 or IPv6 addresses, the script checked only the first one of each kind. Now it checks each one, at most 16.
- On Linux, the script cut a port above 65535 to a smaller number, so the answer was about another port. Now such a port gets STOP.
- If a Dockerfile had quotes in `--platform="linux/amd64"`, `fix` checked the image for your own computer. Now it checks the platform of that line.
- The words "accepts only an old lock, P-256" were not clear, because such a server can also have other old locks. Now the answer says "accepts only old locks, such as P-256".
- On a busy Mac, a check sometimes waited without an end, and you had to stop it.
- On a busy computer, the check of a server sometimes printed a stray line, such as "od: No such file or directory". The answer was still right.

## 0.3.1

- On many company computers, `git`, `curl`, `wget` or `kubectl` has a proxy in its own settings. The check of the tools, on this computer and in an image, works there now. Before, the tool asked that proxy, and the answer was STOP.
- On Linux, `all` sometimes said STOP by mistake, if it looked at a program in the moment of its start. Now it looks again.

## 0.3.0

We did not publish version 0.2.0. Its work is in this one.

New checks:

- `sh peek.sh all COMMAND` runs a whole command and shows the connections that it makes, each with its lock.
- `sh peek.sh fix Dockerfile` tries newer images, checks them, and prints the change.
- `sh peek.sh a.com b.com c.com` checks many servers at once. You do not need the word `server`.
- `sh peek.sh list FILE` checks a list of servers and images, for a dated record. You can accept a known BAD until a day.
- `sh peek.sh csv FILE` writes the answers of a list as a table for a spreadsheet.

AI assistants can run the checks. There is a skill for coding agents, and an MCP server for Claude Desktop and other apps.

Better answers:

- A BAD for SSH shows a line for your settings that the script tried on your computer.
- A BAD for the tools in an image shows the command that looks for a newer one.
- The check of a server sends a first message as long as the one of a real program. Some network devices drop a long one, and then you get STOP.
- The script reads the answers of servers more strictly, and it knows seven more locks from drafts.
- The fixes have a line for Red Hat 9, and they explain the new warning of OpenSSH.
- Java images without a compiler get an answer now, and not STOP.
- The text fits a small window, and STOP is easy to see on a white one.
- The GitHub Action has the inputs `all` and `list`, and it writes the answers on the summary page.

Repaired:

- The page with fixes had an SSH line that stopped `ssh` on Ubuntu 20.04 to 24.04 and Debian 12. It has a line for each version now.
- On a Mac, about 1 of 100 Control-C did not end the script. Now it ends. In its first moments, you can need a second one.
- An early Control-C could leave a small process or an empty folder behind.

New pages: [40 servers that developers use, and five AI coding agents](survey/README.md).

## 0.1.0

The first version. One shell file with five checks:

- `sh peek.sh` checks the tools on this computer, offline.
- `run` checks a command and the server that it talks to.
- `image` checks a container image.
- `server` checks a server.
- `ssh` checks your SSH settings with a server.

It also has a GitHub Action, and a survey of 44 official container images.
