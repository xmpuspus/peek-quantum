# Changelog

## 0.3.0

New:

- `sh peek.sh csv FILE` writes the answers of a list as a table for a spreadsheet.
- AI assistants can run the checks. There is a skill for coding agents, and an MCP server for Claude Desktop and other apps.

Repaired:

- On a full disk, the check of several servers could say "all 0 servers use the new lock". It says STOP now.
- If the platform of an image is in an `ARG` line, `fix` says STOP. Before, it checked the platform of your computer.
- `all` does not pass the password for a proxy on to a server any more.
- `fix` also shows the change if `--platform` is on a line of its own.
- On a Mac, `all` first checks that `lsof` works.

A new test compares `fix` with the real Docker on random Dockerfiles.

## 0.2.0

New checks:

- `sh peek.sh all COMMAND` runs a whole command and shows the connections that it makes, each with its lock.
- `sh peek.sh fix Dockerfile` tries newer images, checks them, and prints the change.
- `sh peek.sh a.com b.com c.com` checks many servers at once. You do not need the word `server`.
- `sh peek.sh list FILE` checks a list of servers and images, for a dated record. You can accept a known BAD until a day.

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
- On a Mac, about 1 of 100 Control-C did not end the script. Now it ends.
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
