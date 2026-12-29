# The tests try to fool the script

`peek.sh` answers one question: which lock does this connection use? The tests give it honest, broken and dishonest programs and servers. It must never print GOOD for an old lock.

## Run them

From the main folder of the repo:

```
python3 -m unittest
```

You need Python 3.10 or newer. The tests take two or three minutes. Each one works in its own temporary folder and removes it at the end.

On a small system without Python, run the short version:

```
sh tests/small.sh
```

## Each file proves one part

| File | What it proves |
|---|---|
| `test_reports.py` | The destination must match. The comparison ignores retries and stops for an incomplete run. |
| `test_messages.py` | The reader finds the right lock in good messages. The right bytes in the wrong place, cut messages and wrong lengths do not fool it. A second reader in Python agrees on 1,200 damaged messages. |
| `test_checks.py` | All checks give the right word, blame the right side, and end with the right number. This holds in every shell on the computer, with Perl and with `nc`. The script removes its files and stops the programs that it started, also after Control-C. A program that goes around `all` does not get a GOOD. |
| `test_databases.py` | A database or a mail server gets the right plain words, and then the usual check. Small stand-ins refuse, break off, or do not encrypt. The answers do not repeat a password. |
| `databases.sh` | The same check is right for real PostgreSQL, MySQL, MariaDB, Postfix and Dovecot, and OpenSSL sees the same lock. This one needs Docker and about 2 GB. |
| `test_repo.py` | `repo` gives the right answer for real files of SOPS, age and gpg, and for small made-up ones of other tools. A repo cannot hide a file, start a program or get something from the internet. This one needs git and Perl. |
| `test_real.py` | OpenSSL makes real connections in 20 combinations of settings, and the script reports the same lock from two messages. The samples from real programs give the right list too. This one needs OpenSSL 3.5 or newer. |
| `test_docs.py` | The commands and numbers in the documentation are right. |
| `test_mcp.py` | The MCP server gives the same answers as the script, to old and new clients. No input can start a command. |
| `dockerfiles.py` | `fix` sees the same images as the real Docker in random Dockerfiles, and it changes only their lines. This one needs Docker. |
| `recorder.sh` | A packet recorder sees the same connections as `all`, for 20 real commands. [The last result](recorder.txt) has a date. This one needs Docker and about 12 GB, so GitHub does not run it. |
| `small.sh` | The main checks also pass on small systems, such as Alpine and Fedora, with their own kind of `nc`. |

GitHub runs the Python tests on macOS and Linux for each change, and the ones with containers only on Linux. It also runs the GitHub Action of this repo on real container images.

## Where the samples come from

`samples/` holds the first messages of eight real programs. [list.json](samples/list.json) shows which ones. `python3 -m tests.make_samples` collects them again.

The samples hold a list of locks, random bytes, and the name `localhost` or `host.docker.internal`. We wrote four short files ourselves: three replies of a server and one plain request.

`samples/locked.bundle` is a git repo with 13 branches. Each branch is one story, such as a move to a new key without `sops rotate`. The files come from real SOPS, age and gpg, and the values are made up. `sh tests/make_locked.sh` makes it again. That needs the three tools, but the tests do not.

## See a test catch a mistake

Copy `peek.sh`, break something in the copy, and point the tests at it:

```
cp peek.sh /tmp/broken.sh
PEEK=/tmp/broken.sh python3 -m unittest
```

For example, change `type == "0033"` to `type == "002b"`. Then the script reads the wrong field, and many tests fail.
