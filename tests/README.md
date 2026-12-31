# Key exchange and repository checks

The tests use valid, malformed and misleading messages. They check that `peek.sh` never reports GOOD for classical key exchange.

## Run the tests

Run the full test suite from the repo root.

```
python3 -m unittest
```

You need Python 3.10 or newer. The tests take two or three minutes. Each one works in its own temporary folder and removes it at the end.

The Linux job asks for one CPU for the client checks of `all` and `expect HOST all`. Peek and the child programs then share that CPU. The tests restore the original CPU set before the shutdown checks. If Linux refuses the change, the tests print a warning and use the existing CPU set. To use the same setting on Linux, run `PEEK_TEST_ONE_CPU=1 python3 -m unittest -v tests.test_checks.Whole tests.test_reports.Reports.test_whole`.

If Python is unavailable, run the short suite.

```
sh tests/small.sh
```

## Coverage by test file

| File | Coverage |
|---|---|
| `test_baseline.py` | Checks the report schema, digest and expected service and build. The Linux job requires the optional reader. |
| `test_session.py` | Checks private reports, policy decisions, incomplete input and the optional inventory. |
| `test_local_https.py` | Uses a local HTTPS service. The session job requires both groups in Python 3.15. Other runners can skip this case. |
| `test_packaging.py` and `test_upgrade.py` | Check the download instructions, bundle bytes, archive files and interrupted updates. The staging test needs a clean Git checkout. |
| `test_reports.py` | The destination must match. The comparison ignores retries and stops for an incomplete run. |
| `test_messages.py` | Checks valid messages, group IDs in the wrong field, truncated messages and incorrect lengths. Compares 1,200 malformed messages with a separate Python parser. |
| `test_checks.py` | Checks results, side attribution and exit codes in available shells with Perl and `nc`. Checks cleanup after Control-C. A connection that bypasses `all` cannot give GOOD. |
| `test_databases.py` | Checks plaintext TLS requests for database and mail protocols. Simulates refusals, disconnects and servers without TLS. Checks that the command output omits passwords. |
| `databases.sh` | Compares the groups Peek and OpenSSL report for PostgreSQL, MySQL, MariaDB, Postfix and Dovecot. Requires Docker and about 2 GB. |
| `test_repo.py` | Checks real SOPS, age and gpg files and fixtures for other tools. Tests for skipped files, unintended process starts and network fetches. Requires git and Perl. |
| `test_real.py` | Compares the groups reported by OpenSSL and Peek across 20 configurations. Checks group lists from real programs. Requires OpenSSL 3.5 or newer. |
| `test_docs.py` | Checks examples, links and counts in the docs. |
| `test_mcp.py` | Compares MCP and CLI results for old and new clients. Checks that MCP input cannot start a command. |
| `dockerfiles.py` | Compares the images `fix` and Docker recognise in generated Dockerfiles. Checks that only image lines change. Requires Docker. |
| `recorder.sh` | A packet recorder sees the same connections as `all`, for 20 real commands. [The last result](recorder.txt) has a date. This one needs Docker and about 12 GB, so GitHub does not run it. |
| `small.sh` | Runs the main checks on Alpine and Fedora with their versions of `nc`. |

GitHub runs the Python tests on an Intel Mac and Linux for each change. The weekly run uses an ARM Mac and Linux. It runs container tests on Linux and tests the GitHub Action on real images.

## Where the samples come from

`samples/` holds the first messages of eight real programs. [list.json](samples/list.json) shows which ones. `python3 -m tests.make_samples` collects them again.

The samples contain group lists, random bytes and the name `localhost` or `host.docker.internal`. Four fixtures are synthetic. Three are server replies and one is a plaintext request.

`samples/locked.bundle` has 13 git branches, each with a case such as changing recipients without `sops rotate`. The sample values are synthetic. `sh tests/make_locked.sh` rebuilds the bundle with SOPS, age and gpg. The test suite uses the bundle without those tools.

## See a test catch a mistake

Copy `peek.sh`, make a deliberate error in the copy and point the tests at it.

```
cp peek.sh /tmp/broken.sh
PEEK=/tmp/broken.sh python3 -m unittest
```

For example, change `type == "0033"` to `type == "002b"`. Tests fail because Peek reads the wrong field.
