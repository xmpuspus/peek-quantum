# Help with peek-quantum

## Add a tool

`sh peek.sh` and `sh peek.sh image` know a list of tools. To add one, change two places in [peek.sh](peek.sh):

1. Add its name to `tools=` near the top.
2. Add one line to `check_tool` that makes it connect to `https://$to/`. This is the line for curl:

```sh
    curl) set -- "$@" curl -sk --noproxy "$here" -m 5 "https://$to/";;
```

A good line follows these rules:

- It works offline and does not need an account.
- It does not go to a proxy, even if the settings of the tool have one. Give it the switch for that, such as `--noproxy` of `curl`.
- It does not change a file or a setting of the user.
- It uses the library that people use in their own programs.
- It ends by itself after a few seconds.

Then run `sh peek.sh` on a computer that has the tool, and put the answer into your pull request. The test `test_it_stays_on_this_computer` checks that the tool gets only an address of this computer.

## Report a wrong answer

Tell us the command, the answer and your system. If you can, also say what `openssl s_client -connect HOST:443` prints after `Negotiated TLS1.3 group`.

## Make a release

1. Change the version in `peek.sh`, `CHANGELOG.md`, `mcp/`, `skills/` and each `peek-quantum@v` in the documents. A test finds the ones that you forget.
2. After the merge, take a clean copy of `main` and run `sh mcp/pack.sh` there. It writes `peek-quantum.mcpb`, the file for Claude Desktop.
3. Make the release `vX.Y.Z` for the commit of that copy, with two files from it: `peek.sh` and `peek-quantum.mcpb`.

GitHub locks a release, so you cannot add a file later.

After that, a job puts the new version into the MCP registry.

## Run the tests

```sh
python3 -m unittest
sh tests/small.sh
shellcheck -s sh peek.sh
```

[This page](tests/README.md) says what each test proves. A change of `peek.sh` needs a test that fails without it.
