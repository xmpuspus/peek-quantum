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
2. From a clean checkout of the merge commit, run `sh release.sh /path/to/new-folder`.
3. Check the two files in that private folder. Sign the versioned list with the release key.
4. Make a draft for that commit. Include `peek.sh`, `peek-quantum.mcpb`, the list and its `.minisig2` signature.
5. Download the draft into another private folder. Check it with the pinned public key before publication.

```sh
# In the first folder
minisign -S -s "$SIGNING_KEY" -m "peek-quantum-$version.sha256"
# In the downloaded draft
list=peek-quantum-$version.sha256
sh "$PASTE/sums.sh" "$PEEK_KEY" "$list" "$list" peek.sh peek-quantum.mcpb
```

Use a version such as `0.5.1` and tag `v0.5.1`. Give users the public key through an independent channel. See [the upgrade guide](docs/upgrade.md).

GitHub locks a release, so you cannot add a file later.

After that, a job puts the new version into the MCP registry.

## Run the tests

```sh
python3 -m unittest
sh tests/small.sh
shellcheck -s sh peek.sh
```

[This page](tests/README.md) says what each test proves. A change of `peek.sh` needs a test that fails without it.
