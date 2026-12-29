# Contribute to peek-quantum

## Add a tool

To add a tool to `sh peek.sh` and `sh peek.sh image`, edit two places in [peek.sh](peek.sh).

1. Add its name to `tools=` near the top.
2. In `check_tool`, add a command that connects to `https://$to/`. The curl entry is the example below.

```sh
    curl) set -- "$@" curl -sk --noproxy "$here" -m 5 "https://$to/";;
```

The command must meet these requirements.

- It works offline and does not need an account.
- If the tool has proxy settings, bypass them with a flag such as curl’s `--noproxy`.
- It does not change a file or a setting of the user.
- It uses the library that people use in their own programs.
- It ends by itself after a few seconds.

Then run `sh peek.sh` on a computer that has the tool, and put the answer into your pull request. The test `test_it_stays_on_this_computer` checks that the tool gets only an address of this computer.

## Report a wrong answer

Include the command, its output and your system. If available, include what `openssl s_client -connect HOST:443` prints after `Negotiated TLS1.3 group`.

## Make a release

1. Update the version in `peek.sh`, `upgrade.sh`, `CHANGELOG.md`, `mcp/` and `skills/`. Update the release URLs, upgrade examples and `peek-quantum@v` references in the guides.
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

Use a version such as `0.5.2` and tag `v0.5.2`. Give users the public key through an independent channel. See [the upgrade guide](docs/upgrade.md).

GitHub locks a release, so you cannot add a file later.

After that, a job puts the new version into the MCP registry.

## Run the tests

```sh
python3 -m unittest
sh tests/small.sh
shellcheck -s sh peek.sh
```

The [test guide](tests/README.md) lists coverage. If you change `peek.sh`, include a test that fails without the change.
