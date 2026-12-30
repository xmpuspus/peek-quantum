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

## Update the group table

Check the sources in `policy/groups.json`. Change the names, classes, aliases and review date there. Run `python3 policy/generate.py`. Review the display names in the shell, the report schema and the [group guide](docs/groups.md). A change to the accepted groups also needs a new policy version and tests.

## Make a release

1. Update the version in `peek.sh`, `upgrade.sh`, `CHANGELOG.md`, `mcp/` and `skills/`. Update the release URLs, upgrade examples and `peek-quantum@v` references in the guides.
2. Wait for the test workflow on the merge commit, including macOS, database, session and build checks. Download the `distribution` artifact from that run.
3. From a clean checkout of the same commit, run `sh release.sh /path/to/new-folder`. Compare all five files byte for byte. Use the [build check](docs/upgrade.md) for each file with that source commit.
4. Sign the versioned list separately. It covers `peek.sh` and `peek-quantum.mcpb`. The build record also covers the toolkit tar, inventory and unsigned list.
5. Make a draft with `gh release create "$tag" --target "$commit" --draft`. Upload the five files and the list's `.minisig2` signature.
6. Download the six draft files into another private folder. Check names, bytes, target commit and the pinned key. Repeat the [Paste upgrade tests](https://github.com/xmpuspus/paste-quantum/blob/main/docs/distribution.md) with the new draft and two prior releases. Stop if a check fails.

```sh
# In the first folder
minisign -S -s "$SIGNING_KEY" -m "peek-quantum-$version.sha256"
# In the downloaded draft
list=peek-quantum-$version.sha256
sh "$PASTE/sums.sh" "$PEEK_KEY" "$list" "$list" peek.sh peek-quantum.mcpb
```

Use a version such as `0.6.0` and tag `v0.6.0`. Give users the public key through an independent channel. See [the upgrade guide](docs/upgrade.md).

GitHub locks a release, so you cannot add a file later.

After publication, repeat the checks and confirm each release asset with GitHub CLI. The registry job compares the script and bundle with a fresh build. Compare the registry's `fileSha256` with the public bundle.

## Run the tests

```sh
python3 -m unittest
sh tests/small.sh
shellcheck -s sh peek.sh
```

The [test guide](tests/README.md) lists coverage. If you change `peek.sh`, include a test that fails without the change.
