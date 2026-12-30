# Check both upgrade files against the signed list

For first use with a signed-in GitHub CLI, [check the script first](../README.md#check-the-download). To check the desktop bundle, download it into a new private folder and run both checks before opening it.

```sh
(
  set -u
  folder=$(mktemp -d) || exit 1
  unset CDPATH
  cd "$folder" || exit 1
  repo=xmpuspus/peek-quantum
  gh release download v0.6.0 -R "$repo" --pattern peek-quantum.mcpb || exit 1
  gh release verify-asset v0.6.0 peek-quantum.mcpb -R "$repo" || exit 1
  commit=$(gh api "repos/$repo/commits/v0.6.0" --jq .sha) || exit 1
  test "${#commit}" = 40 || exit 1
  gh attestation verify peek-quantum.mcpb -R "$repo" --source-digest "$commit" --source-ref refs/heads/main \
    --limit 1000 --signer-workflow "$repo/.github/workflows/test.yml" || exit 1
  pwd
)
```

## Check with a pinned Minisign key

Use this path for releases that include a signed checksum list. You need a trusted local copy of [Paste 0.3.0 or newer](https://github.com/xmpuspus/paste-quantum), this project's `upgrade.sh` and an independently trusted Minisign 2 public key.

The [release notes](https://github.com/xmpuspus/peek-quantum/releases/latest) show the Minisign 2 public key. Before your first install, compare it with a copy from an independent source you trust. Keep that copy and set `PEEK_KEY` to its value for each upgrade.

Pass the version you intend to install and a new destination directory.

```sh
sh upgrade.sh ../paste-quantum "$PEEK_KEY" 0.6.0 checked-0.6.0
```

The script checks the signed list name and the bytes of both files. After exit 0, use the new `peek.sh` or open `peek-quantum.mcpb`. If the download fails, use a new directory on the next try.

The signature covers the version you requested. Find the current release through your usual release checks.
