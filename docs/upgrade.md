# Check both upgrade files against the signed list

Use this path for releases that include a signed checksum list. You need a trusted local copy of [Paste 0.3.0 or newer](https://github.com/xmpuspus/paste-quantum), this project's `upgrade.sh` and an independently trusted Minisign 2 public key.

The [release notes](https://github.com/xmpuspus/peek-quantum/releases/latest) show the Minisign 2 public key. Before your first install, compare it with a copy from an independent source you trust. Keep that copy and set `PEEK_KEY` to its value for each upgrade.

Pass the version you intend to install and a new destination directory.

```sh
sh upgrade.sh ../paste-quantum "$PEEK_KEY" 0.5.2 checked-0.5.2
```

The script checks the signed list name and the bytes of both files. After exit 0, use the new `peek.sh` or open `peek-quantum.mcpb`. If the download fails, use a new directory on the next try.

The signature covers the version you requested. Find the current release through your usual release checks.
