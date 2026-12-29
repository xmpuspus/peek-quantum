# Check a signed upgrade

Use this path for releases that include a signed checksum list. You need a trusted local copy of [Paste 0.3.0 or newer](https://github.com/xmpuspus/paste-quantum), this project's `upgrade.sh` and an independently trusted Minisign 2 public key.

Set `PEEK_KEY` to the public key text you pinned earlier. Choose the version yourself. Give a new folder for the two files.

```sh
sh upgrade.sh ../paste-quantum "$PEEK_KEY" 0.5.0 checked-0.5.0
```

The script checks the signed list name for that version and the bytes of both files. It leaves your current copy alone. Only after exit 0, use the new `peek.sh` or open the new `peek-quantum.mcpb`. If a download fails, choose a new folder for the next try.

A signature does not tell you which release is the newest. If the key and checker come from the same untrusted download, a signature cannot protect that first install. Keep your existing release checks.
