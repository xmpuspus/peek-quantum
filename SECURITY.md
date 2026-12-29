# Report a false GOOD result

If Peek reports GOOD for a connection or encrypted file that uses only classical protection, report it privately first. Select **Report a vulnerability** on the [Security tab](https://github.com/xmpuspus/peek-quantum/security).

Include the command, output, operating system and client and server versions. Remove credentials and private data before you share the report. Open a regular issue for an incorrect BAD or STOP.

## What GOOD means for each check

| Check | What Peek checked |
|---|---|
| `run` or `image` with a command and a real host | The server selected a post-quantum group when Peek replayed the first TLS message. |
| `expect` | Peek found a result for the requested hostname and port. The underlying check determines what it measured. |
| `compare` | The second report contains only GOOD rows and covers each earlier program and destination. |
| `app` | The application reported a post-quantum group. Peek trusts the supplied value. |
| `all` | The first server reply for each observed connection selected a post-quantum group. Peek cannot confirm that the handshake finished. |
| `run` or `image` with `PEEK`, `image` without a command, or no arguments | TLS clients offered a post-quantum group. For local SSH, Peek checked the first method in the client settings. |
| `server` | The server accepted one of the post-quantum groups Peek offered in a full-size message. Peek tries up to 16 resolved addresses. A connection that opens without a TLS reply can prevent GOOD. |
| Database or mail server | The server accepted a post-quantum group. Your application may use a different group or connect without encryption. |
| `ssh` | The first method in your SSH preferences that the server accepts supports post-quantum key exchange. |
| `repo` | Peek didn’t find classical protection on supported files in the local branches, tags and history it checked. |

### How a commit changes the repository check

When you specify a commit, Peek checks for classical protection after that commit. For a file that used classical protection, each encrypted value must change. Git history must show a new data key for SOPS.

Peek checks changes on other branches too. An unchanged branch can still contain the old file. If a file disappears, Peek checks whether each value in the remaining files changed. A SOPS file added while an older file was present must have a new data key.

## What the checks can miss

- `run` checks the first connection. Use `all` to follow a full command.
- `all` can miss existing services such as Docker, short connections outside the proxy, UDP traffic including HTTP/3 and background processes from `sudo`.
- Without a platform in the Dockerfile, `fix` tests the local default platform. Another build target can use different tools.
- Peek resolves hostnames independently. Options such as `curl --resolve` can send the application to a different address.
- DNS answers vary by time and location. Several servers can share an address. Peek checks the machines that respond during the test.
- Without Perl, Peek checks one address. Without IPv6 connectivity it checks IPv4 only.

Peek stops a replay before the client authenticates the server. A server could announce a group without using it. Someone on the network path could change the reply. A full TLS handshake checks for such changes. Peek doesn't assess the certificate, subsequent encryption or other settings.

`repo` checks [six file formats](docs/repo.md#it-knows-six-kinds-of-locked-files). It skips Git LFS content. It can detect some embedded headers without unpacking archives. It cannot inspect missing commits or branches. Of the commits outside branches and tags, it reads only the newest stash.

A changed encrypted value doesn't prove that the password changed. If someone renamed or deleted a file, Peek may lose track of its contents. A new SOPS file can reuse an old data key if someone copied it from Git history. Cloud key references omit the algorithm, so Peek returns STOP.

Peek reports the key exchange group. It cannot judge the security of the underlying algorithm or its implementation.

## What runs on your computer

Peek runs commands with your permissions. Use test data and omit credentials. Other local programs can see command arguments while a process runs. Peek doesn't send credentials from a server address or show them in the result.

### How `run` and `all` handle traffic

`run` listens on `127.0.0.1` for a few seconds. Another local program could connect first and affect the result.

When a command uses the proxy, `run` stops the command after its first message. It stops child processes unless they start their own session. If the command fails before connecting, Peek shows up to 200 characters from one output line. Peek removes common password and token formats. Review that line for other secrets before sharing it.

`all` runs the command to completion through a local proxy. It forwards traffic without decrypting TLS. Other processes on the same computer can use this proxy and appear in the results. Don't start a service with `all`. The proxy stops when the command ends.

- For each connection, Peek temporarily stores the address, program name and up to 70,000 bytes in each direction.
- Peek removes its temporary directory on exit. A report you request stays on disk.
- The check for connections outside the proxy excludes loopback traffic.
- If the client offers only classical groups, Peek can contact the server separately after the command ends.
- For plain HTTP, the proxy adds `Connection: close` and forwards one request per connection.

### Containers, reports and integrations

- `fix` downloads and starts newer images from the same source. It leaves the Dockerfile intact.
- `image` skips the image's entry point. It doesn't mount your directories or pass your environment into the container.
- Peek uses a bridge on macOS and Docker Desktop. Other Linux containers share the host network. Use only trusted images.
- `PEEK_REPORT` can contain private program names, hosts, ports and image IDs. Reports lack signatures. Compare only trusted reports.
- Peek doesn't upload reports or check for updates.
- The local MCP server runs server, SSH and local tool checks. It cannot start `run`, `all`, `image`, `fix` or `repo`.
- The MCP server accepts the server type, hostname and port. It rejects credentials and starts Peek without an intermediate shell.
- For databases and mail servers, Peek requests encryption and disconnects without logging in. Some servers log a failed connection.
- `repo` reads local Git data without a key. It doesn't decrypt files, change the repository or use the network.
- Peek disables repository settings that could start programs through its Git commands.

## Supported versions

Only the latest version receives fixes.
