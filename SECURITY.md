# Security

The worst fault in this project is a wrong GOOD: the script prints GOOD, and the connection uses an old lock. If you find one, report it in private first. Use **Report a vulnerability** on the [Security tab](https://github.com/xmpuspus/peek-quantum/security).

Send the command, the answer, your system, and the versions of the program and the server.

For a wrong BAD or a wrong STOP, open a normal issue.

## What GOOD promises

| Check | GOOD means |
|---|---|
| `run`, and `image` with a command | This program and this server picked the new lock a moment ago, for the first connection of the command |
| `all` | Every connection in the table used the new lock |
| `run` with `PEEK`, `image` without a command, or no words | This program offers the new lock. The server must accept it too |
| `server` | This server accepted the new lock a moment ago, in a first message that is as long as the one of most programs |
| `ssh` | The first lock that your settings and this server share is a new one |

## A GOOD leaves these things open

- `run` does not look at other connections of the same program. `all` does.
- `all` cannot see a service that already runs, such as Docker.
- `all` can miss a program that ignores the proxy and connects for a very short time.
- `all` can also miss a program that uses UDP, as some HTTP/3 programs do.
- `all` can miss a program that `sudo` leaves in the background.
- If the Dockerfile does not give a platform, `fix` checks the image that Docker picks for this computer. A build for another platform can get other programs.
- It looks up the name of the server itself. Options such as `curl --resolve` can send your program to another address.
- It does not check who the server is. A dishonest server can pick the new lock and then not use it.
- Somebody on the way can change the first answer.
- A real connection notices such a change and fails. This script hangs up before that point.
- It does not judge the encryption after the first step, the certificate or the rest of the settings.
- It cannot know if ML-KEM stays safe. It checks that you use it.

## What the script does on your computer

- It runs the command that you give, with your rights.
- If the command uses the proxy settings, the script stops it at its first message. It also stops the programs that the command started, but not a program that starts its own session.
- It listens on `127.0.0.1` only, for one connection, for a few seconds. Another program on the same computer could connect first and spoil the answer.
- `all` lets your command do its real work. A small proxy on `127.0.0.1` passes everything through until the command ends. It cannot open the traffic, because it does not have a key.
- For each connection, `all` keeps the address, the name of the program and the first encrypted part, at most 70 KB in each direction. It never keeps plain text, and it deletes everything at the end.
- `all` does not show connections that stay on your own computer. A stranger on the network cannot record them.
- If your command offers only old locks to a server, `all` sends that server a first message of its own. It does this after the command ends.
- For plain HTTP, `all` passes on one request for each connection. It adds "Connection: close", so that your program opens a new one.
- Do not start a service with `all`. It keeps the address of the proxy, so it cannot connect after the command ends.
- While `all` runs, other people and programs on the same computer can use its proxy too. Then their connections are in your table.
- `fix` downloads and starts newer images from the same place. It does not change your Dockerfile.
- `image` runs a container without the start script of the image. Your variables and folders stay outside.
- On Linux, that container uses the network of your computer. So check only images that you trust.
- It writes to one new temporary folder, and it removes that folder at the end.
- It does not send reports, and it does not look for updates.
- The MCP server (`mcp/server.pl`) can check servers, SSH and the tools on this computer. It cannot start `run`, `all`, `image` or `fix`.
- The MCP server accepts only host names and ports. It starts the script without a shell in between.

## Which versions get fixes

We fix the newest version only.
