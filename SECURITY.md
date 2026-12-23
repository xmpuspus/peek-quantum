# Security

The worst fault in this project is a wrong GOOD: the script prints GOOD, and the connection uses an old lock. If you find one, report it in private first. Use **Report a vulnerability** on the [Security tab](https://github.com/xmpuspus/peek-quantum/security).

Send the command, the answer, your system, and the versions of the program and the server.

For a wrong BAD or a wrong STOP, open a normal issue.

## What GOOD promises

| Check | GOOD means |
|---|---|
| `run`, and `image` with a command | This program and this server picked the new lock a moment ago, for the first connection of the command |
| `run` with `PEEK`, `image` without a command, or no words | This program offers the new lock. The server must accept it too |
| `server` | This server accepted the new lock a moment ago |
| `ssh` | The first lock that your settings and this server share is a new one |

## A GOOD leaves these things open

- It does not look at other connections of the same program.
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
- `image` runs a container without the start script of the image. Your variables and folders stay outside.
- On Linux, that container uses the network of your computer. So check only images that you trust.
- It writes to one new temporary folder, and it removes that folder at the end.
- It does not send reports, and it does not look for updates.

## Which versions get fixes

We fix the newest version only.
