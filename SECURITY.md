# Security

The worst fault in this project is a wrong GOOD. Then the script prints GOOD, but the connection or the locked file has an old lock. If you find one, report it in private first. Use **Report a vulnerability** on the [Security tab](https://github.com/xmpuspus/peek-quantum/security).

Send the command, the answer, your system, and the versions of the program and the server.

For a wrong BAD or a wrong STOP, open a normal issue.

## What GOOD promises

| Check | GOOD means |
|---|---|
| `run`, and `image` with a command | This program and this server picked the new lock a moment ago, for the first connection of the command |
| `expect` | Peek saw a result for the requested host and port. The limits of the chosen check still apply. |
| `compare` | The second report has a GOOD for each earlier program and destination and only GOOD rows. |
| `app` | The group that your application reports is on the list of new groups. Peek trusts the input. |
| `all` | Every connection in the table used the new lock |
| `run` with `PEEK`, `image` without a command, or no words | This program offers the new lock. The server must accept it too |
| `server` | This server accepted the new lock a moment ago, in a first message that is as long as the one of most programs. If the name has several addresses, that is true for each one that answered, up to 16 |
| `server` with a database or a mail server | The same, and only for that server. Your app can still use an old lock, or no lock |
| `ssh` | The first lock that your settings and this server share is a new one |
| `repo` | In the branches and tags of this copy, and in their history, the script did not find an old lock on a file that it knows |
| `repo` with a commit | The script did not find an old lock that came after that commit. If a file had an old lock, each value in it changed since then, and for SOPS, git history shows a new inner key. This is also true if somebody changed the file on another branch after that commit. A branch where nobody did that can still have the old files. If an old file went away, each value in the other files changed too. A SOPS file that came to a branch while an old one was there also has a new inner key |

## A GOOD leaves these things open

- `run` does not look at other connections of the same program. `all` does.
- `all` cannot see a service that already runs, such as Docker.
- `all` can miss a program that ignores the proxy and connects for a very short time.
- `all` can also miss a program that uses UDP, as some HTTP/3 programs do.
- `all` can miss a program that `sudo` leaves in the background.
- If the Dockerfile does not give a platform, `fix` checks the image that Docker picks for this computer. A build for another platform can get other programs.
- It looks up the name of the server itself. Options such as `curl --resolve` can send your program to another address.
- A name can have other addresses at another moment or in another country, and several computers can share one address. The script checks only the computers that answer it at that moment. Without Perl, it checks one address. If this computer does not use IPv6, it checks only the IPv4 addresses of a name.
- It does not check who the server is. A dishonest server can pick the new lock and then not use it.
- Somebody on the way can change the first answer.
- A real connection notices such a change and fails. This script hangs up before that point.
- It does not judge the encryption after the first step, the certificate or the rest of the settings.
- `repo` knows some kinds of locked files, and [not each one](docs/repo.md#it-knows-six-kinds-of-locked-files). It does not look into compressed files or Git LFS.
- `repo` does not see a branch or an old version that this copy does not have. Of the commits without a branch or a tag, it reads only your newest stash.
- `repo` cannot see if a new value is a new password. If an old file got another name or went away, it also cannot always see which file has its password now.
- `repo` with a commit cannot see if a new SOPS file is a copy of an old version from git history. Such a copy still has the old inner key.
- A key of a cloud gets STOP, because the file does not show the kind of lock.
- It cannot know if ML-KEM stays safe. It checks that you use it.

## What the script does on your computer

- It runs the command that you give, with your rights.
- If the command uses the proxy settings, the script stops it at its first message. It also stops the programs that the command started, but not a program that starts its own session.
- If your command fails before it connects, `run` shows one line that it printed, at most 200 letters. It leaves out the password of an address, and the text after words such as `password=` or `token:`. It cannot know each form of a secret, so read that line before you share it.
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
- `PEEK_REPORT` can include private program names, hosts, ports and image IDs. Peek does not sign reports. Compare only trusted reports.
- It does not send reports, and it does not look for updates.
- The MCP server (`mcp/server.pl`) can check servers, SSH and the tools on this computer. It cannot start `run`, `all`, `image`, `fix` or `repo`.
- The MCP server accepts only a kind of server, a host name and a port. It refuses an address with a user or a password. It starts the script without a shell in between.
- For a database or a mail server, the script asks for encryption and hangs up. It does not log in. Some servers count this as a broken connection.
- An address can hold a password. The script does not send it, and it does not show it in an answer. While the script runs, other programs on your computer can see the words of the command.
- `repo` only reads. It does not use a key, open a locked file, change the repo or connect to the internet.
- A repo of somebody else can have settings that start a program. `repo` switches off the ones that its git commands could use.

## Which versions get fixes

We fix the newest version only.
