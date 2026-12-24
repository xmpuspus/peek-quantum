# How peek.sh reads the lock of a connection

## Two messages come before the encryption

Two computers that never met must first agree on a secret key. Until they have one, they cannot encrypt. So the first two messages of a TLS connection are readable for everybody on the way:

1. The program sends a list of the locks that it can use.
2. The server picks one lock from that list.

`peek.sh` reads these two messages. It does not need to open anything.

## The first message lists the locks

This is a part of a real first message. Python 3.13 on Debian 13 sent it:

```
00 0a   00 12   00 10   11 ec   00 1d   00 17   00 1e   00 18   00 19   01 00   01 01
```

| Bytes | Meaning |
|---|---|
| `00 0a` | Here comes the list of locks |
| `00 12` and `00 10` | 18 more bytes, and the list has 16 of them |
| `11 ec` | X25519MLKEM768, the new lock |
| `00 1d` | X25519, an old lock |
| `00 17`, `00 1e`, `00 18`, `00 19` | P-256, X448, P-384 and P-521, old locks |
| `01 00`, `01 01` | Two sizes of finite-field Diffie-Hellman, an even older kind |

Python 3.12 on Debian 12 sends a similar list, but `11 ec` is missing.

The same two bytes can also turn up by chance, for example in random data. So the script walks through the message from the start and reads this one list. It does not search for the bytes.

## The first answer shows the lock that the server picks

The answer of the server ends like this:

```
00 33   00 02   11 ec
```

Here `00 33` means "this is my pick", `00 02` is the length, and `11 ec` is the new lock again.

## Your own program writes the first message

A test program would not tell you much, because your program has its own library and its own settings. So your program writes the message:

1. The script listens on a free port of your own computer.
2. It starts your command and sets `HTTPS_PROXY` to that port. Most programs then connect to that port and send the address of the server that they want.
3. The script returns "200 OK", and your program sends its first message. The script stores it and does not reply.
4. It sends the same bytes to the real server, reads the answer, and hangs up.

The server cannot see a difference, so it picks what it would pick for your program.

A server name often has an IPv6 and an IPv4 address, and they can lead to different computers. The script asks both, if Perl is there. If one of them picks an old lock, the answer is BAD, and it shows which address that was.

After a BAD, the script sends the server one more message that offers only new locks. The result shows which side has to change.

With the word `PEEK`, step 2 is different. Your program connects to the script directly, so the answer covers only your side.

## With `all`, your command does its real work

`run` stops your command at its first message. `all` lets it run to the end:

1. The script starts a small proxy on your own computer, and your command uses it for each connection.
2. The proxy connects to the server that your command wants, and it passes all bytes on in both directions.
3. It keeps a copy of the first message and of the first answer, and it writes down which program made the connection.
4. When your command ends, the script reads the locks in these messages and prints the table.

The proxy does not have a key, so it sees only encrypted bytes after the first two messages.

At the same time, the script looks at the open connections of your command and of each program that it started. If one of them does not use the proxy, the table shows "went around me", and the answer is not GOOD.

## A refusal alone is not a BAD

A server can refuse a message for many reasons. So `sh peek.sh server` sends two messages:

1. The first one offers only the new lock. If the server picks it, the answer is GOOD.
2. The second one offers the new lock and old ones. If the server picks an old one, the answer is BAD.
3. If the server refuses both, the reason is not clear, so the answer is STOP.

## SSH works in the same way

An SSH server sends its list as soon as you connect. The script reads that list, and it gets your own list from `ssh -G`. SSH uses the first lock of your list that the server has too. So two lists are enough, and you do not log in.

## These locks count as new

| Number | Lock |
|---|---|
| `11ec` | X25519MLKEM768 |
| `11eb` | SecP256r1MLKEM768 |
| `11ed` | SecP384r1MLKEM1024 |
| `0200`, `0201`, `0202` | ML-KEM alone, in three sizes |

In SSH, every lock with `mlkem` or `sntrup` in its name counts as new. The numbers come from [the public list of TLS locks](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8).

Most of these mix an old lock with ML-KEM. An attacker must then break both.

The new locks need TLS 1.3, so the script also looks at the version. A message with an older version counts as old. If a server picks a number that is not in the script, or a lock that your program did not offer, the answer is STOP.
