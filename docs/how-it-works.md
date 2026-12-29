# How Peek reads TLS and SSH key exchange messages

## The first TLS handshake messages are readable without keys

In TLS 1.3, the first ClientHello and ServerHello are visible before the peers start encrypting handshake messages.

1. The client advertises its supported key exchange groups.
2. The server chooses a group from the offered list.

`peek.sh` parses these messages without decrypting the connection.

## The ClientHello lists the supported groups

This excerpt is from Python 3.13 on Debian 13.

```
00 0a   00 12   00 10   11 ec   00 1d   00 17   00 1e   00 18   00 19   01 00   01 01
```

| Bytes | Meaning |
|---|---|
| `00 0a` | Supported groups extension |
| `00 12` and `00 10` | The extension contains 18 more bytes, including 16 bytes of group IDs |
| `11 ec` | X25519MLKEM768, a hybrid post-quantum group |
| `00 1d` | X25519, a classical group |
| `00 17`, `00 1e`, `00 18`, `00 19` | P-256, X448, P-384 and P-521, classical groups |
| `01 00`, `01 01` | Two finite-field Diffie-Hellman groups |

Python 3.12 on Debian 12 sends a similar list, but `11 ec` is missing.

The same two bytes can appear elsewhere by chance. Peek parses the message from the start and reads the supported groups extension.

## The server response gives the group it chose

In this `HelloRetryRequest`, the server requests a key share for a specific group. The two bytes in `key_share` specify the group.

```
00 33   00 02   11 ec
```

Here `00 33` marks the `key_share` extension, `00 02` gives the length and `11 ec` stands for X25519MLKEM768.

## The test uses the ClientHello from your program

The test captures the ClientHello with your program’s actual TLS library and settings.

1. The script listens on a free port of your own computer.
2. It starts your command and sets `HTTPS_PROXY` to that port. Most programs then connect to that port and send the address of the server that they want.
3. Peek returns "200 OK" and saves the program’s ClientHello without replying to it.
4. Peek sends those bytes to the server, reads its reply and closes the connection.

The server receives the same ClientHello that the program sent.

If Perl is available, Peek checks up to 16 addresses for the host. If any chooses a classical group, Peek reports BAD and includes the address. Peek skips addresses it cannot connect to. An open connection without a TLS reply can give STOP.

After BAD, Peek sends a new ClientHello that offers only post-quantum groups. The response helps show which side needs to change.

With the word `PEEK`, step 2 is different. Your program connects to the script directly, so the answer covers only your side.

## With `all`, your command does its real work

`run` stops at the first handshake message. With `all`, the command runs to completion.

1. The script starts a small proxy on your own computer, and your command uses it for each connection.
2. The proxy connects to the server that your command wants, and it passes all bytes on in both directions.
3. It keeps a copy of the first part of each direction, and it writes down which program made the connection.
4. When the command exits, Peek parses those messages and prints the key exchange groups it saw.

If your program offers only classical groups, Peek tests whether the server accepts a post-quantum group. It reports "program side" if the server accepts and "both sides" if the server needs a change too. If the server does not reply, it reports "program side at least".

The proxy does not have a key, so it sees only encrypted bytes after the first two messages.

At the same time, the script looks at the open connections of your command and of each program that it started. If one of them does not use the proxy, the table shows "went around me", and the answer is not GOOD.

## Peek distinguishes a refusal from classical key exchange

`sh peek.sh server` sends up to three ClientHello messages to distinguish a refusal from a classical group choice.

1. The first message lists six post-quantum groups and includes one key share. It measures about 1,500 bytes. A post-quantum reply gives GOOD.
2. If the server refuses that message, Peek tries a shorter one. An unreachable server gives STOP.
3. If the short message works, Peek retries the long one. A successful retry gives GOOD. If only the short message works, Peek reports STOP.

If the short check fails, Peek offers both classical and post-quantum groups. If the server chooses a classical group, Peek reports BAD.

If the server refuses all of them, the reason is not clear, so the answer is STOP.

Most programs include a 1,216-byte key share for the post-quantum group. That can push the ClientHello past one network packet, and some devices drop the message. [Cloudflare measured this](https://blog.cloudflare.com/pq-2025/) for 0.05% of connections to its customers’ servers. A short message misses this failure.

Peek uses a placeholder key share with the expected size and format. It closes the connection after the server replies.

## Database and mail protocols may request TLS after connecting

An HTTPS server starts with TLS. The database and mail protocols below exchange plaintext first, so Peek needs the protocol to start TLS correctly.

Peek uses the URL scheme to choose its first request.

| Address | Usual port | What the script sends | The answer of a server that does not encrypt |
|---|---|---|---|
| `postgres://` | 5432 | Eight bytes that ask for encryption | `N` |
| `mysql://` | 3306 | After the greeting, 36 bytes that ask for encryption | A greeting where the bit for encryption is off |
| `smtp://` | 587 | `EHLO`, then `STARTTLS` | A list without `STARTTLS` |
| `imap://` | 143 | `CAPABILITY`, then `STARTTLS` | A list without `STARTTLS`, and no to `STARTTLS` |

After that, the check is the same as for a web server. The script does not log in, and it does not send the user or the password of the address.

The forms that apps use work too, such as `postgresql+asyncpg://` and `jdbc:mysql://`. For a kind that the script does not know, the answer is STOP. For a server that starts with TLS, give only its name and its port.

With `sslmode=disable`, Peek reports BAD because the app disables TLS even if the server supports it. Peek reports STOP for the following settings.

- With `sslmode=allow`, the app first tries without TLS.
- If the server supports TLS, the Java and Node.js drivers can still use it with PostgreSQL’s `ssl=false`. Other drivers disable TLS.
- With `gssencmode=require` or both `gssencmode=prefer` and `sslmode=disable`, PostgreSQL can use Kerberos. Without these settings, Peek assumes the app does not use Kerberos.
- If TLS settings conflict, apps can choose different settings.
- The connection settings can include a second server.

## SSH chooses the first algorithm supported by both peers

Peek reads the list the server sends on connection and gets the client’s list from `ssh -G`. SSH picks the first client algorithm that appears in the server list. Peek does not log in.

## Groups Peek classifies as post-quantum

| Group ID | Group |
|---|---|
| `11ec` | X25519MLKEM768 |
| `11eb` | SecP256r1MLKEM768 |
| `11ed` | SecP384r1MLKEM1024 |
| `0200`, `0201`, `0202` | ML-KEM alone, in three sizes |
| `11e9`, `11ea`, `11ee`, `11ef`, `11f0` | Other pairs with ML-KEM, from drafts |

For SSH, Peek classifies algorithms with `mlkem` or `sntrup` in their name as post-quantum. [IANA lists the TLS group IDs](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8).

Most of the listed TLS groups combine a classical key exchange with ML-KEM. The combination protects the session key if either component remains secure.

Some older programs, including those built with Go 1.23, offer the draft group X25519Kyber768Draft00 (`6399`). Server support has declined. If a server chooses it, Peek reports STOP. Update the program.

Peek classifies TLS versions below 1.3 as classical because the post-quantum groups need TLS 1.3. If the server chooses an unknown group or one the client did not offer, Peek reports STOP.
