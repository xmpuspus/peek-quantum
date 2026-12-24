---
name: peek-quantum
description: Check if TLS and SSH connections use post-quantum key exchange (ML-KEM), and find the change that fixes an old one. Use for questions about post-quantum or quantum-safe encryption of a server, a Dockerfile, a container image, SSH or git. Use it also to list the connections of a command, or for an audit.
license: MIT
compatibility: Needs sh, awk, od, and Perl or nc. Works on macOS and Linux.
---

# Find connections that somebody can record today and open later

`peek.sh` is one shell file. It answers GOOD (exit 0), BAD (exit 1) or STOP (exit 2).

## Get the file

Use the `peek.sh` of this repository if you have it. If not, download a fixed version:

```sh
curl -fsSLO https://github.com/xmpuspus/peek-quantum/releases/download/v0.3.0/peek.sh
```

## Pick the check

| Question | Command |
|---|---|
| Does this server have the new lock? | `sh peek.sh example.com db.example.com:8443` |
| Which images of this Dockerfile are old, and what fixes them? | `sh peek.sh fix Dockerfile` |
| Which servers does this command talk to? | `sh peek.sh all npm install` |
| Does SSH with this server use the new lock? | `sh peek.sh ssh github.com` |
| Which tools on this computer are old? | `sh peek.sh` |
| Can I have a dated table of all of them? | `sh peek.sh csv all.txt > result.csv` |

Before you run one of these, tell the user what it does:

- `all` really runs the command, to its end. Do not start a service with it.
- `fix` and `image` download container images and start them.
- The other checks send one or more first messages to a server and hang up.

## Report the answer without making it bigger

- GOOD is only about recordings that somebody opens later with a quantum computer. It does not mean that a service is safe from hackers.
- BAD does not mean that the connection is unsafe today.
- STOP means that the script could not tell. Never report it as GOOD.
- Say which side must change. The output shows it.
- If the server belongs to somebody else, only its owner can change it.

## Fix what belongs to the user

1. Run the check, and keep its output.
2. Make the change that the output shows.
3. Run the tests of the project. A newer image can change more than the lock.
4. Run the same check again, and show both outputs.

The exact lines for each program are in [docs/fixes.md](https://github.com/xmpuspus/peek-quantum/blob/main/docs/fixes.md).
