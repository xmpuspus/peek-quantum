# Compare application connections before and after an update

Use a harmless test. A program that ignores proxy settings can do its normal work. Do not put passwords in a command or a destination.

## Test one destination

```sh
sh peek.sh expect api.example.com run python app.py
sh peek.sh expect api.example.com:8443 all npm test
```

Give a host and optional port. The default port is 443. Put IPv6 addresses in brackets, as in `[::1]:8443`. Peek uses all eight parts of the address in a report.

With `run`, Peek stops the program at its ClientHello and replays it to the server. It reports the group the server chooses. If the program contacts a different service first, Peek gives STOP.

After a refusal, a separate check can show what the server accepts. Peek marks the report partial because replay did not finish and refuses older reports that mark a refusal as complete. The shorter form `expect HOST -- COMMAND` means `expect HOST run COMMAND`.

With `all`, the program runs to the end. Peek reads the first TLS reply, which can request a new key share before the handshake finishes. A result for a different service cannot fill in for a missing one. If the expected service does not appear, the result is STOP. A BAD for another service stays visible. Peek can miss connections that avoid its proxy.

With `PEEK` as the host, Peek reports whether the app offers a post-quantum group it recognizes. A server check reports what the server accepts from Peek. Use an application report for the group the app negotiated.

## Compare two images with the same command and destination

Use already built images on the same platform. Give both the same command and target. This example keeps going after BAD so you can see an improvement. A STOP ends the job.

```sh
set -e
work=$(mktemp -d)
cd "$work"
PEEK_REPORT=before.tsv sh "$PEEK_SCRIPT" expect api.example.com image app:before python app.py || test "$?" = 1
PEEK_REPORT=after.tsv sh "$PEEK_SCRIPT" expect api.example.com image app:after python app.py || test "$?" = 1
sh "$PEEK_SCRIPT" compare before.tsv after.tsv
```

Set `PEEK_SCRIPT` to the full path of `peek.sh`. Peek records the local image ID and platform, including the CPU variant when the container engine supplies it. If an older report lacks a CPU variant that the new report lists, record both runs with the same Peek version.

Use trusted images that include the test program. Server changes can affect the result.

With two local files, you can try a comparison offline. These numbers stand in for values from an app test.

```sh
PEEK_REPORT=old.tsv sh peek.sh app api.example.com 001d || test "$?" = 1
PEEK_REPORT=new.tsv sh peek.sh app api.example.com 11ec
sh peek.sh compare old.tsv new.tsv
```

An improvement means an earlier BAD went away for the same program and destination. A regression means a BAD appeared there. An added destination gets its own row. A missing row, a partial run or a different test scope gives STOP. A remaining BAD fails the check even when it did not change. The comparison ignores retry counts.

## Report the negotiated group from Go

The [Go example](../example/go/report.go) takes an HTTPS response from your own test. Use a new HTTP transport for a fresh handshake. A client can reuse a connection from its pool. The example checks the certificate chain and rejects resumed sessions. It passes the final host, port and group to Peek.

The [local test](../example/go/report_test.go) uses a loopback server. Run it with Go 1.26 in `example/go`.

```sh
go test -v
```

Keep the four hex digits of the group, including any leading zeros. Do not pass a cipher suite. Peek trusts the app to supply the right information. It does not compare an app report with a proxy report.

## Store reports in a private directory

Set `PEEK_REPORT` to a new file in a private directory. Peek does not overwrite reports. Review a complete report before using it as a baseline. Peek keeps the command log separate. Logs, program names and hosts can contain sensitive information.

Each row uses tabs. The first row holds `peek-v1`, the check, the expected destination, the platform and the image ID. A dash means the field does not apply.

Each `peer` row holds the program, destination with port, answer, group, count and side to change when known. The `end` row holds the child exit code for `all`, the coverage status and the total count. The other checks use a dash for the code. Only compare trusted files with a complete end row.

A saved `all` report stays partial after Ctrl-C, even when the command exits with 0. Peek records connections it saw outside the proxy as STOP rows. An interruption can leave a file without an end row.
