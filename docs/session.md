# Check a fresh application request

Use this policy in a trusted HTTPS test. The test must open a new connection, check the server identity and read an HTTP response. This policy only accepts TLS 1.3 with one of the three [RFC 10024 groups](https://www.rfc-editor.org/rfc/rfc10024.html). An HTTP error can still show which group the connection used. Test application success separately.

## Run the local example

Use Python 3.15 with OpenSSL 3.5 or later. The example creates a temporary certificate for the loopback address `127.0.0.1`. It starts and closes a local server for each request. It does not change your computer's trust settings.

```sh
set -eu
work=$(mktemp -d)
python3.15 example/https_test.py X25519 --report "$work/old.json" || test "$?" = 1
python3.15 example/https_test.py X25519MLKEM768 --report "$work/new.json" --cbom "$work/crypto.cdx.json"
cat "$work/new.json"
```

A [Python HTTPSConnection](https://docs.python.org/3.15/library/ssl.html#ssl.SSLSocket.group) can supply the same evidence from your test. After sending the request, call `response, data = response_with_evidence(connection)` from `example/https_test.py`. It reads TLS details before `getresponse()` can close the socket. It returns them only with an HTTP response. Use a new client with server certificate and hostname checks.

The example hashes its own test file. In production, pass the actual build you tested.

## Try a signed upgrade with Paste

Use a trusted [Paste](https://github.com/xmpuspus/paste-quantum) checkout or unpacked release. The rehearsal also needs Minisign 2, Python 3.15 and OpenSSL 3.5 or later.

```sh
mkdir -p tmp
python3.15 example/signed_demo.py ../paste-quantum tmp/saved-reports
```

The rehearsal creates a disposable key. It signs two versions of a small Python client that use the same trusted HTTPS helper. Paste checks each program before installation. The demo prints its SHA-256 digest.

Peek records BAD for X25519 and GOOD for the hybrid. A third run with missing evidence gives STOP. Check the three private files for the alias, digest and decision. The key and temporary installation disappear when the rehearsal ends.

## Check evidence from your own test

The policy tool needs Python 3.10 or later. Pass one JSON object from the trusted test on standard input. Use the expected DNS name and port from your test plan. Choose a public service alias. Use new file names in a private directory.

```sh
python3 session.py --expect api.example.com:443 --alias checkout \
  --artifact dist/app --report result.json --cbom crypto.cdx.json < response.json
```

| Input field | Source in the application |
|---|---|
| `source` | The literal string `https-response` |
| `host`, `port` | Final DNS name and integer port |
| `status` | Final HTTP status from 200 to 599 |
| `verified` | True only after chain and hostname checks |
| `resumed` | Whether the client resumed an older session |
| `protocol` | TLS version string, for example `TLSv1.3` |
| `group` | Negotiated group name or four hexadecimal digits |
| `signature` | Optional TLS handshake signature name |

The tool trusts the test that supplies these fields. It cannot authenticate a copied JSON file, prove the build was running or detect connection pooling. Do not use a client offer, replay, retry request, proxy report or raw group as evidence of a completed request. The [Go example](https://github.com/xmpuspus/peek-quantum/tree/main/example/go) reads the group from an HTTPS response. The shell command `app` trusts its caller and keeps its existing behavior.

## Check a saved report

Start with an approved record from your trusted job. Check the job identity and commit. Get the report and build digests from that record. Never take the expected values from the report itself.

The optional reader uses Python 3.10 or later and `jsonschema` 4.18 or later from your trusted environment. The shell command and the report writer do not need this package.

```sh
python3 baseline.py result.json --alias checkout \
  --report-sha256 "$APPROVED_REPORT" --artifact-sha256 "$APPROVED_BUILD"
```

Use the toolkit for the policy and registry version you approved. The reader checks the bytes, schema, policy, registry, service alias and build digest. It returns the saved decision. Only exit 0 accepts a baseline. Compare two approved reports by alias, build digest, group and result. Do not upload the original application input.

## Read the result

| Exit | Meaning |
|---|---|
| GOOD 0 | The test reports a fresh response from the expected service with an allowed hybrid. |
| BAD 1 | The known group is outside this policy. |
| STOP 2 | Evidence is incomplete, the destination differs, the group is unknown or a file operation failed. |

The [report schema](../policy/report.schema.json) describes the JSON output. Check the result and exit code together. A STOP can leave an incomplete file. Use the [group table](groups.md) to interpret identifiers. The table records its review date, TLS IDs, aliases and SSH names. Keep it in sync with IANA and OpenSSH during release review.

The optional [CycloneDX](https://cyclonedx.org/capabilities/cbom/) inventory links a complete observation to one artifact digest. It covers one request. A passing group does not certify a signature, the whole application or compliance.

Keep the original evidence private. Review the alias and signature field before sharing. Keep only the reports needed for comparison. Check the expected workflow, report digest, policy version, service and artifact before accepting a baseline. In a trusted GitHub Actions job, [attest the report](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) after the test. Keep separate approval records for any exception, including owner, reason and expiry.
