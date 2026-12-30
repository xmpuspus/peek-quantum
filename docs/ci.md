# Check connections in every build

A base image, library or settings change can disable post-quantum key exchange without breaking the app’s connections.

Peek exits with 0 for GOOD, 1 for BAD and 2 for STOP. Both BAD and STOP fail the build step.

## GitHub Actions checks the image that you built

```yaml
jobs:
  locks:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - run: docker build -t my-app .
      - uses: xmpuspus/peek-quantum@fb887c405193d5d001d9d8f7fbb6a518a4463cbf # v0.5.2
        with:
          image: my-app
          run: python -c "import requests; requests.get('https://example.com')"
```

Use the same library and the same server as your app. The command stops at its first message, so it does not change anything on that server. A program that ignores proxy settings does not stop there. So use a harmless command, such as this one.

Leave out `run` to check the tools in the image, such as `python3` or `curl`. That does not test your app. Leave out `image` to run the command in the job itself.

Use `all` to run the command to completion and see the connections it made.

```yaml
      - uses: xmpuspus/peek-quantum@v0.6.0
        with:
          all: npm ci
```

`all` can miss connections that bypass the proxy. Use `run` or `image` for checks that must fail the build.

The answers are in the log, and on the summary page of the run.

A tag such as `v0.6.0` can move in most projects. In this one, GitHub locks it. For a fixed source revision, use a full commit. For example, `xmpuspus/peek-quantum@fb887c405193d5d001d9d8f7fbb6a518a4463cbf` selects the earlier 0.5.2 release.

## Any build system can run the file

Copy `peek.sh` into your project, for example into `ci/`. Then you decide when it changes.

```sh
sh ci/peek.sh image "$IMAGE" python -c "import requests; requests.get('https://example.com')"
```

For GitLab, run the job inside your app’s image.

```yaml
locks:
  image: $CI_REGISTRY_IMAGE:$CI_COMMIT_SHA
  script:
    - sh ci/peek.sh run python -c "import requests; requests.get('https://example.com')"
```

The image needs `sh`, `awk`, `od`, and Perl or `nc`. The Debian and Alpine images have them.

With Docker-in-Docker or remote Docker, run Peek inside the app image. `sh peek.sh image` returns STOP when the container cannot reach Peek on the local host.

## One list checks all your servers and images

Put one check per line in a file such as `locks.txt`.

```
# our servers
server example.com
server db.example.com:8443
server postgres://db.example.com
image my-app:latest
ssh git@github.com

# not in our hands. Look again in summer
server github.com until 2027-06-30
```

Run the list to produce a dated table.

```sh
sh peek.sh list locks.txt > "locks-$(date +%F).txt"
```

For a spreadsheet, use `csv` in place of `list`. The CSV has one row per check with its time, result and key exchange group.

```sh
sh peek.sh csv locks.txt > locks.csv
```

- Record an owner and reason in your change log for each exception. A line with `until` stays in the table as BAD. It fails the build only after that day.
- `until` applies to BAD. A STOP still fails the build.
- A list does not start your commands. Use `run` or `all` for them.
- Do not write passwords into the list. If an address has one, the table does not show it.

The UK’s cyber agency asks organisations to [find what they must change by 2028](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines). This list covers TLS and SSH. Stored files, signatures and VPNs need separate checks. For encrypted files in git, use [a separate job](repo.md#in-a-build-get-the-whole-history-first). A GOOD result covers the tested key exchange and leaves compliance to separate checks.

## A daily job checks your list

Use a scheduled check to catch server or load balancer settings changes between builds.

```yaml
on:
  schedule:
    - cron: "17 6 * * *"
jobs:
  servers:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - uses: xmpuspus/peek-quantum@v0.6.0
        with:
          list: locks.txt
```

To check individual hosts without a list, use `server: example.com api.example.com`. Keep passwords out of the addresses. GitHub logs step inputs unless they use [secrets](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets).

## Slow programs need more time

The script waits 10 seconds for each step. If your program needs longer to start, set `PEEK_WAIT`.

```sh
PEEK_WAIT=60 sh peek.sh run ./slow-app --check
```

## Check the same destination after each build

Use [a report for each build](reports.md). You can compare groups and spot missing destinations without keeping the output of your command.

```yaml
      - uses: xmpuspus/peek-quantum@v0.6.0
        with:
          image: my-app
          run: python app.py --test
          expect: api.example.com
          report: current.tsv
```

Use a harmless test that connects to your own service. Use a new report file per run. Pass one command to the Action.
