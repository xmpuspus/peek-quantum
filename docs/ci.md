# Check connections in every build

A new base image, a new library or a changed setting can bring an old lock back. Your app still works, so you do not notice. These jobs do.

The script ends with 0 for GOOD, 1 for BAD and 2 for STOP. So a build system stops at a BAD, and also when the script could not tell.

## GitHub Actions checks the image that you built

```yaml
jobs:
  locks:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - run: docker build -t my-app .
      - uses: xmpuspus/peek-quantum@v0.5.0
        with:
          image: my-app
          run: python -c "import requests; requests.get('https://example.com')"
```

Use the same library and the same server as your app. The command stops at its first message, so it does not change anything on that server. A program that ignores proxy settings does not stop there. So use a harmless command, such as this one.

Leave out `run` to check the tools in the image, such as `python3` or `curl`. That does not test your app. Leave out `image` to run the command in the job itself.

With `all`, a command runs to its end, and you see the connections that it makes:

```yaml
      - uses: xmpuspus/peek-quantum@v0.5.0
        with:
          all: npm ci
```

`all` can miss a program that ignores the proxy. So use it to look, and use `run` or `image` for the test that must stop a build.

The answers are in the log, and on the summary page of the run.

A tag such as `v0.5.0` can move in most projects. In this one, GitHub locks it. For the strongest protection, use the full commit in its place.

## Any build system can run the file

Copy `peek.sh` into your project, for example into `ci/`. Then you decide when it changes.

```sh
sh ci/peek.sh image "$IMAGE" python -c "import requests; requests.get('https://example.com')"
```

In GitLab, a job inside the image of your app is enough:

```yaml
locks:
  image: $CI_REGISTRY_IMAGE:$CI_COMMIT_SHA
  script:
    - sh ci/peek.sh run python -c "import requests; requests.get('https://example.com')"
```

The image needs `sh`, `awk`, `od`, and Perl or `nc`. The Debian and Alpine images have them.

Use this way also if your jobs have Docker-in-Docker or another remote Docker. There, `sh peek.sh image` says STOP, because the container runs on another computer and cannot reach the script.

## One list checks all your servers and images

Put one check on each line of a file, for example `locks.txt`:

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

Then you get one table with a date, and you can keep it as a record:

```sh
sh peek.sh list locks.txt > "locks-$(date +%F).txt"
```

For a spreadsheet, write `csv` in place of `list`. The file then has one row for each check, with its time, answer and lock:

```sh
sh peek.sh csv locks.txt > locks.csv
```

- A line with `until` stays in the table as BAD. It fails the build only after that day.
- `until` does not accept a STOP. If a server goes away, you notice it.
- A list does not start your commands. Use `run` or `all` for them.
- Do not write passwords into the list. If an address has one, the table does not show it.

The UK's cyber agency asks organisations to [find what they must change by 2028](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines). Such a list can help for TLS and SSH. It does not find stored files, signatures or VPNs. For locked files in git, use [a job of its own](repo.md#in-a-build-get-the-whole-history-first). A list does not check them, and a GOOD does not prove that you follow a rule.

## A daily job checks your list

Settings on a server or a load balancer can change without a build:

```yaml
on:
  schedule:
    - cron: "17 6 * * *"
jobs:
  servers:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: xmpuspus/peek-quantum@v0.5.0
        with:
          list: locks.txt
```

For a few servers, write `server: example.com api.example.com` in place of the list. Leave out the password of an address, because GitHub shows the inputs of a step in the log. It hides only [secrets](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets).

## Slow programs need more time

The script waits 10 seconds for each step. If your program needs longer to start, set `PEEK_WAIT`:

```sh
PEEK_WAIT=60 sh peek.sh run ./slow-app --check
```

## Check the same destination after each build

Use [a report for each build](reports.md). You can compare groups and spot missing destinations without keeping the output of your command.

```yaml
      - uses: xmpuspus/peek-quantum@v0.5.0
        with:
          image: my-app
          run: python app.py --test
          expect: api.example.com
          report: current.tsv
```

Use a harmless test that connects to your own service. Use a new file for each run. Give the Action one command when using either option.
