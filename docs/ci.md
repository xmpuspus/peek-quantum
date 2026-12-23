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
      - uses: xmpuspus/peek-quantum@v0.1.0
        with:
          image: my-app
          run: python -c "import requests; requests.get('https://example.com')"
```

Use the same library and the same server as your app. The command stops at its first message, so it does not change anything on that server. A program that ignores proxy settings does not stop there. So use a harmless command, such as this one.

Leave out `run` to check the tools in the image, such as `python3` or `curl`. That does not test your app. Leave out `image` to run the command in the job itself. With `server`, you can give one or more servers:

```yaml
      - uses: xmpuspus/peek-quantum@v0.1.0
        with:
          server: example.com api.example.com:8443
```

A tag such as `v0.1.0` can move. For the strongest protection, use the full commit in its place.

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

## A daily job checks your servers

Settings on a server or a load balancer can change without a build:

```yaml
on:
  schedule:
    - cron: "17 6 * * *"
jobs:
  servers:
    runs-on: ubuntu-latest
    steps:
      - uses: xmpuspus/peek-quantum@v0.1.0
        with:
          server: example.com api.example.com
```

## Slow programs need more time

The script waits 10 seconds for each step. If your program needs longer to start, set `PEEK_WAIT`:

```sh
PEEK_WAIT=60 sh peek.sh run ./slow-app --check
```

## A build can also go on after a BAD

Sometimes the fix is not in your hands, for example with a server of another company. This ends the build only at a STOP:

```sh
code=0
sh peek.sh server old.example.com || code=$?
[ "$code" -le 1 ]
```
