#!/bin/sh
# Check every image in images.txt, and write one line for each tool in it: image, digest, tool, answer.
#   sh survey/run.sh > survey/images.csv
# It needs docker, and it downloads about 6 GB the first time.
here=$(cd "$(dirname "$0")" && pwd)
one() {
  answers=$(PEEK_WAIT=30 sh "$here/../peek.sh" image "$1" 2>&1)
  digest=$(docker image inspect --format '{{index .RepoDigests 0}}' "$1" 2>/dev/null)
  printf '%s\n' "$answers" | awk -v image="$1" -v digest="${digest#*@}" '/^  (GOOD|BAD|STOP) / { print image "," digest "," $2 "," $1; n++ }
    END { if (!n) print image "," digest ",,STOP" }'
}
if [ $# -gt 0 ]; then one "$1"; exit; fi
echo "image,digest,tool,answer"
grep -v '^#' "$here/images.txt" | xargs -n 1 -P 3 sh "$0" | sort -V
