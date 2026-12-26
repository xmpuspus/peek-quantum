#!/bin/sh
# The main checks once more, in plain sh, for small systems without Python. They need nc.
#   sh tests/small.sh
#   docker run --rm --network none -v "$PWD:/repo:ro" alpine sh /repo/tests/small.sh
here=$(cd "$(dirname "$0")" && pwd)
peek=$here/../peek.sh samples=$here/samples
work=$(mktemp -d) && cd "$work" || exit 1
servers=
# shellcheck disable=SC2154
trap 'for s in $servers; do kill "$s" 2>/dev/null; done; rm -rf "$work"' EXIT
export PEEK_WAIT=3
failed=0 end='
'

says() { # the word we want, what we try, then the arguments of peek.sh
  want=$1 what=$2; shift 2
  answer=$(sh "$peek" "$@" 2>&1); code=$?
  case $want in GOOD) right=0;; BAD) right=1;; STOP) right=2;; esac
  case $code:$answer in
    "$right:$want: "*|"$right:The locked files in"*"$end$want: "*) echo "ok      $want  $what";;
    *) echo "FAILED  $want  $what: exit $code, $answer"; failed=1;;
  esac
}

port=18000
serve() { # answer one connection with this file
  port=$((port + 1))
  case $(nc -h 2>&1) in
    *BusyBox*|*"[v1."*) nc -l -s 127.0.0.1 -p $port <"$1" >/dev/null 2>&1 &;;
    *) nc -l 127.0.0.1 $port <"$1" >/dev/null 2>&1 &;;
  esac
  servers="$servers $!"
  sleep 0.5
}

echo "awk is $(readlink -f "$(command -v awk)"), nc is $(readlink -f "$(command -v nc)"), perl is $(command -v perl || echo missing)"

serve "$samples/server-new"
says GOOD "server with the new lock" server 127.0.0.1:$port
serve "$samples/server-refuses"
says STOP "server that refuses" server 127.0.0.1:$port
serve "$samples/server-old"   # we ask twice, and nc answers once. One old answer alone is not enough for BAD
says STOP "server that answers once" server 127.0.0.1:$port
says STOP "no server" server 127.0.0.1:1

# A program that sends a real first message. PEEK becomes the address, and nc wants it in two parts.
# shellcheck disable=SC2016
send='nc 127.0.0.1 "${1##*:}" <"$2"'
says GOOD "program with the new lock" run sh -c "$send" sh PEEK "$samples/openssl-3.5"
says BAD "program with old locks" run sh -c "$send" sh PEEK "$samples/openssl-3.0"
says BAD "program without a lock" run sh -c "$send" sh PEEK "$samples/plain-http"
says STOP "program that does not connect" run true

# This wget must reach us, also where "localhost" is an IPv6 address first.
if command -v wget >/dev/null; then
  case $(sh "$peek" run wget -q -O /dev/null https://PEEK/) in
    GOOD:*|BAD:*) echo "ok      wget connects";;
    *) echo "FAILED  wget does not reach the script"; failed=1;;
  esac
fi

# A repo with a new key and the old inner key, one with a new inner key, and one that never had an old lock.
if command -v git >/dev/null && command -v perl >/dev/null; then
  for story in BAD:updatekeys STOP:rotated GOOD:new; do
    git -c init.defaultBranch=main clone -q --single-branch -b "${story#*:}" "$samples/locked.bundle" "${story#*:}" || {
      echo "FAILED  git cannot get the story \"${story#*:}\""; failed=1; continue; }   # without it, the answer is STOP too
    says "${story%:*}" "repo with the story \"${story#*:}\"" repo "${story#*:}"
  done
else
  says STOP "repo without git or Perl" repo .
fi
exit $failed
