#!/bin/sh
# The answers of a few well-known servers. Each one gets one or two first messages.
#   sh survey/servers.sh > survey/servers.txt
cd "$(dirname "$0")/.." || exit 1
ask() { echo "\$ sh peek.sh $*"; sh peek.sh "$@" | head -n 1; echo; }
echo "Checked on $(date -u '+%d %B %Y'), from $(uname -s) $(uname -r)"
echo
for host in github.com api.github.com ghcr.io gitlab.com bitbucket.org pypi.org registry.npmjs.org registry-1.docker.io proxy.golang.org; do
  ask server $host
done
for host in github.com gitlab.com bitbucket.org; do
  ask ssh -F /dev/null $host
  ask ssh -o KexAlgorithms=^mlkem768x25519-sha256,sntrup761x25519-sha512 $host
done
