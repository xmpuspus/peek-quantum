#!/bin/sh
# Prepare the four files of a signed release. Run in a clean checkout, then sign the list separately.
set -eu
[ "$#" = 1 ] || { echo "Usage: sh release.sh NEW_FOLDER" >&2; exit 2; }
case $1 in /*) dir=$1;; *) dir=$PWD/$1;; esac
cd "$(dirname "$0")"
git diff --quiet HEAD -- peek.sh LICENSE mcp || { echo "Commit the release files first." >&2; exit 2; }
version=$(sed -n 's/^# Version \([0-9.]*\),.*/\1/p' peek.sh)
[ -n "$version" ]
mkdir -m 700 "$dir"
cp peek.sh "$dir/peek.sh"
sh mcp/pack.sh "$dir/peek-quantum.mcpb"
cd "$dir"
list=peek-quantum-$version.sha256
if command -v sha256sum >/dev/null 2>&1; then sha256sum peek.sh peek-quantum.mcpb >"$list"
else shasum -a 256 peek.sh peek-quantum.mcpb >"$list"; fi
echo "Check both files, then sign $dir/$list with your release key."
