#!/bin/sh
# Use a trusted local Paste checkout and a public key you already trust.
set -eu
[ "$#" = 4 ] || { echo "Usage: sh upgrade.sh PASTE_DIR PUBLIC_KEY VERSION NEW_FOLDER" >&2; exit 2; }
paste=$1 owner=$2 version=$3
case $version in ''|*[!0-9.]*|.*|*.|*..*) echo "Give a release number such as 0.5.1." >&2; exit 2;; esac
case $4 in /*) folder=$4;; *) folder=$PWD/$4;; esac
[ -f "$paste/sums.sh" ] && [ -f "$paste/check.sh" ] || { echo "Use Paste 0.3.0 or newer." >&2; exit 2; }
list=peek-quantum-$version.sha256
base=https://github.com/xmpuspus/peek-quantum/releases/download/v$version
mkdir -m 700 "$folder"
work=$(mktemp -d "$folder/.download.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
for item in "$list" "$list.minisig2" peek.sh peek-quantum.mcpb; do
  curl -fsSL "$base/$item" -o "$work/$item"
done
sh "$paste/sums.sh" "$owner" "$work/$list" "$list" "$work/peek.sh" "$work/peek-quantum.mcpb" || exit "$?"
mv "$work/peek.sh" "$work/peek-quantum.mcpb" "$folder/"
echo "The signed release is ready in $folder. Your other copies did not change."
