#!/bin/sh
# Make the file that Claude Desktop opens. It is a zip of four files.
#   sh mcp/pack.sh [FILE.mcpb]
here=$(cd "$(dirname "$0")/.." && pwd) || exit
file=${1:-peek-quantum.mcpb}
case $file in *.mcpb) ;; *) echo "The name of the file must end with .mcpb" >&2; exit 2;; esac
case $file in /*) ;; *) file=$PWD/$file;; esac
rm -f "$file"
cd "$here" && zip -q -X -j "$file" peek.sh LICENSE mcp/server.pl mcp/manifest.json && echo "$file"
