#!/bin/sh
# The request demo also needs Python 3.15 and OpenSSL 3.5 or newer.
# Records the terminal demos for the README. Needs vhs, ttyd, ffmpeg and gifsicle. "fix" also needs Docker, and "repo" needs sops and age.
#   sh demo/record.sh           all of them
#   sh demo/record.sh hero      one of them
set -eu
cd "$(dirname "$0")/.."
mkdir -p tmp assets
[ $# -gt 0 ] || set -- request hero fix repo
for name in "$@"; do
  vhs "demo/$name.tape" >/dev/null
  ffmpeg -v error -y -i "tmp/$name.mp4" -vf "fps=12,split[a][b];[a]palettegen=max_colors=32[p];[b][p]paletteuse=dither=none" "tmp/$name.gif"
  # Open on the last picture, because some pages show only the first frame of a GIF.
  gifsicle -U "tmp/$name.gif" -d150 '#-1' --same-delay '#0--2' -d450 '#-1' -o "tmp/$name-2.gif"
  gifsicle -O3 --lossy=60 "tmp/$name-2.gif" -o "assets/$name.gif"
  echo "assets/$name.gif: $(($(wc -c <"assets/$name.gif") / 1024)) KB"
done
