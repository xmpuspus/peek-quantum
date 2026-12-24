#!/bin/sh
# Records the terminal demos for the README. Needs vhs, ttyd, ffmpeg, gifsicle and Docker.
#   sh demo/record.sh           both
#   sh demo/record.sh hero      one of them
set -eu
cd "$(dirname "$0")/.."
mkdir -p tmp assets
[ $# -gt 0 ] || set -- hero fix
for name in "$@"; do
  vhs "demo/$name.tape" >/dev/null
  ffmpeg -v error -y -i "tmp/$name.mp4" -vf "fps=12,split[a][b];[a]palettegen=max_colors=64[p];[b][p]paletteuse=dither=none" "tmp/$name.gif"
  # Open on the last picture, because some pages show only the first frame of a GIF.
  gifsicle -U "tmp/$name.gif" -d150 '#-1' --same-delay '#0--2' -d450 '#-1' -o "tmp/$name-2.gif"
  gifsicle -O3 --lossy=40 "tmp/$name-2.gif" -o "assets/$name.gif"
  echo "assets/$name.gif: $(($(wc -c <"assets/$name.gif") / 1024)) KB"
done
