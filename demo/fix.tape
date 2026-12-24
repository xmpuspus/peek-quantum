# A Dockerfile with two old images. The script tries newer ones and prints the change.
Output tmp/fix.mp4
Source demo/look.tape
Set Width 1080
Set Height 1000

Hide
Type "for i in node:20-bookworm-slim node:20-trixie-slim node:24-trixie-slim python:3.12-slim-bookworm python:3.12-slim-trixie; do docker pull -q $i; done; echo all are here"
Enter
Wait+Screen@180s /\nall are here/
Type ". demo/stage.sh && cd $STAGE && clear"
Enter
Sleep 1500ms
Show

Sleep 500ms
Type "sh peek.sh fix Dockerfile"
Sleep 400ms
Enter
Wait+Screen@60s /run your tests/
Sleep 6s
