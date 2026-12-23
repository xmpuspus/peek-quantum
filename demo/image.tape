# The same Python on two versions of Debian.
Output tmp/image.mp4
Source demo/look.tape
Set Height 700

Hide
Type "docker pull -q python:3.12-slim-bookworm; docker pull -q python:3.12-slim-trixie; echo both are here"
Enter
Wait+Screen@90s /\nboth are here/
Type ". demo/stage.sh && clear"
Enter
Sleep 1500ms
Show

Sleep 600ms
Type "sh peek.sh image python:3.12-slim-bookworm"
Sleep 400ms
Enter
Wait+Screen@30s /Fixes:/
Sleep 2500ms

Type "# Change one word."
Sleep 300ms
Enter
Type "sh peek.sh image python:3.12-slim-trixie"
Sleep 400ms
Enter
Wait+Screen@30s /2 of 2 tools in python:3.12-slim-trixie/
Sleep 5s
