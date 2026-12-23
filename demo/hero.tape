# The main demo: the check of the tools on this computer.
Output tmp/hero.mp4
Source demo/look.tape
Set Height 700

Hide
Type ". demo/stage.sh && clear"
Enter
Sleep 1500ms
Show

Sleep 600ms
Type "sh peek.sh"
Sleep 400ms
Enter
Wait+Screen /Fixes:/
Sleep 5s
