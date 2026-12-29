Output tmp/hero.mp4
Source demo/look.tape
Set Width 1460
Set Height 688
Set FontSize 27
Set TypingSpeed 29ms
Hide
Type "unset NO_COLOR; export PS1='\[\033[1;36m\]$\[\033[0m\] ' PS2='    ' && clear"
Enter
Sleep 500ms
Show
Type "sh peek.sh image python:3.12-slim-bookworm \"
Enter
Type "pip index versions requests -i https://PEEK/simple"
Enter
Wait+Screen@45s /#fixes/
Sleep 1500ms
Enter
Type "sh peek.sh image python:3.12-slim-trixie \"
Enter
Type "pip index versions requests -i https://PEEK/simple"
Enter
Wait+Screen@45s /server must select a post-quantum group/
Sleep 1800ms
