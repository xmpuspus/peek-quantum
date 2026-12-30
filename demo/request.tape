Output tmp/request.mp4
Source demo/look.tape
Set Width 1230
Set Height 535
Set FontSize 24
Set TypingSpeed 32ms
Hide
Type "export PS1='\[\033[1;36m\]$\[\033[0m\] ' && clear"
Enter
Sleep 500ms
Show
Type "python3.15 example/https_test.py X25519"
Enter
Wait+Screen@20s /outside RFC 10024/
Sleep 1500ms
Enter
Type "python3.15 example/https_test.py X25519MLKEM768"
Enter
Wait+Screen@20s /allowed hybrid/
Sleep 2500ms
