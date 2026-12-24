# The main demo: four servers that developers use.
Output tmp/hero.mp4
Source demo/look.tape
Set Width 1130
Set Height 600

Hide
Type ". demo/stage.sh && clear"
Enter
Sleep 1500ms
Show

Sleep 500ms
Type "sh peek.sh github.com gitlab.com api.openai.com \"
Enter
Type "    login.microsoftonline.com"
Sleep 400ms
Enter
Wait+Screen@30s /Fixes:/
Sleep 5s
