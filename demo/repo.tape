# A repo with a new key. The old one still opens its file, until "sops rotate" and a new password.
Output tmp/repo.mp4
Source demo/look.tape
Set Height 1230

Hide
Type ". demo/stage.sh && stage_repo >/dev/null 2>&1 && clear"
Enter
Sleep 5s
Show

Sleep 500ms
Type "git log --oneline"
Enter
Sleep 1200ms
Type "sh peek.sh repo"
Sleep 400ms
Enter
Wait+Screen@30s /Fixes:/
Sleep 6s
Type "sops rotate -i app.yaml && git commit -qam 'a new inner key'"
Sleep 400ms
Enter
Sleep 1500ms
Type `sops set app.yaml '["db_password"]' '"made-up-2"'`
Sleep 400ms
Enter
Sleep 1s
Type "git commit -qam 'a new password'"
Enter
Sleep 800ms
Type "sh peek.sh repo . HEAD~1"
Sleep 400ms
Enter
Wait+Screen@30s /still opens it\./
Sleep 6s
