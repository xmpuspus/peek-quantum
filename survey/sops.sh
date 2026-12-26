#!/bin/sh
# Does an old key still open a password that you change after "sops updatekeys"? This tries it with real sops and age.
#   sh survey/sops.sh > survey/sops.txt
# It needs git, sops and age 1.4 or newer. The keys and passwords are made up, in a temporary folder.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
room=$(mktemp -d); trap 'rm -rf "$room"' EXIT; cd "$room"
export GIT_CONFIG_GLOBAL="$room/config" GIT_CONFIG_NOSYSTEM=1 SOPS_DISABLE_VERSION_CHECK=1
git config --global user.name you; git config --global user.email you@example.com
age-keygen -pq=false -o old 2>/dev/null; age-keygen -o new 2>/dev/null; cat old new >both
git init -q repo; cd repo

only() { printf 'creation_rules:\n  - age: "%s"\n' "$(age-keygen -y "../$1")" >.sops.yaml; }   # the list of keys
save() { git add .sops.yaml app.yaml; git commit -qm "$1"; }
step() { echo; echo "== $1"; }
check() { echo "sh peek.sh repo${1:+ . COMMIT}"; sh "$here/../peek.sh" repo . "$@" | sed -n 's/ (20[0-9-]*)$//; s/^  [A-Z]* *app.yaml: /&/p; s/^[A-Z]*: /  &/p'; }
# What can somebody do who has only the old key, the file of today, and git history? Put the old lock from history into the file of today.
old_key() {
  git show "$(git rev-list --max-parents=0 HEAD):app.yaml" >../first.yaml
  awk '/BEGIN AGE/ { on = 1; if (FNR != NR) printf "%s", lock }
    FNR == NR { if (on) lock = lock $0 "\n"; if (/END AGE/) on = 0; next }
    !on { print }
    /END AGE/ { on = 0 }' ../first.yaml app.yaml >../joined.yaml
  for file in app.yaml ../joined.yaml; do
    case $file in app.yaml) echo "The old key and the file of today:";; *) echo "The old key, the file of today, and the old lock from git history:";; esac
    if SOPS_AGE_KEY_FILE=../old sops decrypt "$file" >../open 2>/dev/null; then sed 's/^/  /' ../open; else echo "  sops cannot open it"; fi
  done
}

export SOPS_AGE_KEY_FILE="$room/both"
echo "sops $(sops --version | awk '{ print $2; exit }') and age $(age --version), on $(date -u '+%Y-%m-%d')"

step "Lock two passwords with an old key"
only old; printf 'db_password: made-up-1\nmail_password: made-up-1\n' >app.yaml; sops encrypt -i app.yaml; save one
check

step "Move to a new key: sops updatekeys"
only new; sops updatekeys -y app.yaml >/dev/null 2>&1; save two
check

step "Then change both passwords"
sops set app.yaml '["db_password"]' '"made-up-2"'; sops set app.yaml '["mail_password"]' '"made-up-2"'; save three
check; old_key

step "Run sops rotate, and change both passwords again"
sops rotate -i app.yaml; save four; mark=$(git rev-parse HEAD)
sops set app.yaml '["db_password"]' '"made-up-3"'; sops set app.yaml '["mail_password"]' '"made-up-3"'; save five
check; old_key

step "Give the last commit before the new passwords"
check "$mark"
