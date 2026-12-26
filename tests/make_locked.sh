#!/bin/sh
# Make tests/samples/locked.bundle: small git repos with real locked files, for tests/test_repo.py.
# It needs sops, age and gpg. All values and keys are made up, and the keys do not stay.
#   sh tests/make_locked.sh
# Each branch is one story with its own first commit.
set -eu
out=$(cd "$(dirname "$0")" && pwd)/samples/locked.bundle
room=$(mktemp -d); trap 'rm -rf "$room"' EXIT; cd "$room"
export GIT_CONFIG_GLOBAL="$room/config" GIT_CONFIG_NOSYSTEM=1 GNUPGHOME="$room/gpg" SOPS_DISABLE_VERSION_CHECK=1
export GIT_AUTHOR_DATE=2026-01-01T00:00:00Z GIT_COMMITTER_DATE=2026-01-01T00:00:00Z
git config --global user.name test; git config --global user.email test@example.com

age-keygen -pq=false -o old 2>/dev/null; age-keygen -o new 2>/dev/null
cat old new >both; export SOPS_AGE_KEY_FILE="$room/both"
old=$(age-keygen -y old) new=$(age-keygen -y new)
ssh-keygen -q -t ed25519 -N '' -f ed25519; ssh-keygen -q -t rsa -N '' -f rsa
mkdir -m 700 gpg
for kind in default pqc; do gpg --batch --quiet --pinentry-mode loopback --passphrase '' --quick-gen-key "$kind@example.com" "$kind" default never 2>/dev/null; done
print() { gpg --list-keys --with-colons "$1@example.com" | awk -F: '/^fpr/ { print $10; exit }'; }

git init -q repo; cd repo
story() { git checkout -q --orphan "$1"; git rm -rfq --cached . 2>/dev/null || true; find . -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +; }
save() { git add -A; git commit -qm "$1"; }
keys() { printf 'creation_rules:\n  - age: "%s"\n' "$1" >.sops.yaml; }
files="app.yaml app.json app.env app.ini app.txt"   # SOPS writes each of these in another way
make() {
  printf 'a: made-up-1\nb: made-up-2\n' >app.yaml; printf '{"a": "made-up-1", "b": "made-up-2"}\n' >app.json
  printf 'a=made-up-1\nb=made-up-2\n' >app.env; printf '[x]\na = made-up-1\nb = made-up-2\n' >app.ini; printf 'made-up-1\n' >app.txt
  for file in app.*; do case " $files " in *" $file "*) sops encrypt -i "$file";; *) rm "$file";; esac; done
}
each() { for file in $files; do "$@" "$file" >/dev/null 2>&1; done; }
change() { # both values get new words
  for file in app.yaml app.json app.env; do sops set "$file" '["a"]' "\"$1-1\""; sops set "$file" '["b"]' "\"$1-2\""; done
  sops set app.ini '["x"]["a"]' "\"$1-1\""; sops set app.ini '["x"]["b"]' "\"$1-2\""
  echo "$1" >app.txt; sops encrypt -i app.txt
}

story old; keys "$old"; make; save "an old lock"
story updatekeys; keys "$old"; make; save "an old lock"; keys "$new"; each sops updatekeys -y; save "a new list of keys"
story password; keys "$old"; make; save "an old lock"; keys "$new"; each sops updatekeys -y; save "a new list of keys"
rm app.txt; save "one file less"; files="app.yaml app.json app.env app.ini"
for file in app.yaml app.json app.env; do sops set $file '["a"]' '"other-1"'; sops set $file '["b"]' '"other-2"'; done
sops set app.ini '["x"]["a"]' '"other-1"'; sops set app.ini '["x"]["b"]' '"other-2"'; save "new passwords without sops rotate"
files="app.yaml app.json app.env app.ini app.txt"
story rotated; keys "$old"; make; save "an old lock"; keys "$new"; each sops updatekeys -y; each sops rotate -i; save "a new inner key"
story ready; keys "$old"; make; save "an old lock"; keys "$new"; each sops updatekeys -y; each sops rotate -i; save "a new inner key"; change other; save "new passwords"
story new; keys "$new"; make; save "a new lock"
files="app.yaml app.ini"
story two; keys "$old,$new"; make; save "an old and a new lock"
story groups; printf 'creation_rules:\n  - shamir_threshold: 2\n    key_groups:\n      - age: ["%s"]\n      - age: ["%s"]\n' "$old" "$new" >.sops.yaml; make; save "both groups must help"
story age
echo made-up | age -r "$old" >x25519.age 2>/dev/null; echo made-up | age -a -r "$old" >x25519.txt 2>/dev/null
echo made-up | age -R ../ed25519.pub >ed25519.age 2>/dev/null; echo made-up | age -R ../rsa.pub >rsa.age 2>/dev/null
echo made-up | age -r "$new" >new.age; echo made-up | age -a -r "$new" >new.txt; save "files of age"
for kind in default pqc; do
  story "gpg-$kind"; gpg --export "$kind@example.com" >public.gpg; printf 'a: made-up-1\n' >app.yaml; sops encrypt -i --pgp "$(print $kind)" app.yaml; save "SOPS with gpg"
  story "gpg-$kind-file"; echo made-up | gpg --batch --quiet --trust-model always -r "$kind@example.com" -e >file.gpg; save "a file of gpg"
done
gpgconf --kill all
git checkout -q old; git repack -qadf --depth=50 --window=250
git bundle create -q "$out" --all
echo "$(git branch | wc -l | tr -d ' ') branches, $(wc -c <"$out" | tr -d ' ') bytes: sops $(sops --version | awk '{ print $2; exit }'), age $(age --version), $(gpg --version | sed 1q)"
