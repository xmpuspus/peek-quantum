# Sets the prompt for the recordings, and makes a folder with a small project. Source it from bash in the repo root:  . demo/stage.sh
export PS1='\[\033[1;38;2;201;168;119m\]$\[\033[0m\] ' PS2='  ' BASH_SILENCE_DEPRECATION_WARNING=1
STAGE=$(mktemp -d)
cp peek.sh "$STAGE/"
printf '%s\n' 'FROM node:20-bookworm-slim AS web' 'RUN npm ci && npm run build' '' 'FROM python:3.12-slim-bookworm' 'COPY --from=web /app /app' >"$STAGE/Dockerfile"

# A real repo that moved its locked file to a new key. It needs git, sops, and age 1.4 or newer. The keys and the password are made up.
stage_repo() {
  export GIT_CONFIG_GLOBAL="$STAGE/config" GIT_CONFIG_NOSYSTEM=1 SOPS_AGE_KEY_FILE="$STAGE/keys" SOPS_DISABLE_VERSION_CHECK=1
  git config --global user.name you && git config --global user.email you@example.com && git config --global advice.detachedHead false
  age-keygen -pq=false -o "$STAGE/old" && age-keygen -o "$STAGE/new" && cat "$STAGE/old" "$STAGE/new" >"$STAGE/keys"
  git init -q -b main "$STAGE/my-app" && cp peek.sh "$STAGE/my-app/" && cd "$STAGE/my-app" || return
  echo 'db_password: made-up-1' >app.yaml
  echo "creation_rules: [{ age: $(age-keygen -y "$STAGE/old") }]" >.sops.yaml
  sops encrypt -i app.yaml && git add app.yaml .sops.yaml && git commit -qm "add the database password"
  echo "creation_rules: [{ age: $(age-keygen -y "$STAGE/new") }]" >.sops.yaml
  sops updatekeys -y app.yaml && git commit -qam "move to a new key with sops updatekeys"
}
