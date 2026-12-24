#!/bin/sh
# Does "all" see what is really on the network? This runs 20 real commands, each in a clean container. A packet recorder
# (tshark) listens to the same network from outside. Then we compare the server, the lock and the side to change.
#   sh tests/recorder.sh > tests/recorder.txt
# It needs docker, about 12 GB for the images, and then about 5 minutes. It shows each difference on standard error.
# The numbers change a little from day to day. The AI agents have no login, and their key is made up.
export LC_ALL=C
here=$(cd "$(dirname "$0")/.." && pwd)
peek=${PEEK:-$here/peek.sh}   # to test a copy
tmp=$(mktemp -d) || exit
box=peek-box-$$ ear=peek-ear-$$
trap 'docker rm -f "$box" "$ear" >/dev/null 2>&1; rm -rf "$tmp"' EXIT
printf 'FROM alpine\nRUN apk add --no-cache tshark\n' | docker build -q -t peek-ear - >/dev/null || exit
docker build -q -t peek-agents - >/dev/null <<'EOF' || exit
FROM node:24-trixie-slim
RUN apt-get update -qq && apt-get install -qqy git ca-certificates curl ripgrep >/dev/null 2>&1
RUN npm install -g --silent @anthropic-ai/claude-code @openai/codex @google/gemini-cli opencode-ai @github/copilot
WORKDIR /work
RUN git init -q
EOF

# Both of these print one line for each connection: the server and the lock. This one reads the table of "all".
from_all() {
  awk '/^  (GOOD|BAD|STOP) / { n = 1; if (match($0, /, [0-9]+ times$/)) { n = substr($0, RSTART + 2) + 0; $0 = substr($0, 1, RSTART - 1) }
    server = $3; $1 = $2 = $3 = ""; sub(/^ +/, ""); sub(/, both sides/, ", program side"); while (n-- > 0) print server "\t" $0 }'
}
# This one reads the packets. It has its own list of numbers, and it does not use anything from peek.sh.
# After the command, peek.sh sends some servers one message of its own, for "both sides". It has only new locks. Leave it out.
from_packets() {
  awk -F '\t' 'BEGIN { name[4588] = "X25519MLKEM768"; name[29] = "X25519"; name[23] = "P-256"; name[24] = "P-384"; name[""] = "that of TLS 1.2" }
    $2 ~ /^1(,|$)/ && !($1 in server) && $4 != "" && $4 !~ /0x001[789de]/ { seen[$1] = 1 }
    $2 ~ /^1(,|$)/ && !($1 in server) { server[$1] = $3; new[$1] = $4 ~ /0x11e[bcd]|0x020[012]/ }
    $2 ~ /^2(,|$)/ && !seen[$1]++ { split($5, pick, ","); lock = pick[1] in name ? name[pick[1]] : "number " pick[1]
      print server[$1] "\t" lock (pick[1] == 4588 ? "" : new[$1] ? ", server side" : ", program side") }
    $6 != "" && !seen[$1]++ { print $6 "\tno lock, plain HTTP" }'
}
line() { printf '%5d %9d %14d %12d  %-6s  %s\n' "$@"; }
check() { # NAME IMAGE COMMAND
  docker run -d --rm --init --name "$box" --entrypoint sleep "$2" 900 >/dev/null || exit
  docker cp -q "$peek" "$box:/peek.sh" || exit
  docker run -d --name "$ear" --net "container:$box" --cap-add NET_ADMIN --cap-add NET_RAW peek-ear tshark -l -i eth0 \
    -Y 'tls.handshake.type in {1, 2} || http.host' -T fields -e tcp.stream -e tls.handshake.type -e tls.handshake.extensions_server_name \
    -e tls.handshake.extensions_supported_group -e tls.handshake.extensions_key_share_group -e http.host >/dev/null || exit
  i=0; until docker logs "$ear" 2>&1 | grep -q Capturing; do sleep 0.5; i=$((i + 1)); [ $i -lt 60 ] || exit; done
  docker exec -e NO_COLOR=1 "$box" sh /peek.sh all sh -c "cd /tmp; $3" >"$tmp/table" 2>/dev/null
  sleep 3; docker logs "$ear" 2>/dev/null | from_packets | sort >"$tmp/packets"
  docker rm -f "$box" "$ear" >/dev/null 2>&1
  from_all <"$tmp/table" >"$tmp/lines"; warned=$(grep -c -e 'went around me$' -e 'did not connect$' "$tmp/lines")
  grep -v -e 'went around me$' -e 'did not connect$' "$tmp/lines" | sort >"$tmp/all"
  comm -12 "$tmp/all" "$tmp/packets" >"$tmp/same"; same=$(wc -l <"$tmp/same") plain=$((plain + $(grep -c 'plain HTTP$' "$tmp/same")))
  comm -23 "$tmp/all" "$tmp/packets" >"$tmp/extra"; extra=$(wc -l <"$tmp/extra"); sed "s/^/$1, only all: /" "$tmp/extra" >&2
  comm -13 "$tmp/all" "$tmp/packets" >"$tmp/missed"; missed=$(wc -l <"$tmp/missed"); sed "s/^/$1, only recorder: /" "$tmp/missed" >&2
  answer=$(sed -n 's/^\([A-Z]*\): .*/\1/p' "$tmp/table" | tail -n 1); line "$same" "$extra" "$missed" "$warned" "$answer" "$1"
  all_same=$((all_same + same)) all_extra=$((all_extra + extra)) all_missed=$((all_missed + missed)) all_warned=$((all_warned + warned))
  # A connection that "all" does not have is fine only if it warned ("went around me" or "did not connect"), and did not say GOOD.
  # If the command did not run, there is no answer.
  [ "$answer" ] && [ $((same + missed + warned)) -gt 0 ] && [ $((extra)) = 0 ] && { [ $((missed)) = 0 ] || { [ "$warned" -gt 0 ] && [ "$answer" != GOOD ]; }; } || wrong=$((wrong + 1))
}

all_same=0 all_extra=0 all_missed=0 all_warned=0 plain=0 wrong=0
echo "Checked on $(date -u '+%d %B %Y'). SHA-256 of peek.sh: $(docker run --rm -i peek-ear sha256sum <"$peek" | cut -c1-16)"
printf '\n Same  Only all  Only recorder       Warned  Answer  Command\n'
check "pip install, Debian 12" python:3.12-slim-bookworm 'pip install -q requests flask'
check "pip install, Debian 13" python:3.12-slim-trixie 'pip install -q requests flask'
check "uv pip install" ghcr.io/astral-sh/uv:python3.12-bookworm 'uv venv -q v && VIRTUAL_ENV=/tmp/v uv pip install -q requests flask'
check "npm install, Node.js 20" node:20-bookworm-slim 'npm install --silent express'
check "npm install, Node.js 22" node:22-bookworm-slim 'npm install --silent express'
check "npx prettier" node:24-slim 'npx --yes prettier --version'
check "pnpm add" node:24-slim 'npm install --silent -g pnpm && pnpm add typescript'
check "next build" node:24-trixie-slim 'npx --yes create-next-app@latest app --yes --skip-install --disable-git && cd app && npm install --silent && npx next build'
check "git clone" node:24-bookworm 'git clone -q --depth 1 https://github.com/xmpuspus/peek-quantum && git ls-remote https://gitlab.com/gitlab-org/cli HEAD'
check "apt-get, curl and wget" debian:stable-slim 'apt-get update -qq && apt-get install -qqy curl wget && curl -s https://example.com && wget -qO- https://www.python.org'
check "cargo fetch" rust:1-slim 'cargo init -q app && cd app && cargo add -q serde && cargo fetch -q'
check "go get" golang:1 'mkdir app && cd app && go mod init x && go get rsc.io/quote@v1.5.2'
check "gem install" ruby:3.4-slim-bookworm 'gem install -q --no-document rack'
check "mvn, which ignores the proxy" maven:3-eclipse-temurin-21 'mvn -q dependency:get -Dartifact=org.slf4j:slf4j-api:2.0.16'
check "five tools, one ignores the proxy" node:24-bookworm 'curl -s https://nodejs.org/en; wget -qO- http://example.com; git ls-remote https://github.com/git/git HEAD
  node -e "fetch(\"https://registry.npmjs.org/six\").then(r => r.text())"
  node -e "require(\"tls\").connect(443, \"example.com\", {servername: \"example.com\"}); setTimeout(() => process.exit(), 1500)"'
for agent in "ANTHROPIC_API_KEY=made-up timeout 25 claude -p hi" "CODEX_API_KEY=made-up timeout 25 codex exec hi" \
  "GH_TOKEN=made-up timeout 25 copilot -p hi" "GEMINI_API_KEY=made-up timeout 25 gemini --skip-trust -p hi" \
  "ANTHROPIC_API_KEY=made-up timeout 25 opencode run -m anthropic/claude-sonnet-4-5 hi"; do name=${agent#* * * }; check "${name%% *}, an AI agent" peek-agents "cd /work; $agent"; done
line "$all_same" "$all_extra" "$all_missed" "$all_warned" "" "in total. Of the same ones, $plain are plain HTTP"
[ $wrong = 0 ] || { echo "Commands where \"all\" missed or changed a connection and did not say so: $wrong" >&2; exit 1; }
