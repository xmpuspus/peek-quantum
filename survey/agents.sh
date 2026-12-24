#!/bin/sh
# The connections of five AI coding agents, each in a clean container.
# There is no login, and the key is made up. So each service refuses the request, and your account is not used.
#   sh survey/agents.sh > survey/agents.txt
# It needs docker, and it downloads about 1 GB the first time.
here=$(cd "$(dirname "$0")/.." && pwd)
docker build -q -t peek-agents - >/dev/null <<'EOF' || exit
FROM node:24-trixie-slim
RUN apt-get update -qq && apt-get install -qqy git ca-certificates curl ripgrep >/dev/null 2>&1
RUN npm install -g --silent @anthropic-ai/claude-code @openai/codex @google/gemini-cli opencode-ai @github/copilot
WORKDIR /work
RUN git init -q
EOF
agent() { # NAME PACKAGE COMMAND...
  name=$1 package=$2; shift 2
  version=$(docker run --rm peek-agents npm list -g --depth 0 2>/dev/null | sed -n "s|.* $package@||p")
  echo "== $name $version"
  answer=$(docker run --rm --init -v "$here/peek.sh:/peek.sh:ro" -e NO_COLOR=1 peek-agents sh /peek.sh all "$@" 2>/dev/null | grep -E '^( +)?(GOOD|BAD|STOP):? ')
  [ "$answer" ] || { echo "$name did not start" >&2; exit 1; }
  printf '%s\n\n' "$answer"
}
echo "Checked on $(date -u '+%d %B %Y'), in node:24-trixie-slim"
echo
agent "Claude Code" @anthropic-ai/claude-code env ANTHROPIC_API_KEY=made-up timeout 25 claude -p hi
agent "Codex" @openai/codex env CODEX_API_KEY=made-up timeout 25 codex exec hi
agent "Copilot CLI" @github/copilot env GH_TOKEN=made-up timeout 25 copilot -p hi
agent "Gemini CLI" @google/gemini-cli env GEMINI_API_KEY=made-up timeout 25 gemini --skip-trust -p hi
agent "OpenCode" opencode-ai env ANTHROPIC_API_KEY=made-up timeout 25 opencode run -m anthropic/claude-sonnet-4-5 hi
echo "== The AI service of Copilot CLI, which it did not reach with a made-up key"
NO_COLOR=1 sh "$here/peek.sh" api.githubcopilot.com | head -n 1
