# Sets the prompt for the recordings, and makes a folder with a small project. Source it from bash in the repo root:  . demo/stage.sh
export PS1='\[\033[1;38;2;201;168;119m\]$\[\033[0m\] ' PS2='  ' BASH_SILENCE_DEPRECATION_WARNING=1
STAGE=$(mktemp -d)
cp peek.sh "$STAGE/"
printf '%s\n' 'FROM node:20-bookworm-slim AS web' 'RUN npm ci && npm run build' '' 'FROM python:3.12-slim-bookworm' 'COPY --from=web /app /app' >"$STAGE/Dockerfile"
