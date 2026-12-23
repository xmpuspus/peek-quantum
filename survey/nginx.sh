#!/bin/sh
# Try three nginx settings in two official images. This is the table in docs/fixes.md. Needs docker.
here=$(cd "$(dirname "$0")/.." && pwd)
try() { # IMAGE LIST_FOR_THE_THIRD_SERVER
  # shellcheck disable=SC2016
  box=$(docker run -d --rm "$1" sh -c '
    command -v openssl >/dev/null || apk add -q openssl
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=test -keyout /key -out /cert 2>/dev/null
    c="ssl_certificate /cert; ssl_certificate_key /key;"
    echo "events {} http { server { listen 443 ssl; $c } server { listen 444 ssl; $c ssl_ecdh_curve X25519:prime256v1; }
      server { listen 445 ssl; $c ssl_ecdh_curve $1; } }" >/etc/nginx/nginx.conf
    exec nginx -g "daemon off;"' sh "$2") || exit 1
  sleep 5
  for port in 443 444 445; do
    case $port in 443) what="without the line";; 444) what="with an old list";; *) what="with $2";; esac
    echo "$1, $what: $(docker run --rm --network "container:$box" -v "$here:/repo:ro" alpine sh /repo/peek.sh server 127.0.0.1:$port | head -n 1)"
  done
  docker rm -f "$box" >/dev/null
}
try nginx:alpine X25519MLKEM768:X25519:prime256v1
try nginx:stable-bookworm X25519:prime256v1
