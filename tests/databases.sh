#!/bin/sh
# Real databases and mail servers in containers, on 127.0.0.1 only, with a made-up password. Does peek.sh give the right answer?
# OpenSSL then looks at the same servers, and it must see the same lock. test_databases.py has the odd cases, without containers.
#   sh tests/databases.sh
# It needs docker and Perl, and it downloads about 2 GB the first time. After that it needs about 2 minutes.
here=$(cd "$(dirname "$0")/.." && pwd)
peek=${PEEK:-$here/peek.sh} box=${BOX:-peek}-db-$$ boxes='' failed=0
# shellcheck disable=SC2086
clean() { [ -z "$boxes" ] || docker rm -f -v $boxes >/dev/null 2>&1; boxes=''; }
trap clean EXIT
trap 'exit 1' INT TERM

start() { # NAME PORT OPTIONS_AND_IMAGE...
  name=$box-$1 port=$2; shift 2
  boxes="$boxes $name"; docker run -d --name "$name" -p "127.0.0.1::$port" "$@" >/dev/null || exit
}
ready() { # NAME WORDS_IN_ITS_LOG
  i=0; until docker logs "$box-$1" 2>&1 | grep -q "$2"; do sleep 0.5; i=$((i + 1)); [ $i -lt 240 ] || { echo "$1 did not start"; exit 1; }; done; sleep 2
}
at() { docker port "$box-$1" "$2" | head -n 1; }

# What does OpenSSL see? The older versions do not know the new lock, so they cannot compare.
case $(openssl version 2>/dev/null) in "OpenSSL 3."[5-9]*|"OpenSSL "[4-9]*) judge=yes;; *) judge=''; echo "This OpenSSL is too old, so it does not compare."; [ -z "${PEEK_NEED_ALL:-}" ] || exit 1;; esac
seen() { # KIND ADDRESS. "open" needs a sign too: PostgreSQL sends one byte, an "N". For the others, OpenSSL has a sentence. If it fails, it sees nothing
  # Without encryption, some versions write "Negotiated TLS1.3 group: <NULL>". That is not a lock.
  openssl s_client -starttls "$1" -connect "$2" </dev/null 2>&1 | sed -n 's/^Negotiated TLS1.3 group: \([^<]*\)$/\1/p; s/^Peer Temp Key: ECDH, prime256v1.*/P-256/p; s/^Peer Temp Key: \([^,]*\).*/\1/p
    s/^SSL handshake has read 1 bytes.*/open/p; s/^MySQL server does not support SSL.*/open/p; s/^Didn.t find STARTTLS in server response.*/open/p' | head -n 1
}
says() { # WANT(WORD LOCK) WHAT KIND HOST:PORT
  want=$1 what=$2 kind=$3 to=$4
  answer=$(NO_COLOR=1 sh "$peek" server "$kind://app:made-up@$to/app"); code=$?
  case $want in
    GOOD*) line="GOOD: $to accepts the new lock, ${want#* }." right=0;;
    *open) line="BAD: $to does not encrypt." right=1;;
    *) line="BAD: $to accepts only old locks, such as ${want#* }." right=1;;
  esac
  note=''
  if [ "$judge" ]; then lock=$(seen "$kind" "$to"); note=", and OpenSSL sees ${lock:-nothing}"; [ "$lock" = "${want#* }" ] || line="OpenSSL does not agree"; fi
  if [ "$code:$(printf '%s\n' "$answer" | head -n 1)" = "$right:$line" ]; then echo "ok      $want  $what$note"
  else echo "FAILED  $want  $what$note: exit $code, $answer"; failed=1; fi
  case $answer in *made-up*) echo "FAILED  the answer has the password"; failed=1;; esac
}

# PostgreSQL starts without a certificate, so give it one.
# shellcheck disable=SC2016
with_tls='cd /var/lib/postgresql && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout lab.key -out lab.crt -days 2 -subj /CN=db.test 2>/dev/null &&
  chown postgres lab.key lab.crt && chmod 600 lab.key && exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=$PWD/lab.crt -c ssl_key_file=$PWD/lab.key "$@"'
start plain 5432 -e POSTGRES_PASSWORD=made-up postgres:16@sha256:8c56a5f8982cf54400049fdfa1887ac6c3894f9a3c2e1c96646a69a7b9751084
start old 5432 -e POSTGRES_PASSWORD=made-up --entrypoint sh postgres:16@sha256:8c56a5f8982cf54400049fdfa1887ac6c3894f9a3c2e1c96646a69a7b9751084 -c "$with_tls" sh
start new 5432 -e POSTGRES_PASSWORD=made-up --entrypoint sh postgres:18@sha256:6ffe8a1f493d046f17c6ba72238347d9b9c63bf90d1dd385ecee394942eaf8bc -c "$with_tls" sh
for name in plain old new; do ready $name 'init process complete'; done
says "BAD open" "PostgreSQL 16 as it comes" postgres "$(at plain 5432)"
says "BAD P-256" "PostgreSQL 16 with a certificate" postgres "$(at old 5432)"
says "BAD X25519" "PostgreSQL 18 with a certificate" postgres "$(at new 5432)"
# The line that a BAD shows. It must be true, so take it from the answer itself.
line=$(sh "$peek" server "postgres://$(at new 5432)" | sed -n "s/^ *ssl_groups = '\(.*\)'$/\1/p")
docker exec -u postgres "$box-new" psql -qAt -c "alter system set ssl_groups = '$line'" -c "select pg_reload_conf()" >/dev/null || failed=1; sleep 2
says "GOOD X25519MLKEM768" "PostgreSQL 18 with the line that peek.sh shows" postgres "$(at new 5432)"
clean

start old 3306 -e MYSQL_ROOT_PASSWORD=made-up mysql:8.4@sha256:40cbe63f35f4ebcf8261d4bf3eceabce8a7d0043fef38b36315206a0c91a60ea
start plain 3306 -e MYSQL_ROOT_PASSWORD=made-up mysql:8.4@sha256:40cbe63f35f4ebcf8261d4bf3eceabce8a7d0043fef38b36315206a0c91a60ea --tls-version=
start new 3306 -e MYSQL_ROOT_PASSWORD=made-up mysql:26.7@sha256:625f74ddf93652d9d0f8d4ea7d741b9189554a5e96d27bb770abd0902d89c6e3
start maria 3306 -e MARIADB_ROOT_PASSWORD=made-up mariadb:11.8@sha256:2b25eed044d8a905fc485627cd479a424b44561ae5f5a39b63cc3e89edbb20d8
for name in old plain new maria; do ready $name 'port: 3306'; done
says "BAD P-256" "MySQL 8.4 as it comes" mysql "$(at old 3306)"
says "BAD open" "MySQL 8.4 with TLS off" mysql "$(at plain 3306)"
says "GOOD X25519MLKEM768" "MySQL 26.7 as it comes" mysql "$(at new 3306)"
says "BAD X25519" "MariaDB 11.8 as it comes, with OpenSSL 3.0" mysql "$(at maria 3306)"
clean

start mail 25 -p 127.0.0.1::143 alpine:3@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e sleep 600
box() { docker exec "$box-mail" sh -c "$1"; }
box 'apk add -q postfix dovecot openssl >/dev/null 2>&1
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /etc/lab.key -out /etc/lab.crt -days 2 -subj /CN=mail.test 2>/dev/null
  postconf -e smtpd_tls_security_level=may smtpd_tls_cert_file=/etc/lab.crt smtpd_tls_key_file=/etc/lab.key inet_interfaces=all inet_protocols=ipv4 \
    maillog_file=/var/log/maillog myhostname=mail.test && newaliases; postfix start' >/dev/null 2>&1
# shellcheck disable=SC2016
dovecot='v=$(dovecot --version | cut -d" " -f1); printf "%s\n" "dovecot_config_version = $v" "dovecot_storage_version = $v" "protocols = imap" "ssl = $1" \
  "ssl_server_cert_file = /etc/lab.crt" "ssl_server_key_file = /etc/lab.key" "log_path = /tmp/log" "mail_driver = maildir" "mail_path = /tmp/m" \
  "passdb static {" "  password = made-up" "}" >/tmp/d.conf
  dovecot -c /tmp/d.conf stop 2>/dev/null; sleep 1; dovecot -c /tmp/d.conf; sleep 2'
docker exec "$box-mail" sh -c "$dovecot" sh yes
says "GOOD X25519MLKEM768" "Postfix as it comes, with a certificate" smtp "$(at mail 25)"
says "GOOD X25519MLKEM768" "Dovecot as it comes, with a certificate" imap "$(at mail 143)"
box 'postconf -e tls_eecdh_auto_curves=X25519 tls_ffdhe_auto_groups= && postfix stop; postfix start' >/dev/null 2>&1; sleep 2
says "BAD X25519" "Postfix with an old list" smtp "$(at mail 25)"
box 'postconf -e smtpd_tls_security_level=none && postfix reload' >/dev/null 2>&1; docker exec "$box-mail" sh -c "$dovecot" sh no; sleep 1
says "BAD open" "Postfix with TLS off" smtp "$(at mail 25)"
says "BAD open" "Dovecot with TLS off" imap "$(at mail 143)"
exit $failed
