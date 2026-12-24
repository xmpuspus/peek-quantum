#!/bin/sh
# peek-quantum: can somebody record this connection now,
# and open it later with a quantum computer?
#
#   sh peek.sh                   the tools on this computer
#   sh peek.sh server HOST...    one or more servers
#   sh peek.sh run COMMAND...    the first connection of a command
#   sh peek.sh all COMMAND...    a whole command, to its end
#   sh peek.sh image IMAGE [COMMAND...]
#                                a container image
#   sh peek.sh fix DOCKERFILE    try newer images, show the change
#   sh peek.sh ssh HOST          your SSH settings
#   sh peek.sh list FILE         one check on each line
#   sh peek.sh csv FILE          the same, for a spreadsheet
#
# It says GOOD (exit 0), BAD (exit 1), or STOP when it could
# not tell (exit 2). For a slow program, set PEEK_WAIT=60.
# It needs sh, awk, od, and Perl or nc.
# Version 0.3.1, MIT License
# https://github.com/xmpuspus/peek-quantum

# How it works: the first message of a connection is readable, and it lists the locks that a program offers.
# The first answer is readable too, and it shows which lock the server picks. We read those two and hang up.
# With "all", the command does its real work, and we read the first two messages of each connection.

[ -z "${ZSH_VERSION:-}" ] || emulate sh   # zsh has its own rules, so ask it to act like sh

fixes=https://github.com/xmpuspus/peek-quantum#fixes
tools="ssh git curl wget openssl python3 node java ruby php go cargo gh docker kubectl aws"
later="Somebody can record it now, and a quantum computer
can open it later."

paint() { if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then printf '\033[1;%sm%s\033[0m' "$1" "$2"; else printf %s "$2"; fi; }
word() { case $1 in GOOD) paint 32 GOOD;; BAD) paint 31 BAD;; *) paint 35 STOP;; esac; }
tell() { word "$1"; shift; { printf ': %s\n' "$1"; shift; for line; do printf '%s\n' "$line" | sed 's/^/  /'; done; } | tr -cd '\012\040-\176'; }   # without control codes
s() { [ "$1" != 1 ] || echo s; }   # 1 server uses, 2 servers use
# We work in the locale C. The command of the user gets its own one back. Perl does that itself, because it would warn about an odd one.
own_locale() { if [ "$PEEK_LOCALE" = none ]; then unset LC_ALL; else LC_ALL=$PEEK_LOCALE; fi; unset PEEK_LOCALE; }
# shellcheck disable=SC2016
own_locale='my $own = delete $ENV{PEEK_LOCALE}; if ($own eq "none") { delete $ENV{LC_ALL} } else { $ENV{LC_ALL} = $own }'
# Text from a file of somebody else, without the codes that control a terminal.
plain() { awk '{ gsub(/[\001-\010\013-\037\177]|\302[\200-\237]/, ""); print }'; }
first_line() { awk 'NR == 1 { print substr($0, 1, 200) }'; }
good() { tell GOOD "$@"; exit 0; }
bad() { tell BAD "$@"; exit 1; }
cannot() { tell STOP "$@"; exit 2; }

# ---- Reading the two messages ----

hex() { od -An -v -tx1 "$@" | tr -d ' \n'; }

# Every lock has a public number. The new ones all contain ML-KEM.
lock_name() {
  case $1 in
    11ec) echo X25519MLKEM768;; 11eb) echo SecP256r1MLKEM768;; 11ed) echo SecP384r1MLKEM1024;;
    11e9) echo SecP256r1MLKEM512;; 11ea) echo MLKEM512X25519;; 11ee) echo curveSM2MLKEM768;; 11ef) echo MLKEM1024X448;; 11f0) echo SecP384r1MLKEM768;;
    6399) echo "X25519Kyber768Draft00, an old draft";; 639a) echo "SecP256r1Kyber768Draft00, an old draft";;
    0200) echo MLKEM512;; 0201) echo MLKEM768;; 0202) echo MLKEM1024;;
    001d) echo X25519;; 001e) echo X448;; 0017) echo P-256;; 0018) echo P-384;; 0019) echo P-521;;
    010[0-4]) echo "finite-field Diffie-Hellman";; tls1.2) echo "that of TLS 1.2";; *) echo "number 0x$1";;
  esac
}
lock_age() { case $1 in 11e[9a-f]|11f0|020[012]) echo new;; 6399|639a) echo draft;; 001[789de]|010[0-4]|tls1.2) echo old;; *) echo unknown;; esac; }
# A list with one new lock is new.
list_age() {
  ages=" $(for lock in $1; do lock_age "$lock"; done | tr '\n' ' ')"
  case $ages in *" new "*) echo new;; *" old "*) echo old;; *) echo unknown;; esac
}

# Print the locks in the first message of a program (01) or of a server (02).
# Other results: "tls1.2" for a message that is not TLS 1.3, because the new locks need that version.
# "none", "refused", "unfinished", or "other" for something that is not TLS.
# With "size", print how many bytes the first message has.
locks_in() { # 01|02|size FILE
  hex "$2" | awk -v want="$1" '
  function num(bytes,  v) { while (bytes-- > 0) { v = v * 256 + byte[substr(m, p, 2)]; p += 2 } return v + 0 }
  function finish(answer) { print answer; finished = 1; exit }
  BEGIN { for (i = 0; i < 256; i++) byte[sprintf("%02x", i)] = i
    long["11ec"] = 1120; long["11eb"] = 1153; long["11ed"] = 1665; long["0200"] = 768; long["0201"] = 1088; long["0202"] = 1568 }
  { got = $0 }
  END {
    if (finished) exit
    if (got ~ /^15/ && length(got) < 14) finish("unfinished")
    while (got ~ /^1503..000201/) got = substr(got, 15)                      # a warning. The real answer comes after it
    if (got ~ /^1503/) finish("refused")
    # TLS can cut one message into several records. Put them together.
    while (1) {
      if (length(got) < 10) finish(got == "" || got ~ /^16/ ? "unfinished" : "other")
      if (substr(got, 1, 4) != "1603") finish("other")
      m = got; p = 7; n = 2 * num(2)
      if (length(got) < 10 + n) finish("unfinished")
      message = message substr(got, 11, n); got = substr(got, 11 + n); m = message; p = 3; size += 5 + n / 2
      if (length(m) >= 8 && length(m) >= (end = 8 + 2 * num(3))) break
    }
    if (want != "02" && length(m) > end) finish("other")                      # something came right after it. We do not pass that on
    if (want == "size") finish(size)
    if (substr(m, 1, 2) != want) finish("other")
    # A server without a key in its answer says "send me one for this lock". Such an answer has these fixed bytes in place of random ones.
    again = (substr(m, 13, 64) == "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
    p = 9 + 2 * (2 + 32); n = num(1); p += 2 * n                             # version, random bytes, session
    if (want == "01") { n = num(2); p += 2 * n; n = num(1); p += 2 * n }     # the ciphers that a program offers
    else { if (n > 32 || substr(m, 9, 4) !~ /^030[0-3]$/ || substr(m, p + 4, 2) != "00") finish("other"); p += 2 * (2 + 1) }   # the cipher that a server picked
    if (p > end + 1) finish("other")
    if (p < end) { n = num(2); if (p + 2 * n != end + 1) finish("other") }
    while (p < end) {
      type = substr(m, p, 4); p += 4; n = 2 * num(2)
      if (p + n > end + 1) finish("other")
      if (want == "01" && type == "000a") { list = ""; for (i = p + 4; i < p + n; i += 4) list = list substr(m, i, 4) " " }
      if (want == "02" && seen[type]++) finish("other")
      if (want == "02" && type == "0033") { list = substr(m, p, 4); start = p; p += 4; size = num(2); p = start
        if (again ? n != 4 : n != 8 + 2 * size || !size || (list in long && size != long[list])) finish("other") }
      if (want == "01" && type == "002b") for (i = p + 2; i + 3 < p + n; i += 4) if (substr(m, i, 4) == "0304") tls13 = 1
      if (want == "02" && type == "002b" && n == 4 && substr(m, p, 4) == "0304") tls13 = 1
      p += n
    }
    if (want == "02" && tls13 && substr(m, 9, 4) != "0303") finish("other")
    print (!tls13 ? "tls1.2" : list != "" ? list : "none")
  }'
}

# Print the key exchange list that an SSH server sends in its first message.
# shellcheck disable=SC2329
ssh_list_in() { # FILE
  hex "$1" | awk '
  function num(bytes,  v) { while (bytes-- > 0) { v = v * 256 + byte[substr($0, p, 2)]; p += 2 } return v + 0 }
  BEGIN { for (i = 0; i < 256; i++) { byte[sprintf("%02x", i)] = i; text[sprintf("%02x", i)] = "?" }
    for (i = 33; i < 127; i++) if (i != 92) text[sprintf("%02x", i)] = sprintf("%c", i) }      # only plain letters and signs
  { seen = 1
    for (p = 1; p < length($0); p += 2) {                                    # skip the lines before the first packet
      if (start && substr($0, p, 2) != "0a") continue
      if (!start) { start = 1; ssh = (substr($0, p, 8) == "5353482d"); continue }
      start = 0; if (ssh) break }
    p += 2; if (!ssh || length($0) < p + 9) { print "unfinished"; exit }
    end = p + 8 + 2 * num(4); if (length($0) < end - 1) { print "unfinished"; exit }
    p += 2; if (num(1) != 20) { print "other"; exit }
    p += 32; n = num(4); if (p + 2 * n > end) { print "other"; exit }
    for (; n > 0; n--) { out = out text[substr($0, p, 2)]; p += 2 }
    print out }
  END { if (!seen) print "unfinished" }'
}

# ---- Talking ----

folder() { d=$tmp/$(hex -N8 /dev/urandom); mkdir "$d" || cannot "there is no temporary folder"; }

# Run a command. Write its process number to NAME.pid, and make NAME.end when it is over.
# If we are cleaning up already, do not start it.
# shellcheck disable=SC2016
keep() { sh -c 'echo $$ >"$0.pid" && [ ! -e "${0%/*/*}/over" ] && exec "$@"' "$@"; echo $? >"$1.end"; }
# The same for a part of this script in the background. It can wait for a pipe that nobody opens, and then the cleanup must end it.
# shellcheck disable=SC2016
helper() { sh -c 'echo $PPID' >"$1.pid"; [ ! -e "$tmp/over" ]; }
quit() { [ -e "$1.end" ] || [ ! -s "$1.pid" ] || kill "$(cat "$1.pid")"; } 2>/dev/null
# The same for the command of the user. It can start more programs, so give all of them one group and stop the group.
keep_group() {
  # shellcheck disable=SC2016
  if [ "$has_perl" ]; then
    name=$1; shift; set -- "$name" perl -e "$own_locale"'; setpgrp; exec { $ARGV[0] } @ARGV or print STDERR "$ARGV[0]: $!\n"; exit 127' "$@"
  elif command -v setsid >/dev/null 2>&1; then name=$1; shift; set -- "$name" setsid "$@"; fi
  keep "$@"
}
quit_group() { # NAME SIGNAL
  [ -s "$1.pid" ] || return 0
  kill "-$2" "-$(cat "$1.pid")" || [ -e "$1.end" ] || kill "-$2" "$(cat "$1.pid")"
} 2>/dev/null
# End the command at once. A polite signal would let a shell script go on with its next step.
end_group() { # NAME
  if [ -s "${1%/*}/box" ]; then $box rm -f "$(cat "${1%/*}/box")"; fi
  if [ "$gentle" ]; then
    quit_group "$1" TERM; i=0; while [ ! -e "$1.end" ] && [ $i -lt 30 ]; do sleep 0.1; i=$((i + 1)); done
  fi
  quit_group "$1" KILL
  if [ -s "${1%/*}/box" ]; then $box rm -f "$(cat "${1%/*}/box")"; fi
} >/dev/null 2>&1

# Open a connection, or wait for one on this computer. Pass its bytes to and from standard output and input.
# Perl comes with macOS, Debian and Ubuntu. Small systems such as Alpine have nc.
# shellcheck disable=SC2016
wire='
  my ($script, $limit, $how, $host, $port, $mark, $family) = @ARGV; my $line; $SIG{PIPE} = "IGNORE"; alarm $limit;
  $SIG{INT} = sub { kill TERM => $script; exit };   # the sh of macOS misses a Control-C now and then
  if ($how eq "listen") {
    my $door = IO::Socket::IP->new(LocalHost => "127.0.0.1", LocalPort => 0, Listen => 1) or exit 1;
    open my $file, ">", "$host.new"; print $file $door->sockport; close $file; rename "$host.new", $host;
    $line = $door->accept;
  } else {
    # Perl skips IPv6 when the computer has only ::1. If the address itself is IPv6, do not skip it.
    my @to = (PeerHost => $host, PeerPort => $port, $host =~ /:/ ? (GetAddrInfoFlags => 0) : ());
    # Most programs try IPv6 first, and they do not wait long for it.
    $line = IO::Socket::IP->new(@to, Family => AF_INET6, Timeout => 1) if $family ne "inet";
    $line ||= IO::Socket::IP->new(@to, Family => AF_INET, Timeout => 4) if $family ne "inet6";
    $line or exit 1;
    open my $file, ">", $mark; close $file;
  }
  my $both = IO::Select->new($line, *STDIN);
  while (my @ready = $both->can_read) {
    for my $from (@ready) {
      if (!sysread $from, my $bytes, 65536) { exit if $from == $line; $both->remove($from); next }
      else { syswrite $from == $line ? *STDOUT : $line, $bytes }
    }
  }'
connect() { # NAME HOST PORT. It makes the file NAME.up when the server is there
  if [ "$has_perl" ]; then keep "$1" perl -MSocket -MIO::Socket::IP -MIO::Select -e "$wire" $$ $((wait * 3 + 10)) connect "$2" "$3" "$1.up" "$family"
  else keep "$1" nc -w 5 "$2" "$3"; fi
}
await() { # NAME FILE_FOR_THE_PORT
  if [ "$has_perl" ]; then keep "$1" perl -MSocket -MIO::Socket::IP -MIO::Select -e "$wire" $$ $((wait * 3 + 10)) listen "$2"; return; fi
  # Take a number that no other tool has. The file makes it ours.
  tries=0 ours=
  while [ $tries -lt 20 ]; do
    tries=$((tries + 1)) port=$((20000 + $(od -An -tu2 -N2 /dev/urandom) % 12000))
    if (set -C; : >"$tmp/port-$port") 2>/dev/null; then ours=yes; break; fi
  done
  [ "$ours" ] || return 1
  { sleep 0.3; [ -e "$1.end" ] || echo "$port" >"$2"; } &
  # There are several versions of nc. Two of them want -p before the port.
  case $(nc -h 2>&1) in *BusyBox*|*"[v1."*) keep "$1" nc -l -s 127.0.0.1 -p "$port";; *) keep "$1" nc -l 127.0.0.1 "$port";; esac
}

# Send standard input to a server. Read until READER understands the answer, or print "unreachable".
talk() ( # HOST PORT READER...
  ulimit -f 128   # a first answer is small, so nobody can fill the disk
  folder; cat >"$d/message"; mkfifo "$d/in"; host=$1 port=$2; shift 2
  { helper "$d/caller" && connect "$d/line" "$host" "$port" <"$d/in" >"$d/answer"; : >"$d/caller.end"; } 2>/dev/null &
  exec 3>"$d/in"; cat "$d/message" >&3 2>/dev/null
  i=0
  while [ $i -lt "${wait}0" ]; do
    if [ -e "$d/line.end" ]; then i=${wait}0; fi
    heard=$("$@" "$d/answer"); [ "$heard" = unfinished ] || break
    sleep 0.1; i=$((i + 1))
  done
  if [ ! -s "$d/answer" ]; then
    if [ "$has_perl" ]; then [ -e "$d/line.up" ] || heard=unreachable; else [ ! -e "$d/line.end" ] || heard=unreachable; fi
  fi
  quit "$d/line"; printf '%s\n' "$heard"
)

# Send a TLS message to the IPv6 and to the IPv4 address of a server. They can have different locks, and a program can use
# either one. So print the worse answer. If the two differ, say which address it was, for example "001d IPv4".
ask() ( # HOST PORT, and the message on standard input
  folder; cat >"$d/first"
  [ "$has_perl" ] || { talk "$1" "$2" locks_in 02 <"$d/first"; exit; }
  six=unreachable four=unreachable
  case $1 in *[!0-9.]*) family=inet6; six=$(talk "$1" "$2" locks_in 02 <"$d/first");; esac   # not for 10.0.0.1
  case $1 in *:*) ;; *) family=inet; four=$(talk "$1" "$2" locks_in 02 <"$d/first");; esac   # not for ::1
  case $six:$four in "$four:$six"|unreachable:*) echo "$four"; exit;; *:unreachable) echo "$six"; exit;; esac
  case $(lock_age "$six"):$(lock_age "$four") in new:new) echo "$six";; new:*|*:old) echo "$four IPv4";; *) echo "$six IPv6";; esac
)
split() { over=''; case $answer in *' '*) over=" over ${answer#* }" answer=${answer%% *};; esac; }

# Write our own first message. It offers only new locks, or the common ones of both kinds.
size() { printf "%0$1x" $((${#2} / 2)); }
greeting() { # HOST full|new|both. "full" also has a key for the new lock, as most programs send it. Only its size is real
  case $1 in
    *:*) n='';;
    *[!0-9.]*) n=$(printf %s "$1" | hex); n=00$(size 4 "$n")$n; n=$(size 4 "$n")$n; n=0000$(size 4 "$n")$n;;
    *) n='';;   # a plain address such as 10.0.0.1 has no name to send
  esac
  share=003300020000; [ "$2" != full ] || share=003304c604c411ec04c0$(printf %02304d 0)$(hex -N64 /dev/urandom)
  if [ "$2" != both ]; then ciphers=130113021303 list=11ec11eb11ed020102000202 versions=0304
  else ciphers=130113021303c02bc02fc02cc030cca9cca8009c002f list=11ec001d001700180019001e versions=03040303; fi
  list=$(size 4 "$list")$list versions=$(size 2 "$versions")$versions
  n=${n}000a$(size 4 "$list")${list}000b00020100
  signatures=040308040401050308050501080606010603080708080904090509060203; signatures=$(size 4 "$signatures")$signatures
  n=${n}000d$(size 4 "$signatures")$signatures
  n=${n}002b$(size 4 "$versions")${versions}${share}ff01000100
  n=0303$(hex -N32 /dev/urandom)20$(hex -N32 /dev/urandom)$(size 4 "$ciphers")${ciphers}0100$(size 4 "$n")$n
  n=01$(size 6 "$n")$n
  n=160301$(size 4 "$n")$n
  # shellcheck disable=SC2059
  printf "$(awk -v h="$n" 'BEGIN { for (i = 0; i < 256; i++) o[sprintf("%02x", i)] = sprintf("\\%03o", i)
    for (i = 1; i < length(h); i += 2) printf "%s", o[substr(h, i, 2)] }')"
}
answer_to() { # HOST PORT full|new|both. The result is in "answer" and "over"
  answer=$(greeting "$1" "$3" | ask "$1" "$2"); split
  case $3:$answer in *:11e[!bcd]|*:11f0|both:11e[!c]|both:020*) answer=other;; esac   # we did not offer these
}

# Listen on this computer for one program. As a proxy, first read which server it wants, and say yes.
listen() { # proxy|direct
  folder; mkfifo "$d/in" "$d/out"; : >"$d/hello"; : >"$d/wants"; cr=$(printf '\r')
  { helper "$d/door" && await "$d/line" "$d/port" <"$d/in" >"$d/out"; : >"$d/door.end"; } 2>/dev/null &
  {
    helper "$d/reader" || exit
    ulimit -f 128
    exec 3>"$d/in" <"$d/out"
    if [ "$1" = proxy ]; then
      IFS= read -r line; printf '%s\n' "${line%"$cr"}" >"$d/wants"
      while IFS= read -r line && [ -n "${line%"$cr"}" ]; do :; done
      case $(cat "$d/wants") in CONNECT*) printf 'HTTP/1.0 200 OK\r\n\r\n' >&3;; esac
    fi
    keep "$d/cat" cat >"$d/hello"; : >"$d/reader.end"
  } 2>/dev/null &
  i=0; while [ ! -s "$d/port" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
  port=$(cat "$d/port" 2>/dev/null) || cannot "I cannot listen on this computer."
}

# Run a program, and keep its first message. We never answer it, so the program gets no further.
catch() { # COMMAND...
  # In "docker run", put our settings in place of a mark. As arguments, they win over the settings of the image and of docker.
  n=$#
  while [ "$n" -gt 0 ]; do
    word=$1; shift; n=$((n - 1))
    case $box:$word in
      ?*:@settings@)
        echo "peek-$$-${d##*/}" >"$d/box"; set -- "$@" --name "peek-$$-${d##*/}" -e NO_PROXY= -e no_proxy=
        for name in HTTPS_PROXY https_proxy HTTP_PROXY http_proxy ALL_PROXY all_proxy; do set -- "$@" -e "$name=$proxy"; done
        [ -z "$proxy" ] || set -- "$@" -e NODE_USE_ENV_PROXY=1 -e "JAVA_TOOL_OPTIONS=$java";;
      *) set -- "$@" "$word";;
    esac
  done
  { [ "$has_perl" ] || own_locale; keep_group "$d/program" "$@"; } >/dev/null 2>"$d/log" </dev/null &
  i=0 over=0 caught=
  while [ $i -lt "${wait}0" ]; do
    offered=$(locks_in 01 "$d/hello"); [ "$offered" = unfinished ] || break
    case $(cat "$d/wants") in ''|CONNECT*) ;; *) break;; esac
    [ ! -e "$d/program.end" ] || over=$((over + 1)); [ $over -lt 4 ] || break
    sleep 0.1; i=$((i + 1))
  done
  # Stop the program first and close the line after that. While the line is open, the program waits for an answer.
  [ -e "$d/program.end" ] || caught=yes
  end_group "$d/program"; quit "$d/line"; quit "$d/cat"
}

# ---- The five checks ----

# Split https://example.com:8443/page into a host and a port.
address() { # ADDRESS DEFAULT_PORT
  host=${1#*://}; host=${host%%/*}; host=${host##*@} port=$2
  case $host in \[*[!0-9A-Fa-f:.]*\]*) ;; \[*\]|\[*\]:[0-9]*)   # an IPv6 address, such as [::1]:443
    port=${host##*\]}; port=${port#:}; port=${port:-$2} host=${host#\[}; host=${host%%\]*}
    case $port in *[!0-9]*) ;; *) return;; esac;;
  esac
  case $host in *:*) port=${host##*:} host=${host%:*};; esac
  case $host:$port in :*|*[!A-Za-z0-9.:_-]*|*:|*:*[!0-9]*|-*) cannot "\"${1##*@}\" is not a server address";; esac
}

check_server() {
  case $1 in [Hh][Tt][Tt][Pp]://*) cannot "that is a plain HTTP address, and plain HTTP does not have a lock." "To check HTTPS, leave out http://";; esac
  address "$1" 443
  # If the long message fails, try a short one. If only that one works, try the long one again, because a server can fail once.
  at=$host; case $host:$port in *:443) ;; *:*:*) at="[$host]:$port";; *) at=$host:$port;; esac
  for kind in full new full; do
    answer_to "$host" "$port" $kind
    [ "$answer" != unreachable ] || cannot "I cannot connect to $host on port $port." "Is the address right, and is the server up?"
    case $kind:$(lock_age "$answer") in
      full:new) good "$at accepts the new lock, $(lock_name "$answer")." "This is about recordings. It does not say that $host is safe from hackers.";;
      new:new) ;;
      new:*) break;;
    esac
  done
  [ "$kind" = new ] || cannot "$at has the new lock, but it does not answer a long first message." \
    "Most programs send a long one, so they can fail here." "A device in front of the server may drop it."
  # A refusal can have other reasons. Offer old locks too before we blame the new one.
  answer_to "$host" "$port" both
  case $(lock_age "$answer") in
    old) bad "$at accepts only an old lock$over, $(lock_name "$answer")." "$later" "Only its owner can change that." "If it is yours: $fixes";;
  esac
  cannot "$at did not answer like a TLS server." "This check is for HTTPS and for other servers that start with TLS."
}

check_servers() { # HOST...
  [ $# -gt 1 ] || check_server "$1"
  for one; do case $one in ''|*[!!-~]*) cannot "\"$one\" is not a server address";; esac; done
  printf 'server %s\n' "$@" >"$tmp/list"; [ $(($(wc -l 2>/dev/null <"$tmp/list") + 0)) = $# ] || cannot "I cannot write to $tmp. Is the disk full?"
  check_many "$tmp/list" servers
}

# Check each line of a file, and print one line for each. A line is "server HOST", "image NAME" or "ssh HOST".
# With "until 2027-06-30" at its end, a known BAD can pass until that day.
check_list() { # FILE
  [ -f "$1" ] && [ -r "$1" ] || cannot "I cannot read the file $1."
  tr -d '\r' <"$1" | grep -v '^[[:space:]]*\(#.*\)\{0,1\}$' >"$tmp/list" || cannot "there is no line in $1 that I can check."
  [ -z "$csv" ] || echo checked_at,check,target,answer,lock,accepted_until,detail >&3 || lost=yes
  echo "Checked on $(date -u '+%Y-%m-%d at %H:%M UTC'):"; echo
  check_many "$tmp/list" checks
}
check_many() { # FILE WHAT
  n=0 many=8; ! grep -q '^[[:space:]]*image' "$1" || many=3   # containers are heavy
  while read -r kind name until; do
    n=$((n + 1)); (one_check "$kind" "$name" "$until") </dev/null >"$tmp/$n.answer" 2>/dev/null &
    [ $((n % many)) -gt 0 ] || wait
  done <"$1"
  wait
  all=$n n=0 old=0 unknown=0 accepted=0 today=$(date -u +%Y%m%d)
  while read -r kind name until; do
    passes='' lock=''; n=$((n + 1)); line=$(grep '^\(GOOD\|BAD\|STOP\): ' "$tmp/$n.answer" | sed -n '$p'); answer=${line%%:*} line=${line#*: }
    # For an image, say which tools we checked. They are not the app itself.
    case $kind:$answer in image:GOOD|image:BAD) line="$name: $([ "$answer" = BAD ] && echo old || echo new) lock in$(awk -v w="$answer" '$1 == w { printf " %s", $2 }' "$tmp/$n.answer")";; esac
    case $answer in
      GOOD) lock=$(lock_in "$line");;
      BAD) lock=$(lock_in "$line") missing=''; ! grep -q '^  STOP ' "$tmp/$n.answer" || missing=yes line="$line (I could not check all of its tools)"
        if [ -z "$until" ] || [ "$(echo "${until#until }" | tr -d -)" -lt "$today" ]; then
          old=$((old + 1)); [ -z "$until" ] || line="$line (you accepted it $until)"
        elif [ "$missing" ]; then unknown=$((unknown + 1))
        else accepted=$((accepted + 1)) passes=${until#until } line="$line (accepted $until)"; fi;;
      *) unknown=$((unknown + 1)) answer=STOP;;
    esac
    printf '  '; word "$answer"; [ "$answer" != BAD ] || printf ' '; printf '  %s\n' "$line"
    [ -z "$csv" ] || row "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$kind" "$name" "$answer" "$lock" "$passes" "$line" >&3 || lost=yes
  done <"$1"
  echo
  [ -z "$lost" ] || cannot "I could not write the whole table."
  if [ $unknown = 0 ]; then set -- "$2"; else set -- "$2" "I could not check $unknown of them."; fi
  what=$1; shift
  [ $old = 0 ] || bad "$old of $all $what use$(s $old) an old lock." "$@" "$later" "Fixes: $fixes"
  [ $unknown = 0 ] || cannot "I could not check $unknown of $all $what."
  [ $accepted = 0 ] || good "you accepted $accepted BAD, and I did not find another one in the list."
  good "all $all $what use the new lock."
}
# One row of the table. A spreadsheet runs a cell that starts with one of these signs, and a name can come from somebody else.
row() { comma=; for field; do printf '%s"%s"' "$comma" "$(printf %s "$field" | tr -d '\000-\037\177' | sed "s/^[=+@-]/'&/; s/\"/\"\"/g")"; comma=,; done; echo; }
# The name of the lock is behind the last comma of our sentence, for example "github.com accepts only an old lock, X25519."
lock_in() { case $1 in *"TLS 1.2."*) echo TLS 1.2;; *) printf '%s\n' "$1" | sed -n 's/.* lock[^,]*, \([^,()]*\)\.$/\1/p';; esac; }
one_check() { # CHECK NAME [until DATE]
  case $3 in ''|"until "20[0-9][0-9]-0[1-9]-[0-3][0-9]|"until "20[0-9][0-9]-1[0-2]-[0-3][0-9]) ;; *) cannot "\"$1 $2 $3\" has an end that I do not know. Write: until 2027-06-30";; esac
  case $3 in *-00|*-3[2-9]|*-02-3[01]|*-0[469]-31|*-11-31) cannot "\"$3\" is not a day.";;
    *-02-29) day=${3#until }; [ $((${day%%-*} % 4)) = 0 ] || cannot "\"$3\" is not a day.";; esac
  case $1:$2 in server:?*) check_server "$2";; image:[!-]*) check_image "$2";; ssh:[!-]*) check_ssh "$2";; esac
  cannot "\"$1 $2\" is not a check that I know."
}

check_ssh() { # HOST, or options of ssh and HOST
  # An address of git, such as git@github.com:you/project.git, has a path at the end. ssh does not want it.
  n=$#
  while [ "$n" -gt 0 ]; do
    word=$1; shift; n=$((n - 1))
    case $word in -*|*://*|*[=[]*|*@*:*:*) ;; *@*:*) word=${word%%:*};; esac
    set -- "$@" "$word"
  done
  settings=$(ssh -G "$@" 2>"$tmp/why") || cannot "ssh does not understand: ssh $*" "$(first_line <"$tmp/why")"
  setting() { printf '%s\n' "$settings" | awk -v name="$1" '$1 == name && !seen { sub(/^[^ ]* /, ""); print; seen = 1 }'; }
  host=$(setting hostname) port=$(setting port) family=$(setting addressfamily)
  case $has_perl:$family in :inet*) cannot "your SSH settings use only one kind of address, and I need Perl to follow that.";; esac
  case "$(setting proxyjump) $(setting proxycommand)" in ' '|'none '|' none'|'none none') ;; *) cannot "your settings reach $host through another computer, and I cannot follow that.";; esac
  case $(setting gssapikeyexchange) in yes) cannot "your SSH settings use Kerberos, and that can pick another lock.";; esac
  theirs=$(printf 'SSH-2.0-peek\r\n' | talk "$host" "$port" ssh_list_in)
  [ "$theirs" != unreachable ] || cannot "I cannot connect to $host on port $port."
  case $theirs in unfinished|other|'') cannot "$host did not answer like an SSH server.";; esac
  picked=$(first_match "$(setting kexalgorithms)" "$theirs")
  case $picked in
    *mlkem*|*sntrup*) good "ssh and $host use a new lock, $picked.";;
    '') cannot "ssh and $host have no lock in common.";;
  esac
  case $theirs in *mlkem*|*sntrup*) ;; *) bad "ssh and $host use an old lock, $picked." "$host has only old locks." "$later" "Fixes: $fixes";; esac
  # Find a line that this ssh understands and that gives a new lock. An ssh that does not know a name in it stops working.
  fix="put this line at the top of ~/.ssh/config."
  case $* in *[Kk]ex[Aa]lgorithms*) fix="use this in place of your own option.";; -F*|*" -F"*) fix="put this line at the top of your file for -F.";; esac
  for line in ^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com ^sntrup761x25519-sha512@openssh.com; do
    settings=$(ssh -o "KexAlgorithms=$line" -G "$@" 2>/dev/null) || continue
    case $(first_match "$(setting kexalgorithms)" "$theirs") in *mlkem*|*sntrup*) ;; *) continue;; esac
    bad "ssh and $host use an old lock, $picked." "$host has a new lock, so the fix is on your side." "$later" \
      "Fix: $fix I tried it here." "  KexAlgorithms $line"
  done
  bad "ssh and $host use an old lock, $picked." "$host has a new lock, so the fix is on your side." "$later" "Fixes: $fixes"
}
# SSH uses the first entry of your list that the server has too.
first_match() { printf '%s\n%s\n' "$2" "$1" | awk 'NR == 1 { n = split($0, a, ","); for (i = 1; i <= n; i++) has[a[i]] = 1 }
  NR == 2 { n = split($0, a, ","); for (i = 1; i <= n; i++) if (a[i] in has) { print a[i]; exit } }'; }

# Is the word PEEK in here, and not only a part of another word?
has_mark() { case $1 in PEEK|PEEK[!A-Za-z0-9_]*|*[!A-Za-z0-9_]PEEK|*[!A-Za-z0-9_]PEEK[!A-Za-z0-9_]*) return 0;; esac; return 1; }

# Write our address in place of each such word. The dot at the end keeps the last line break.
put_address() { printf '%s.' "$1" | awk -v address="$here:$port" '{
  for (done = ""; i = index($0, "PEEK"); $0 = substr($0, i + 4)) {
    done = done substr($0, 1, i - 1); alone = done !~ /[A-Za-z0-9_]$/ && substr($0, i + 4, 1) !~ /[A-Za-z0-9_]/
    done = done (alone ? address : "PEEK") }
  printf "%s%s", (NR > 1 ? "\n" : ""), done $0 }'; }

# Run "COMMAND..." after "PREFIX...", catch its first message, show that to the real server, and read the answer.
check_command() { # LABEL ADDRESS_OF_THIS_COMPUTER COMMAND...
  label=$1 here=$2; shift 2
  mode=proxy ssh_to=
  for word; do
    ! has_mark "$word" || mode=direct
    case $word in
      ssh://*) to=${word#ssh://}; to=${to%%/*}; who=${to%"${to##*@}"} to=${to##*@} number=
        case $to in *]) ;; *:*) number="-p ${to##*:} " to=${to%:*};; esac; case $who in *:*) who=${who%%:*}@;; esac
        ssh_to=$number$who$(printf %s "$to" | tr -d '[]');;
      *[!A-Za-z0-9._@-]*@*:*) ;; *@*:*) ssh_to=${word%%:*};; esac
  done
  listen $mode
  n=$#
  while [ "$n" -gt 0 ]; do   # write our address in place of the word PEEK
    word=$1; shift; n=$((n - 1))
    ! has_mark "$word" || word=$(put_address "$word") word=${word%.}
    set -- "$@" "$word"
  done
  proxy=; [ "$mode" = direct ] || proxy=http://$here:$port
  java="-Dhttps.proxyHost=$here -Dhttps.proxyPort=$port -Dhttp.proxyHost=$here -Dhttp.proxyPort=$port"
  own_proxy=
  if [ "$image" ]; then
    # Only the container gets these settings, in "catch". The docker command itself must keep its own.
    settings=$($box image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$image" 2>/dev/null)
    ! printf '%s\n' "$settings" | grep '^\(HTTPS_PROXY\|https_proxy\|ALL_PROXY\|all_proxy\)=.' >/dev/null || own_proxy=yes
    ! grep -q '"httpsProxy"' "${DOCKER_CONFIG:-${HOME:-}/.docker}/config.json" 2>/dev/null || own_proxy=yes
    java="$(printf '%s\n' "$settings" | sed -n 's/^JAVA_TOOL_OPTIONS=//p') $java"
  else
    own_proxy=${HTTPS_PROXY:-${https_proxy:-${ALL_PROXY:-${all_proxy:-}}}}
    unset ALL_PROXY all_proxy
    for name in HTTPS_PROXY https_proxy HTTP_PROXY http_proxy; do if [ "$proxy" ]; then export "$name=$proxy"; else unset $name; fi; done
    [ -z "$proxy" ] || export NODE_USE_ENV_PROXY=1 JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:-} $java"
  fi
  catch "$@"
  wants=$(cat "$d/wants")
  if [ "$mode" = proxy ]; then
    case $wants in
      CONNECT\ *) wants=${wants#* }; address "${wants%% *}" 443;;
      *\ http://*) wants=${wants#* }; address "${wants%% *}" 80; bad "$label talks to $host without any lock." "It uses plain HTTP, so anybody on the way can read it today.";;
      *) nothing "$label";;
    esac
  fi
  case $offered in
    unfinished) nothing "$label";;
    other) case $(hex -N4 "$d/hello") in
        47455420|504f5354|48454144|50555420) bad "$label talks without any lock." "It uses plain HTTP, so anybody on the way can read it today.";; esac
      cannot "$label sent something that is not TLS.";;
  esac
  ours=$(list_age "$offered")
  [ "$ours" != unknown ] || cannot "$label offers only locks that I do not know."
  if [ "$mode" = direct ]; then
    [ "$ours" != new ] || good "$label offers the new lock." "A real connection uses it only if the server accepts it too."
    bad "$label offers only old locks." "$later" "Fixes: $fixes"
  fi
  if [ "$own_proxy" ]; then answer=proxy
  else answer=$(head -c "$(locks_in size "$d/hello")" "$d/hello" | ask "$host" "$port"); split; fi
  # A server can pick only what the program offers.
  case " $offered tls1.2 refused unreachable proxy " in *" $answer "*) ;; *) answer=other;; esac
  case $(lock_age "$answer") in
    new) good "$label and $host use the new lock, $(lock_name "$answer")." "This was its first connection.$([ "$image" ] || echo ' For a whole command: sh peek.sh all')";;
    draft) cannot "$label and $host use $(lock_name "$answer") of the new lock." "Many servers do not accept it any more, so update $label.";;
    old) what="$label and $host use an old lock$over, $(lock_name "$answer").";;
    *)
      case $answer in
        unreachable) problem="I cannot connect to $host";;
        proxy) problem="your settings have a proxy (HTTPS_PROXY), and I cannot follow it";;
        refused) problem="$host refuses the connection";;
        *) problem="$host did not answer like a TLS server";;
      esac
      [ "$ours" != new ] || cannot "$label offers the new lock, but $problem."
      if [ "$answer" = refused ]; then
        answer_to "$host" "$port" new
        [ "$(lock_age "$answer")" != new ] || bad "$label offers only old locks." "$host accepts only the new one." "$later" "Fixes: $fixes"
      fi
      bad "$label offers only old locks." "$problem, so I did not check that side." "$later" "Fixes: $fixes";;
  esac
  # Which side has to change?
  answer_to "$host" "$port" new
  case $answer in refused) theirs=old;; *) theirs=$(lock_age "$answer");; esac
  case $ours:$theirs in
    new:new) who="Both sides have the new one, but their settings put an old one first.";;
    new:old) who="$label offers the new one. $host does not accept it.";;
    old:new) who="$host accepts the new one. $label does not offer it.";;
    old:old) who="$label does not offer the new one, and $host does not accept it.";;
    new:*) who="$label offers the new one. I could not find out if $host accepts it.";;
    *) who="$label does not offer the new one. I could not find out if $host accepts it.";;
  esac
  bad "$what" "$who" "$later" "Fixes: $fixes"
}
nothing() {
  code=$(cat "$d/program.end" 2>/dev/null)
  [ -z "$caught" ] || code=0   # we stopped it
  [ -z "$ssh_to" ] || cannot "$1 uses SSH here, and that has its own check:" "sh peek.sh ssh $ssh_to"
  case $code in
    ''|0) ;;
    125|126|127) cannot "I cannot run this command." "$(first_line <"$d/log")";;
    *) cannot "$1 ended with code $code before it connected." "$(grep . "$d/log" | tail -n 1 | first_line)";;
  esac
  cannot "$1 did not connect through me." "It may ignore proxy settings, use SSH, or need no connection." \
    "Write PEEK in place of the server's address, for example: sh peek.sh run myapp --url https://PEEK/"
}

# Make one well-known tool say hello to this computer. The answer is one word.
check_tool() ( # TOOL ADDRESS_OF_THIS_COMPUTER PREFIX...
  tool=$1 here=$2; shift 2
  if [ "$tool" = ssh ]; then
    # This one only prints its settings. It does not connect, so it does not need ours.
    n=$#; while [ "$n" -gt 0 ]; do word=$1; shift; n=$((n - 1)); [ "$word" = @settings@ ] || set -- "$@" "$word"; done
    list=$("$@" ssh -G example.com 2>/dev/null) || list=
    list=$(printf '%s\n' "$list" | awk '$1 == "kexalgorithms" { print $2 }')
    case ${list%%,*} in *mlkem*|*sntrup*) echo GOOD;; '') echo STOP;; *) case $list in *mlkem*|*sntrup*) echo "BAD has the new lock, but puts an old one first";; *) echo BAD;; esac;; esac
    exit
  fi
  # A tool can have a proxy in its own settings too. It must come to us and not go there, so four tools get a switch below.
  # wget starts twice if it must: BusyBox does not know --no-proxy, and it does not read a settings file.
  [ $# -gt 0 ] || { unset HTTPS_PROXY https_proxy HTTP_PROXY http_proxy ALL_PROXY all_proxy; for name in NO_PROXY no_proxy; do export "$name=$here"; done; }
  listen direct; to=$here:$port
  cd "$d" || exit   # some tools load files from the folder where they run
  case $tool in
    git) set -- "$@" git -c http.proxy= ls-remote "https://$to/x";;
    curl) set -- "$@" curl -sk --noproxy "$here" -m 5 "https://$to/";;
    wget) set -- "$@" sh -c 'wget --no-proxy "$@" || wget "$@"' sh -q -T 5 -O /dev/null "https://$to/";;
    openssl) set -- "$@" openssl s_client -connect "$to";;
    python3) set -- "$@" python3 -c "import urllib.request as r; r.urlopen('https://$to/', timeout=5)";;
    node) set -- "$@" node -e "require('https').get('https://$to/').on('error', () => {})";;
    java) set -- "$@" keytool -printcert -sslserver "$to";;
    ruby) set -- "$@" ruby -rnet/http -e "Net::HTTP.get(URI('https://$to/'))";;
    php) set -- "$@" php -r "file_get_contents('https://$to/');";;
    go) set -- "$@" env "GOPROXY=https://$to" GOFLAGS=-mod=mod go list -m example.com/x@latest;;
    cargo) set -- "$@" cargo search --index "sparse+https://$to/" x;;
    gh) set -- "$@" env GH_TOKEN=not-a-token gh api "https://$to/";;
    docker) set -- "$@" docker manifest inspect "$to/x:1";;
    kubectl) set -- "$@" kubectl --kubeconfig=/dev/null "--server=https://$to" --token=not-a-token version;;
    aws) set -- "$@" aws --endpoint-url "https://$to" --region us-east-1 --no-sign-request sts get-caller-identity;;
  esac
  catch "$@"
  case $offered in unfinished|other) echo STOP;; *) case $(list_age "$offered") in new) echo GOOD;; old) echo BAD;; *) echo STOP;; esac;; esac
)

# Check many tools at the same time, and print one line for each.
check_tools() { # WHAT ADDRESS_OF_THIS_COMPUTER LIST PREFIX...
  what=$1 here=$2 list=$3; shift 3
  folder; answers=$d   # several images can run at the same time
  for tool in $list; do check_tool "$tool" "$here" "$@" >"$answers/$tool.answer" & done
  wait
  all=0 old=0 unknown=0
  for tool in $list; do
    read -r answer note <"$answers/$tool.answer" || answer=STOP
    case $answer in BAD) old=$((old + 1)) all=$((all + 1));; GOOD) all=$((all + 1));; *) unknown=$((unknown + 1)) answer=STOP note="could not tell";; esac
    if [ $# -eq 0 ]; then
      place=$(command -v "$tool" | tr -cd '\040-\176'); case $place in "${HOME:-/}"/*) place="~${place#"$HOME"}";; esac
      note="$place${note:+, $note}"
    fi
    printf '  '; word "$answer"; [ "$answer" != BAD ] || printf ' '; printf '  %s\n' "$(printf '%-9s %s' "$tool" "$note" | sed 's/ *$//')"
  done
  echo
  [ $all -gt 0 ] || cannot "I could not check any tool $what." "Give me a command, for example: sh peek.sh run curl https://example.com"
  if [ $unknown = 0 ]; then set --; else set -- "I could not check $unknown more."; fi
  how="Fixes: $fixes"; [ -z "$image" ] || how="To try a newer image: sh peek.sh fix $image"
  [ $old = 0 ] || bad "$old of $all tools $what use$(s $old) an old lock." "$@" "$later" "$how"
  [ $unknown = 0 ] || cannot "$all tools $what offer the new lock, but I could not check $unknown more."
  good "$all of $all tools $what offer the new lock."
}

check_computer() {
  list=
  for tool in $tools; do
    place=$(command -v "$tool") || continue
    # A new Mac has empty copies of these tools. They open a window that asks you to install them.
    case $(uname):$place in
      Darwin:/usr/bin/git|Darwin:/usr/bin/python3) xcode-select -p >/dev/null 2>&1 || continue;;
      Darwin:/usr/bin/java) /usr/libexec/java_home >/dev/null 2>&1 || continue;;
    esac
    list="$list $tool"
  done
  echo "The tools on this computer:"; echo
  check_tools "on this computer" 127.0.0.1 "$list"
}

check_image() {
  image=$1; shift
  box=docker; command -v docker >/dev/null 2>&1 || box=podman
  command -v $box >/dev/null 2>&1 || cannot "this computer has no docker and no podman."
  # A container on another computer cannot reach us.
  case ${DOCKER_HOST:-$($box context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null)} in
    *://localhost*|*://127.*) ;;
    tcp://*|ssh://*|http*://*) cannot "Docker runs the containers on another computer, and they cannot reach me there." \
      "Run this script inside the image: https://github.com/xmpuspus/peek-quantum/blob/main/docs/ci.md";;
  esac
  # On Linux, the container can use our network. On a Mac, it runs in a small Linux machine and needs another address.
  case $(uname):$($box info 2>/dev/null) in
    *"Docker Desktop"*|Darwin:*) here=host.docker.internal net=bridge;;
    *) here=127.0.0.1 net=host;;
  esac
  if [ "$platform" ] || ! $box image inspect "$image" >/dev/null 2>&1; then
    why=$($box pull -q ${platform:+"--platform=$platform"} "$image" 2>&1) || {
      case $why in *denied*|*nauthorized*) ;; *": not found"*|*"manifest unknown"*) cannot "there is no image $image.";; esac
      cannot "I cannot get the image $image." "$(printf '%s\n' "$why" | first_line)"; }
  fi
  if [ $# -gt 0 ]; then
    check_command "$image" "$here" $box run --rm --init --network $net @settings@ --entrypoint '' "$image" "$@"
  fi
  # shellcheck disable=SC2016
  found=$($box run --rm ${platform:+"--platform=$platform"} --network none -e HTTPS_PROXY= -e https_proxy= -e HTTP_PROXY= -e http_proxy= --entrypoint sh "$image" -c 'for t in $0; do command -v "$t" >/dev/null 2>&1 && echo "$t"; done; :' "$tools" 2>/dev/null) ||
    cannot "$image has no shell, so I cannot look for tools in it." "Give me a command that it can run: sh peek.sh image $image COMMAND..."
  found=" $(printf %s "$found" | tr '\n' ' ') " list=
  for tool in $tools; do case $found in *" $tool "*) list="$list $tool";; esac; done
  [ -n "$list" ] || cannot "$image has none of the tools that I know." "Give me a command that connects: sh peek.sh image $image COMMAND..."
  echo "The tools in $image:"
  echo "(not your app. For that, add its command at the end)"; echo
  check_tools "in $image" "$here" "$list" $box run --rm --init ${platform:+"--platform=$platform"} --network $net @settings@ --entrypoint '' "$image"
}

# ---- A whole command ----

# A proxy that lets everything through. For each connection it keeps the address, the program and the first messages.
# It has no key, so it cannot open a connection. Each direction has its own process, so a slow side blocks nobody.
# shellcheck disable=SC2016
relay='
  my ($dir, $script) = @ARGV; my $n = 0; my $port; my %family; my $group = getpgrp; setpgrp; $SIG{CHLD} = "IGNORE"; $SIG{PIPE} = "IGNORE";
  $ENV{PATH} .= ":/bin:/usr/bin:/usr/sbin";                                  # lsof of a Mac is in the last one, and cron leaves that out
  sub note { open my $file, ">>", "$dir/$_[0]" or exit 1; binmode $file; print $file $_[1]; close $file }
  sub text { open my $file, "<", $_[0] or return ""; local $/; <$file> }
  # Find each program that the command started, also one that left its group or its parent. We remember the ones that we saw.
  # On Linux, each of them has the address of this proxy in its settings (environ).
  # On a Mac, a program without its parent still has the group of this script. "others" had that group before we started.
  # When the command is over, also look at the settings there, two times. That is slow, and macOS hides the ones of its own programs.
  # For each program: its number, its parent, its group, its user, its state and its name.
  sub all { -r "/proc/self/stat" ? map { text("$_/stat") =~ /^(\d+) \((.*)\) (\S) (\d+) (\d+)/s ? [$1, $4, $5, (stat $_)[4], $3, $2] : () } glob "/proc/[0-9]*"
    : map { [split] } split /\n/, `ps -axo pid=,ppid=,pgid=,uid=,state=,ucomm=` }
  # Does the system hide the connections of this program from us? It does that if the program runs as another user, for example with
  # sudo. In a container, even root cannot see them. The programs with these names do not connect to a server.
  # On Linux, one of our own programs looks like that too, for a tiny moment while it starts. So look again until it is clear.
  # After a refusal, it is open only if we can read one of its files. In each other case we count it as hidden: it has another
  # user by now, as with sudo, or it is gone. A program that ended has an empty folder, and root can open that one.
  sub look { opendir my $list, "/proc/$_[0]/fd" or return $! == 13 ? "refused" : ""; my ($one) = grep /\d/, readdir $list;
    return "" if !defined $one; defined readlink("/proc/$_[0]/fd/$one") ? "open" : $! == 13 ? "refused" : "" }
  sub hidden { my ($pid, $uid, $state, $name) = @_; return 0 if $state =~ /^Z/ || $name =~ /^(ps|top|crontab|ssh-agent|gpg-agent)$/;
    return $> && $uid != $> if !-r "/proc/self/stat";
    return 0 if look($pid) ne "refused";
    for my $more (1 .. 120) {
      my $owner = (stat "/proc/$pid")[4]; return 1 if $uid != $> || !defined $owner || $owner != $>;
      select undef, undef, undef, 0.001 if $more > 100;
      return 0 if look($pid) eq "open" }
    1 }
  my $looks = 0; my %others = map { $_->[0] => 1 } grep { $_->[2] == $group } all();
  sub grow {
    my @all = all(); my %here = map { $_->[0] => $_->[2] } @all; my $command = text("$dir/command"); $family{$command} = 1 if $command;
    for (@all) { my ($pid, $parent, $its) = @$_; next if $family{$pid};
      $family{$pid} = 1 if -r "/proc/self/environ" ? text("/proc/$pid/environ") =~ /=http:\/\/127\.0\.0\.1:$port\0/
        : $its == $group && !$others{$pid} && ($here{$parent} || 0) != $group }
    if ($command && !$here{$command} && !-r "/proc/self/environ" && $looks++ < 2) {
      for (`ps -axwwE -o pid=,command=`) { $family{$1} = 1 if /^ *(\d+) .*=http:\/\/127\.0\.0\.1:$port(?: |$)/ && $here{$1} } }
    delete @family{grep !$here{$_}, keys %family};
    for (my $old = -1; $old != keys %family;) { $old = keys %family; for (@all) { $family{$_->[0]} = 1 if $family{$_->[1]} && $_->[2] != getpgrp } }
    for (@all) { note("blind", "") if $family{$_->[0]} && hidden(@$_[0, 3, 4, 5]) } }
  # List open connections of this computer: the program, its number, its own port, and the address of the other side.
  sub lines {
    my @found;
    if (!-r "/proc/net/tcp") {
      for (split /^(?=p\d)/m, `lsof -nP @_ -Fcn 2>/dev/null`) {
        my ($pid, $c) = /^p(\d+)\nc(.*)$/m or next; push @found, [$c, $pid, $1, $2] while /^n\S*:(\d+)->(\S+)$/mg }
      return @found }
    my %owner; for (glob "/proc/[0-9]*/fd/*") { my $to = readlink or next; $owner{$1} = (split "/")[2] if $to =~ /^socket:.(\d+)/ }
    for (split /\n/, join "", map text($_), glob "/proc/net/{tcp,tcp6,udp,udp6}") {
      my @w = split; my $pid = $owner{$w[9] || 0} or next; next if $w[2] =~ /^0*:/;
      my ($c) = text("/proc/$pid/stat") =~ /\((.*)\) /s or next; my ($a, $p) = split ":", $w[2];
      $a = $a =~ /^(?:0{16}FFFF0000)?(.{8})$/ ? join ".", reverse unpack "C4", pack "H8", $1 : "[" . join(":", unpack "(H4)*", pack "V4", map hex, $a =~ /.{8}/g) . "]";
      push @found, [$c, $pid, hex((split ":", $w[1])[1]), "$a:" . hex $p] }
    @found }
  my $door = IO::Socket::IP->new(LocalHost => "127.0.0.1", LocalPort => 0, Listen => 128) or exit 1;
  $port = $door->sockport; note("port.new", $port); rename "$dir/port.new", "$dir/port";
  my $watch = fork;
  if (!$watch) {                                                             # look all the time for programs that go around us
    my %seen; my ($turn, $slow, $last) = (0, 0, time); close $door;
    # The script ended early. Then the command and its programs must end too.
    my $end = sub { grow(); my @left = keys %family; kill TERM => @left; sleep 1; kill KILL => @left, -getpgrp };
    $SIG{TERM} = $end;
    while (1) {
      grow(); $end->() if !-d $dir || !kill 0, $script;
      # Tell the script how often we looked, how many programs still run, and the longest time between two looks.
      my $now = time; $slow = $now - $last if $now - $last > $slow; $last = $now;
      unlink "$dir/turn.new"; note("turn.new", ++$turn . " " . keys(%family) . " $slow\n"); rename "$dir/turn.new", "$dir/turn";
      for (!%family ? () : lines("-a", "-i", "-p", join ",", keys %family)) { my ($c, $pid, $from, $to) = @$_;
        next if !$family{$pid} || $seen{"$c $to"}++ || $to =~ /^(127\.|\[::1\]|\[(0000:){7}0001\]|.*:53$)/;
        note("around", "STOP\t$c\t$to\twent around me\n") }
      select undef, undef, undef, 0.05 } }
  $SIG{TERM} = sub { kill TERM => $watch; exit };
  while (1) {
    my $in = $door->accept or next; $n++; my $pid = fork; next if $pid or !defined $pid; close $door; $SIG{TERM} = "DEFAULT";
    my ($head, $id) = ("", sprintf "%05d", $n);
    while ($head !~ /\r\n\r\n/) { length $head < 65536 && sysread $in, $head, 1, length $head or exit }
    my ($how, $to) = split / /, $head; my $tunnel = $how eq "CONNECT";
    my ($host, $port) = $to =~ m{^(?:http://)?(?:[^/@]*@)?\[?([\w.-]+|[0-9A-Fa-f:.]+(?=\]))\]?(?::(\d+))?(?:/|$)} or exit;
    $port ||= $tunnel ? 443 : 80; note("$id.to", "$host $port $how\n");
    # Which program is it? Look before we answer, because a fast one is gone after that.
    for (lines("-iTCP:" . $in->peerport)) { note("$id.who", "$_->[0]\n") if $_->[2] == $in->peerport && $_->[3] eq "127.0.0.1:" . $in->sockport }
    my $out = IO::Socket::IP->new(PeerHost => $host, PeerPort => $port, Timeout => 10);
    if (!$out) { note("$id.down", ""); syswrite $in, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"; exit }
    if ($tunnel) { syswrite $in, "HTTP/1.1 200 OK\r\n\r\n" }
    else { $head =~ s{^(\S+) http://[^/ ]*/?}{$1 /}; $head =~ s{\r\n(?:Connection|Proxy-[\w-]+):[^\r]*}{}gi;
      $head =~ s{\r\n}{\r\nConnection: close\r\n}; syswrite $out, $head }
    # In plain HTTP, pass on only the body that belongs to this request. The next request can be for another server.
    my $body = $head =~ /\r\nContent-Length:[ \t]*(\d+)/i ? $1 : 0;
    my $chunked = $head =~ /\r\nTransfer-Encoding:/i; my ($rest, $part) = (0, "");   # chunked: a size, that many bytes, and so on, until size 0
    my $leave = sub { kill KILL => getppid; exit };
    my $back = fork; my ($from, $dest, $name) = $back ? ($out, $in, "answer") : ($in, $out, "hello"); my $kept = 0;
    my $first = 1;
    while (sysread $from, my $bytes, 65536) {
      $first = 0 if $back && !$tunnel && $first && ($bytes =~ s{^((?:HTTP/1\.\d 1(?:.+\r\n)+\r\n)*HTTP/1\.\d [2-5].*\r\n)}{$1Connection: close\r\n} || $bytes !~ m{^HTTP/1\.\d 1});
      if (!$tunnel && !$back && $chunked) {
        ($part, $bytes) = ($part . $bytes, "");
        while (length $part) {
          if ($rest > 0) { my $take = substr $part, 0, $rest, ""; $rest -= length $take; $bytes .= $take; next }
          last if $rest == -2 && $part =~ /^\r?\n?$/; $leave->() if $rest == -2;
          $part =~ s/^([^\n]*\n)// or length $part < 9999 ? last : $leave->(); my $row = $1; $bytes .= $row;
          if ($rest < 0) { $rest = -2 if $row =~ /^\r?\n$/ }                        # after size 0 come more lines, and then an empty one
          else { $row =~ /^([0-9A-Fa-f]{1,15})\s*(?:;.*)?\r?\n$/ or $leave->(); $rest = hex($1) ? hex($1) + 2 : -1 } }
      } elsif (!$tunnel && !$back) { $body -= length $bytes;
        if ($body < 0 && substr($bytes, $body) =~ /^\r?\n$/) { substr($bytes, $body) = ""; $body = 0 }   # old programs send one more line break
        $leave->() if $body < 0 }
      # Keep only the first messages of TLS, and never plain text.
      if ($tunnel && $kept < 70000 && ($back || !-e "$dir/$id.answer")) {
        $bytes =~ /^[\x15\x16]/ || $kept or note("$id.$name", "?"), $kept = 70000;
        if ($kept < 70000) { note("$id.$name", substr $bytes, 0, 70000 - $kept); $kept += length $bytes } }
      my $sent = 0; while ($sent < length $bytes) { $sent += (syswrite $dest, $bytes, length($bytes) - $sent, $sent) || last }
    }
    shutdown $dest, 1; exit
  }'

check_all() { # COMMAND...
  [ "$has_perl" ] || cannot "I need Perl to follow a whole command."
  for setting in HTTPS_PROXY https_proxy HTTP_PROXY http_proxy ALL_PROXY all_proxy; do
    eval "[ -z \"\${$setting:-}\" ]" || cannot "your settings have a proxy ($setting), and I cannot follow it."
  done
  [ -r /proc/net/tcp ] || [ -x /usr/sbin/lsof ] || command -v lsof >/dev/null 2>&1 || cannot "I need lsof to follow a whole command on this system."
  [ -r /proc/net/tcp ] || PATH=$PATH:/usr/sbin perl -MIO::Socket::INET -e 'my $s = IO::Socket::INET->new(Listen => 1, LocalAddr => "127.0.0.1") or exit 1;
    exit(`lsof -nP -a -p $$ -iTCP -Fn 2>/dev/null` !~ /:@{[$s->sockport]}$/m)' || cannot "lsof does not work here, so I could miss connections."
  name=${1##*/}; case $name in env|sh|bash) name="Your command";; esac
  folder
  keep "$d/line" perl -MSocket -MIO::Socket::IP -e "$relay" "$d" $$ 2>/dev/null &
  i=0; while [ ! -s "$d/port" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
  port=$(cat "$d/port" 2>/dev/null) || cannot "I cannot listen on this computer."
  # Wait for the command in the background, so that a signal to this script counts at once. A Control-C is for the command,
  # and we still show the table. The third one in a row ends this script too.
  tries=0 last=0 stopped=''; exec 3<&0
  # shellcheck disable=SC2329
  control_c() { now=$(date +%s); [ $((now - last)) -lt 3 ] || tries=0; last=$now tries=$((tries + 1)) stopped=yes; [ "$tries" -lt 3 ] || exit 2; }
  trap control_c INT
  (
    for setting in HTTPS_PROXY https_proxy HTTP_PROXY http_proxy; do export "$setting=http://127.0.0.1:$port"; done
    export NO_PROXY=localhost,127.0.0.1,::1 no_proxy=localhost,127.0.0.1,::1 NODE_USE_ENV_PROXY=1
    export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:-} -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=$port -Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort=$port"
    # In the background, a command does not hear Control-C. Switch that on again.
    exec perl -e "$own_locale"'; open my $file, ">", shift; print $file $$; close $file; $SIG{INT} = "DEFAULT";
      exec { $ARGV[0] } @ARGV or print STDERR "$ARGV[0]: $!\n"; exit 127' "$d/command" "$@"
  ) <&3 3<&- & command=$!
  while :; do code=0; wait $command || code=$?; kill -0 $command 2>/dev/null || break; done
  # A Control-C can end the "wait" at the same moment as the command. Then ask for the exit code again.
  if [ "$code" = 130 ]; then again=0; wait $command 2>/dev/null || again=$?; [ "$again" = 127 ] || code=$again; fi
  # Look at least two more times. If a program of the command still runs in the background, give it some time to end.
  i=0 first='' running=0 slow=0 stopped=''; [ "$code" != 130 ] || stopped=yes
  while [ $i -lt "${wait}0" ] && [ -z "$stopped" ]; do
    read -r turn running slow 2>/dev/null <"$d/turn" || turn=0
    [ "$first" ] || first=$turn; [ "$turn" -lt $((first + 2)) ] || [ "$running" != 0 ] || break
    sleep 0.1; i=$((i + 1))
  done
  quit_group "$d/line" KILL

  # One line for each connection: the word, the program, the server and its lock. Then count the same lines.
  : >>"$d/around"; for to in "$d/around" "$d"/*.to; do
    [ "$to" != "$d/around" ] || { cat "$to"; continue; }
    [ -e "$to" ] || break
    id=${to%.to} who=; read -r host port how <"$to"; [ ! -s "$id.who" ] || who=$(awk 'NR == 1 { print $1 }' "$id.who")
    if [ "$how" != CONNECT ] && [ ! -e "$id.down" ]; then answer=BAD lock="no lock, plain HTTP"; [ "$port" = 80 ] || host=$host:$port
    elif [ -e "$id.down" ] || [ ! -s "$id.hello" ] || [ ! -s "$id.answer" ]; then answer=STOP lock="did not connect"
    else
      lock=$(locks_in 02 "$id.answer") offered=$(locks_in 01 "$id.hello")
      case " $offered tls1.2 " in *" $lock "*) ;; *) lock=other;; esac   # a server can pick only what is offered
      case $(lock_age "$lock") in new) answer=GOOD;; old) answer=BAD;; *) answer=STOP;; esac
      case $lock in other) lock="could not tell";; *) lock=$(lock_name "$lock");; esac
      # The server picked an old lock. If the program offered a new one, the server must change.
      if [ $answer = BAD ]; then
        side="server side"
        if [ "$(list_age "$offered")" != new ]; then
          # The program must change. Look one time if the server must change too.
          known=$d/server.$host.$port
          [ -e "$known" ] || (answer_to "$host" "$port" new; if [ "$answer" = refused ]; then echo old; else lock_age "$answer"; fi) >"$known"
          side="program side at least"; case $(cat "$known") in new) side="program side";; old) side="both sides";; esac
        fi
        lock="$lock, $side"
      fi
      [ "$port" = 443 ] || host=$host:$port
    fi
    printf '%s\t%s\t%s\t%s\n' "$answer" "${who:--}" "$host" "$lock"
  done | tr -cd '\011\012\040-\176' | sort | uniq -c | sort -k2,2 -k1,1nr >"$d/table"
  count() { awk -v word="$1" 'word == "" || $2 == word { n += $1 } END { print n + 0 }' "$d/table"; }
  all=$(count '') old=$(count BAD) unknown=$(count STOP)
  [ "$all" -gt 0 ] || cannot "$name did not make a connection that I can see."
  printf '\n%s made %s connection%s:\n\n' "$name" "$all" "$([ "$all" = 1 ] || echo s)"
  while read -r times answer rest; do
    printf '  '; word "$answer"; [ "$answer" != BAD ] || printf ' '
    printf '%s\n' "$rest" | awk -F '\t' -v n="$times" '{ printf "  %-15s %-28s %s%s\n", $1, $2, $3, (n > 1 ? ", " n " times" : "") }'
  done <"$d/table"
  echo
  [ "$old" = 0 ] || bad "$old of $all connections use$(s "$old") an old lock or none." "$later" "Fixes: $fixes"
  [ -z "$stopped" ] || cannot "you stopped the command, so I may not have seen everything."
  [ "$code" = 0 ] || cannot "$name ended with code $code, so I may not have seen everything."
  # On a computer that is too busy, we look too late or not at all. Do not use an old count then.
  [ "$turn" -ge $((first + 2)) ] && [ "$slow" -lt 6 ] || cannot "this computer is too busy, so I may not have seen everything." "Try it again later."
  [ "$running" = 0 ] || cannot "$name ended, but a program that it started still runs, so I may not have seen everything."
  [ ! -e "$d/blind" ] || cannot "$name started a program that hides its connections from me." "A program does that if it runs as another user, for example with sudo."
  [ "$unknown" = 0 ] || cannot "I could not check $unknown of $all connections."
  good "every connection that I saw uses the new lock." "I can miss a program that ignores the proxy, and a service such as Docker."
}

# ---- A fix that we tried ----

# Print each image that a Dockerfile starts from, the same name as it is written there, and its --platform. The names differ if
# there is a variable, because we put in the value of its ARG line. Leave out the stages of the file itself.
# A step can hold scripts or files (<<END). As Docker does, read the step word by word: "<<" counts only at the start of a word.
# The list "ends" has the last line of each one. With <<-END it starts with "-", and then tabs in front of the last line are fine.
# shellcheck disable=SC2016
scripts='function scripts(s,  i, c, q, w, sign, all) {
    if (toupper(s) !~ /^[ \t]*(ONBUILD[ \t]+)?(RUN|COPY|ADD)[ \t]/) return ""
    for (i = 1; i <= length(s) + 1; i++) { c = substr(s, i, 1)
      if (q == "" && c ~ /^[ \t]?$/) {
        if (sub(/^[0-9]*<</, "", w)) { sign = sub(/^-/, "", w) ? "-" : "="; sub(/^[ \t]+/, "", w)
          gsub(/["\047\\]/, "", w); if (w ~ /^[^<]+$/) all = all sign w "\n" }
        w = ""; continue }
      w = w c
      if (c == "\\" && q != "\047") w = w substr(s, ++i, 1)
      else if (q != "") { if (c == q) q = "" }
      else if (c ~ /["\047]/) q = c
      else if (c substr(s, i + 1, 1) == "<<") { w = w "<"; i++; while (substr(s, i + 1, 1) ~ /^[ \t]$/) w = w substr(s, ++i, 1) } }   # as in lex.go of BuildKit
    return all }
  function known(platform) { return platform !~ /[$]/ ? platform : platform ~ /^[$][{]?(BUILD|TARGET)PLATFORM[}]?$/ ? "" : "unknown" }
  function goes_on(line) { return line ~ /(^|[^\\])\\[ \t]*$/ }   # two backslashes at the end are only text
  function inside(line) {
    if (ends == "") return 0
    if (ends ~ /^-/) sub(/^\t+/, "", line)
    if (index(ends, substr(ends, 1, 1) line "\n") == 1) ends = substr(ends, length(line) + 3)
    return 1 }'
# It fails for a file that we could read in a wrong way. A step goes on after a "\" at the end of a line, but a file can choose
# another sign for this. It can also set the platform that Docker sets.
images_in() { # DOCKERFILE
  awk "$scripts"'
  function show(name, written) { gsub(/[^!-~]|\\/, "?", name); gsub(/[^!-~]|\\/, "?", written)
    platform = known(platform); if (platform == "" || platform ~ /[^A-Za-z0-9\/._-]/) platform = "-"
    if (!seen[name " " written " " platform]++) print name, written, platform }
  { line = $0; sub(/\r$/, "", line); if (NR == 1) sub(/^\357\273\277/, "", line) }
  inside(line) { next }
  { if (tolower(line) ~ /^[ \t]*#[ \t]*escape[ \t]*=[ \t]*`/) odd = 1
    if (line ~ /^[ \t]*(#.*)?$/) next
    line = held line; held = ""; if (goes_on(line)) { sub(/\\[ \t]*$/, "", line); held = line; next }
    n = split(line, w, /[ \t]+/); i = (w[1] == "") + 1; key = toupper(w[i]) }
  { ends = scripts(line) }
  key == "ARG" && !from { for (i++; i <= n; i++) if ((at = index(w[i], "="))) { if (w[i] ~ /^(BUILD|TARGET)PLATFORM=/) odd = 1; v = substr(w[i], at + 1); gsub(/["\047]/, "", v); value[substr(w[i], 1, at - 1)] = v } }
  { platform = "" }
  key == "FROM" { from = 1; for (i++; w[i] ~ /^--/; i++) if (w[i] ~ /^--platform=/) platform = substr(w[i], 12)
    name = w[i]
    if (w[i + 1] != "" && toupper(w[i + 1]) != "AS") next                    # a line of Python, such as: from redis import Redis
    for (round = 0; round < 20 && match(name, /\$([{][A-Za-z0-9_]+(:-[^}]*)?[}]|[A-Za-z0-9_]+)/); round++) {
      v = d = substr(name, RSTART + 1, RLENGTH - 1); gsub(/[{}]/, "", v)
      if ((at = index(v, ":-"))) { d = substr(v, at + 2); v = substr(v, 1, at - 1) } else d = "\001" d   # we do not know the value
      name = substr(name, 1, RSTART - 1) (v in value && (value[v] != "" || !at) ? value[v] : d) substr(name, RSTART + RLENGTH) }
    gsub(/\001/, "$", name)
    if (name != "scratch" && !(tolower(name) in stage)) show(name, w[i])
    if (toupper(w[i + 1]) == "AS") stage[tolower(w[i + 2])] = 1; next }
  # COPY --from and RUN --mount can take files from an image too.
  { for (i++; w[i] ~ /^--/; i++) if ((key == "COPY" && w[i] ~ /^--from=/) || (key == "RUN" && w[i] ~ /^--mount=(.*,)?from=/)) {
      name = w[i]; sub(/^--(mount=(.*,)?)?from=/, "", name); sub(/,.*/, "", name)
      if (name !~ /^[0-9]*$|[$]/ && !(tolower(name) in stage)) show(name, name) } }
  END { if (ends != "") { name = "<<" substr(ends, 2, index(ends, "\n") - 2); show(name, name) }
    exit odd || held != "" }' "$1"
}
# The smallest change comes first: a newer Debian under the same language. If that image does not exist, leave out the last
# part of the version, such as the 2 in 3.2.2. After that comes a newer version of the language.
newer() { # 1|2|3 reads the name of an image. A changed name must lose its checksum (@sha256), because that is for the old image.
  read -r whole; last=${whole##*/}   # leave the registry and the folders alone
  printf '%s' "${whole%"$last"}"; printf '%s\n' "$last" |
  if [ "$1" = 1 ]; then sed -E 's/alpine:?3\.[0-9.]+([^@]*).*/ALPINE\1/; s/^ALPINE/alpine:3/; s/ALPINE/alpine/; s/:([^@]*)(buster|bullseye|bookworm)([^@]*).*/:\1trixie\3/; s/debian:1[012](\.[0-9]+)?([^@]*).*/debian:13\2/; s/ubuntu:(1[0-9]|2[0-4])\.(04|10).*/ubuntu:26.04/'
  elif [ "$1" = 2 ]; then sed -E 's/:([0-9]+\.[0-9]+)\.[0-9]+([^@]*).*/:\1\2/'
  else sed -E 's/node:(1[0-9]|2[01])(\.[0-9]+)*([^@]*).*/node:24\3/; s/(eclipse-temurin|amazoncorretto):(8|11|17|21)([^0-9@][^@]*)?(@.*)?$/\1:25\3/; s/golang:1\.(1?[0-9]|2[0-3])(\.[0-9]+)?([^0-9@][^@]*)?(@.*)?$/golang:1\3/'; fi
}
# The tools with an old lock. A tool that we could not check has a "?" behind its name.
old_tools_in() { rm -f "$tmp/seen"; (check_image "$1") >"$tmp/seen"; cat "$tmp/seen" 2>/dev/null | awk '/^(GOOD|BAD|STOP): / { ended = 1 }
  $1 == "BAD" { print $2 } $1 == "STOP" { print $2 "?" } /^STOP:/ { print; exit } END { if (!ended) print "STOP: the check did not end. Is the disk full?" }' | tr '\n' ' '; }
all_tools() { [ ! -e "$tmp/seen" ] || awk '$1 ~ /^(GOOD|BAD|STOP)$/ { printf "%s ", $2 }' "$tmp/seen"; }
tools_in() { # "ssh go?" becomes " ssh, and I could not check go"
  known='' others=''; for tool in $1; do case $tool in *"?") others="$others ${tool%"?"}";; *) known="$known $tool";; esac; done
  printf '%s%s' "$known" "${others:+, and I could not check$others}"
}
# Is each tool of NEW also in OLD, and are there fewer?
fewer() { # NEW OLD
  for tool in $1; do tool=${tool%"?"}; case " $2 " in *" $tool "*|*" ${tool}[?] "*) ;; *) return 1;; esac; done
  # shellcheck disable=SC2086
  (set -f; set -- $1 "|" $2; n=0; while [ "$1" != "|" ]; do n=$((n + 1)); shift; done; [ $n -lt $(($# - 1)) ])
}

check_fix() { # DOCKERFILE|IMAGE
  if [ -f "$1" ]; then images_in "$1"; else echo "$1 $1"; fi >"$tmp/images" ||
    cannot "I cannot read $1." "It has an \"# escape\" line, it sets TARGETPLATFORM itself, or its last line ends with a \"\\\"."
  [ -s "$tmp/images" ] || cannot "I found no FROM line in $1."
  [ ! -f "$1" ] || cp "$1" "$tmp/new" || cannot "I cannot write to $tmp. Is the disk full?"
  olds=0 fixed=0 better=0 unknown=0
  while read -r now text platform <&4; do
    case $platform in -) platform=;;
      unknown) unknown=$((unknown + 1)); printf '  '; word STOP; printf '  %s: its platform is in an ARG line, so I do not know which one to check.\n' "$now"; continue;;
    esac
    after=$(old_tools_in "$now"); shown=$now${platform:+" for $platform"}; printf '  '
    case $after in
      '') word GOOD; printf '  %s\n' "$shown"; continue;;
      *STOP:*) unknown=$((unknown + 1)); word STOP; printf '  %s: %s\n' "$shown" "${after#*STOP: }"; continue;;
    esac
    olds=$((olds + 1)) new=$text best=$after first=$after change=$text tried='' had=$(all_tools); word BAD; printf '   %s: old lock in%s\n' "$shown" "$(tools_in "$after")"
    for step in 1 2 3; do
      next=$(printf '%s\n' "$now" | newer $step); [ "$next" != "$now" ] || continue
      [ $step != 2 ] || case $after in *"there is no image"*) ;; *) continue;; esac   # keep the exact version if that image is there
      tried=yes now=$next change=$(printf '%s\n' "$change" | newer $step) after=$(old_tools_in "$now")
      printf '        I tried %s: ' "$now"
      case $after in '') word GOOD; echo;; *"there is no image"*) echo "there is no such image"; continue;;
        *STOP:*) word STOP; printf ', %s\n' "${after#*STOP: }"; continue;; *) word BAD; echo ", still in$(tools_in "$after")";; esac
      gone=; for tool in $had; do case " $(all_tools)" in ' '|*" $tool "*) ;; *) gone="$gone $tool";; esac; done
      [ -z "$gone" ] || { echo "        That one does not have$gone."; after=$first; continue; }
      if fewer "$after" "$best"; then best=$after found=$now wanted=$change; fi
      [ "$after" ] || break
    done
    if [ -z "$best" ]; then fixed=$((fixed + 1)); elif [ "$best" != "$first" ]; then better=$((better + 1)); fi
    [ "$tried" ] || echo "        I do not know a newer name for this image."
    [ "$best" != "$first" ] || continue
    [ -f "$1" ] || continue
    # A name in the file can have a variable. Show the new line only if it leads to the image that we tried.
    awk -v last="FROM $wanted" 'NR == 1 { sub(/^\357\273\277/, "") } toupper($1) == "FROM" { exit } { print } END { print last }' "$1" >"$tmp/try"
    case $(images_in "$tmp/try") in "$found "*) new=$wanted;; esac
    [ "$new" != "$text" ] || { echo "        Its version is in an ARG line. Change that line by hand."; continue; }
    awk -v old="$text" -v new="$new" -v platform="$platform" "$scripts"'
      # Change only the name of an image, and only the whole name. For "node:20", leave "node:20-alpine" and "node:20@sha256:..." alone.
      function place(before) { return step == "FROM" ? (so_far before) ~ /[ \t]$/ : (so_far before) ~ /^[ \t]*[A-Za-z]+([ \t]+--[^ \t]+)*[ \t]+--(mount=([^ \t]*,)?)?from=$/ }
      NR == 1 && sub(/^\357\273\277/, "") { mark = "\357\273\277" }
      { this = $0; sub(/\r$/, "", this) }
      inside(this) || this ~ /^[ \t]*(#.*)?$/ { print mark $0; mark = ""; next }
      { if (!more) { so_far = ""; step = toupper($1) }
        its = match(so_far this, /--platform=[^ \t]+/) ? substr(so_far this, RSTART + 11, RLENGTH - 11) : ""; its = known(its)
        more = goes_on(this); if (more) sub(/\\[ \t]*$/, "", this); else ends = scripts(so_far this) }
      step == "FROM" && its == platform || platform == "" && (step == "COPY" || step == "RUN") { rest = $0; $0 = ""
        while ((i = index(rest, old))) { whole = place($0 substr(rest, 1, i - 1)) && substr(rest, i + length(old), 1) ~ /^[ \t\r,]?$/
          $0 = $0 substr(rest, 1, i - 1) (whole ? new : old); rest = substr(rest, i + length(old)) }
        $0 = $0 rest } { print mark $0; mark = ""; so_far = so_far this }' "$tmp/new" >"$tmp/newer" && mv "$tmp/newer" "$tmp/new"
  done 4<"$tmp/images"
  if [ -f "$1" ] && ! cmp -s "$1" "$tmp/new"; then color=; [ ! -t 1 ] || [ "${NO_COLOR:-}" ] || color=yes
    echo; diff -u "$1" "$tmp/new" | plain | awk -v file="$1" -v color="$color" '
      NR < 3 { $0 = substr($0, 1, 4) file } { c = /^-/ ? 31 : /^[+]/ ? 32 : 0 }
      { print (c && color ? "\033[" c "m" $0 "\033[0m" : $0) }'
    # Names of the old system, and packages with a version in their name, can stop the build.
    lines=$(plain <"$tmp/new" | grep -nE 'buster|bullseye|bookworm|jammy|noble|python3\.[0-9]|php[78]\.[0-9]|openjdk-[0-9]' | grep -viE '^[0-9]+:[[:space:]]*(#|FROM )' || :)
    if [ "$lines" ]; then echo; echo "Look at these lines too. They can belong to the old system:"; printf '%s\n' "$lines" | sed 's/^/  line /'; fi
  fi
  echo
  all=$(wc -l <"$tmp/images" | tr -d ' ')
  set -- "$1" "I did not change your file. A newer image can change more" "than the lock, so run your tests."
  [ $better = 0 ] || set -- "$1" "For $better, a newer one is better, but not GOOD." "$2" "$3"
  [ $fixed = 0 ] || set -- "$1" "For $fixed, a newer one is GOOD." "$2" "$3" ${4+"$4"}
  file=$1; shift
  [ $olds = 0 ] || bad "$olds of $all images $([ $olds = 1 ] && echo has || echo have) an old lock." "$@"
  [ $unknown = 0 ] || cannot "I could not check $unknown of the images."
  good "all images in $file offer the new lock in the tools that I know."
}

# Stop what still runs, and remove our folder. A helper can write its last line into it at the same moment, so try again.
# shellcheck disable=SC2329
clean_up() {
  closing=yes; trap '' HUP INT PIPE TERM
  [ -d "$tmp" ] || return 0
  : >"$tmp/over"
  for name in "$tmp"/*/program.pid; do [ ! -e "$name" ] || end_group "${name%.pid}"; done
  for name in "$tmp"/*/*.pid; do case $name in */program.pid) ;; *) quit "${name%.pid}";; esac; done
  i=0; until rm -rf "$tmp" 2>/dev/null || [ "$i" -ge 30 ]; do sleep 0.1; i=$((i + 1)); done
}

main() {
  export "PEEK_LOCALE=${LC_ALL-none}" LC_ALL=C
  unset NO_PROXY no_proxy
  wait=${PEEK_WAIT:-10}   # seconds for each step
  case $wait in ''|0*|*[!0-9]*|?????*) cannot "PEEK_WAIT must be a number of seconds, and less than 10000.";; esac
  for tool in awk od mkdir mkfifo; do command -v $tool >/dev/null 2>&1 || cannot "this computer has no $tool."; done
  has_perl=; if perl -MIO::Socket::IP -e 1 2>/dev/null; then has_perl=yes; fi
  [ "$has_perl" ] || command -v nc >/dev/null 2>&1 || cannot "this computer has no Perl and no nc, and I need one of them."
  # Choose the name first. Then a Control-C cannot leave a folder that we do not know.
  # The same Control-C can also arrive twice, and the second one must not stop the cleanup.
  tmp='' closing=''; trap clean_up EXIT; trap '[ "$closing" ] || { closing=yes; exit 2; }' HUP INT PIPE TERM
  tmp=${TMPDIR:-/tmp}/peek.$(hex -N8 /dev/urandom)
  mkdir -m 700 "$tmp" 2>/dev/null || { tmp=''; cannot "there is no temporary folder"; }
  image='' box='' gentle='' proxy='' platform='' csv='' lost='' family=any
  (: 3<&0) 2>/dev/null || exec </dev/null   # some build systems close our input
  [ $# -gt 0 ] || check_computer
  case $1 in
    run) shift; [ $# -gt 0 ] || cannot "give me a command to run."
      name=${1##*/}
      case $name in
        env|sh|bash) name="Your command";;
        docker|podman|nerdctl) gentle=yes;;   # these must get the time to stop their container
      esac
      check_command "$name" 127.0.0.1 "$@";;
    all) shift; [ $# -gt 0 ] || cannot "give me a command to run."; check_all "$@";;
    fix) [ $# -eq 2 ] || cannot "give me a Dockerfile or an image, for example: sh peek.sh fix Dockerfile"; check_fix "$2";;
    csv) csv=yes; exec 3>&1 1>&2   # the rows go to standard output, and the text for people goes to standard error
      [ $# -eq 2 ] || cannot "give me a file, for example: sh peek.sh csv servers.txt"; check_list "$2";;
    list) [ $# -eq 2 ] || cannot "give me a file, for example: sh peek.sh list servers.txt"; check_list "$2";;
    image) shift; [ $# -gt 0 ] || cannot "give me the name of an image."; check_image "$@";;
    server) shift; [ $# -gt 0 ] || cannot "give me a server, for example: sh peek.sh server example.com"; check_servers "$@";;
    ssh) shift; [ $# -gt 0 ] || cannot "give me a host, for example: sh peek.sh ssh github.com"; check_ssh "$@";;
    help|-h|--help) sed -n '2,/^$/s/^# \{0,1\}//p' "$0" 2>/dev/null; exit 0;;
    -*) cannot "I do not know \"$1\"." "For help: sh peek.sh help";;
    *.*|*:*|localhost)   # a word with a dot is a server, but not if it is a file
      for one; do case $one in *://*) continue;; ./*|/*|../*) ;; *) [ -e "$one" ] || continue;; esac
        cannot "$one is a file." "To run it: sh peek.sh run $one" "To check each line in it: sh peek.sh list $one"; done
      check_servers "$@";;
    *) cannot "I do not know \"$1\"." "For help: sh peek.sh help";;
  esac
}
main "$@"
