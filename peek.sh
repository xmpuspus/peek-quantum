#!/bin/sh
# Peek checks post-quantum key exchange in TLS and SSH connections.
#
#   sh peek.sh                   the tools on this computer
#   sh peek.sh server HOST...    one or more servers
#   sh peek.sh server postgres://HOST
#                                a database (or mysql, smtp, imap)
#   sh peek.sh expect HOST[:PORT] run COMMAND...   require this destination with run, image or all
#   sh peek.sh app HOST[:PORT] GROUP_HEX    read a group from a trusted app test
#   sh peek.sh compare BEFORE AFTER    compare two reports from PEEK_REPORT
#   sh peek.sh run COMMAND...    the first connection of a command
#   sh peek.sh all COMMAND...    a whole command, to its end
#   sh peek.sh image IMAGE [COMMAND...]
#                                a container image
#   sh peek.sh fix DOCKERFILE    try newer images, show the change
#   sh peek.sh ssh HOST          your SSH settings
#   sh peek.sh repo [DIR [COMMIT]]
#                                the locked files in a git repo
#   sh peek.sh list FILE         one check on each line
#   sh peek.sh csv FILE          the same, for a spreadsheet
#
# It says GOOD (exit 0), BAD (exit 1), or STOP when it could
# not tell (exit 2). For a slow program, set PEEK_WAIT=60.
# It needs sh, awk, od, and Perl or nc.
# Version 0.6.0, MIT License
# https://github.com/xmpuspus/peek-quantum

# How it works: the first message of a connection is readable, and it lists the locks that a program offers.
# The first answer is readable too, and it shows which lock the server picks. We read those two and hang up.
# With "all", the command does its real work, and we read the first two messages of each connection.

[ -z "${ZSH_VERSION:-}" ] || emulate sh   # zsh has its own rules, so ask it to act like sh

fixes=https://github.com/xmpuspus/peek-quantum#fixes
tools="ssh git curl wget openssl python3 node java ruby php go cargo gh docker kubectl aws"
quantum_risk="A sufficiently powerful quantum computer can break
classical key exchange such as X25519 or P-256."

paint() { if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then printf '\033[1;%sm%s\033[0m' "$1" "$2"; else printf %s "$2"; fi; }
word() { case $1 in GOOD) paint 32 GOOD;; BAD) paint 31 BAD;; *) paint 35 STOP;; esac; }
tell() { word "$1"; shift; { printf ': %s\n' "$1"; shift; for line; do printf '%s\n' "$line" | sed 's/^/  /'; done; } | no_password | tr -cd '\012\040-\176'; }   # without control codes
# Our own words can repeat what somebody typed. That can be an address such as https://me:password@example.com, or a setting such as password=1234
no_password() { sed -e 's|://[^ ]*:[^ ]*@|://...@|g' -e 's|://[^ /?#]*@|://...@|g' -e 's/\([Pp][Aa][Ss][Ss][Ww][A-Za-z]*=\).*/\1.../'; }
s() { [ "$1" != 1 ] || echo s; }   # 1 server uses, 2 servers use
# We work in the locale C. The command of the user gets its own one back. Perl does that itself, because it would warn about an odd one.
own_locale() { if [ "$PEEK_LOCALE" = none ]; then unset LC_ALL; else LC_ALL=$PEEK_LOCALE; fi; unset PEEK_LOCALE; }
# shellcheck disable=SC2016
own_locale='my $own = delete $ENV{PEEK_LOCALE}; if ($own eq "none") { delete $ENV{LC_ALL} } else { $ENV{LC_ALL} = $own }'
# Text from a file of somebody else, without the codes that control a terminal.
plain() { awk '{ gsub(/[\001-\010\013-\037\177]|\302[\200-\237]/, ""); print }'; }
# The first line that another program printed. It can hold a password or a token in many forms, so show less: only the server of an address,
# and not what comes after a word such as "password" or "token". Do this first and cut the line after that, or a half password can stay.
first_line() { awk '
  function dsn(t) { if (match(t, /[^ ]*:[^ ].*@/)) t = substr(t, 1, RSTART - 1) "...@" substr(t, RSTART + RLENGTH); return t }   # me:password@tcp(db)
  NR == 1 { out = ""                                                         # with a line of 1 MB, some versions of awk would need hours
    rest = substr($0, 1, 2000) (length($0) > 2000 ? "@@" : "")               # the part that we leave out can have an "@"
    gsub(/[\011-\015]/, " ", rest); gsub(/\\\//, "/", rest)                  # in JSON, an address can be https:\/\/example.com
    word = "(pass(word|wd|phrase|code)?|pwd|secret|token|credential|api[ _-]?key|access[ _-]?key|private[ _-]?key|authorization|signature|cookie)"
    # A password or a cookie can have an "@" too, and then the next steps would take its name away and not its value.
    if (match(tolower(rest), "(^|[ \"\047,;{(])[a-z0-9_.-]*" word "[a-z0-9_-]*[\"\047]? *[:=]")) rest = substr(rest, 1, RSTART + RLENGTH - 1) "..."
    while (i = index(rest, "://")) {
      name = substr(rest, 1, i - 1); sub(/.* /, "", name)                    # in me:a://b@tcp(db), the "://" is a part of the password
      if (rest ~ /@/ && name !~ /jdbc:[A-Za-z0-9]*$/ && match(name, /:[^"\047]/)) { out = out substr(rest, 1, i - 1 - length(name) + RSTART); rest = "..."; break }
      out = out dsn(substr(rest, 1, i - 1)) "://"; rest = substr(rest, i + 3)
      # In me:password@example.com, the server comes after the "@". But a password can have a second "@", and also a "/", a "?" or a space.
      # Then nobody can tell where the password ends, so leave out the rest of the line.
      if (rest ~ /@/) { if (rest !~ /^[^@\/?# ]*@[^@]*$/) { rest = "..."; break }; sub(/^[^@]*@/, "", rest); out = out "...@" }
      match(rest, /^[A-Za-z0-9._-]*(:[0-9]+)?/); name = substr(rest, 1, RLENGTH)
      after = substr(rest, RLENGTH + 1); sub(/ .*/, "", after); rest = substr(rest, length(name after) + 1)
      # Without an "@", this can be a part of a password. After a "?" too. It can have a space, so leave out the rest of the line here as well.
      if (name == "" || after !~ /^(\/.*|[?#].*|[]"\047),;>]*:?)$/ || after ~ /[?#]/) { out = out (after ~ /^[\/?#]/ ? name "/" : ""); rest = "..."; break }
      out = out name (after ~ /^\/./ ? "/..." : after)
    }
    out = out dsn(rest); low = tolower(out)
    if (match(low, word "([^=:]*[=:]| [^ ]*[0-9_\"\047])")) { at = RSTART; match(substr(low, at), "^" word "[\"\047]?[=:]?"); out = substr(out, 1, at + RLENGTH - 1) "..." }
    low = tolower(out)
    if (match(low,/key["\047 ]*=|(^|[^a-z])(key|auth)["\047 ]*:|auth[a-z_-]*=|sig=|[?&][^ =]*%[4-7][^ =]*=|bearer |-u |-[a-z-]*(user|pass|token|secret|key)[a-z-]*[ =]/)) out = substr(out, 1, RSTART + RLENGTH - 1) "..."
    print substr(out, 1, 200) }'; }
typed() { printf '%s\n' "$1" | first_line; }   # a word of the user that can hold a password
good() { tell GOOD "$@"; exit 0; }
bad() { tell BAD "$@"; exit 1; }
cannot() { tell STOP "$@"; exit 2; }

# ---- Reading the two messages ----

hex() { od -An -v -tx1 "$@" | tr -d ' \n'; }

# Every lock has a public number. The new ones all contain ML-KEM.
lock_name() {
  case $1 in
    6399) echo "X25519Kyber768Draft00, an old draft";;
    11ec) echo X25519MLKEM768;;
    11eb) echo SecP256r1MLKEM768;;
    11ed) echo SecP384r1MLKEM1024;;
    0200) echo MLKEM512;;
    0201) echo MLKEM768;;
    0202) echo MLKEM1024;;
    11e9) echo SecP256r1MLKEM512;;
    11ea) echo MLKEM512X25519;;
    11ee) echo curveSM2MLKEM768;;
    11ef) echo MLKEM1024X448;;
    11f0) echo SecP384r1MLKEM768;;
    639a) echo "SecP256r1Kyber768Draft00, an old draft";;
    001d) echo X25519;;
    001e) echo X448;;
    0017) echo P-256;;
    0018) echo P-384;;
    0019) echo P-521;;
    010[0-4]) echo "finite-field Diffie-Hellman 0x$1";; tls1.2) echo "that of TLS 1.2";; *) echo "number 0x$1";;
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
  my ($script, $limit, $how, $host, $port, $mark, $family, $start) = @ARGV; my $line; $SIG{PIPE} = "IGNORE"; alarm $limit;
  $SIG{INT} = sub { kill TERM => $script; exit };   # the sh of macOS misses a Control-C now and then
  # A database or a mail server wants a few plain words before TLS starts. Each part of this list says them for one kind of server.
  # It gives 0 only if the server says that it does not encrypt. After each other answer that we do not expect, it ends.
  my $say = sub { syswrite $line, $_[0] };
  my $get = sub { my $got = ""; while (length $got < $_[0]) { sysread $line, $got, $_[0] - length $got, length $got or exit 1 } $got };
  my $read = sub { my $got = ""; while ($got !~ $_[0]) { length $got < 9999 or exit 1; $got .= $get->(1) } $got };
  my %start = (
    postgres => sub { $say->(pack "NN", 8, 80877103); my $word = $get->(1); $word =~ /[SN]/ or exit 1; $word eq "S" },
    mysql => sub {
      my $size = unpack "V", $get->(3) . "\0"; $size < 9999 or exit 1; $get->(1);
      my ($can) = $get->($size) =~ /^\n[^\0]+\0.{13}(..)/s or exit 1;            # its first message has a list of what it can do
      unpack("v", $can) & 0x800 or return 0;
      $say->(pack "VVVCx23", 32 | 1 << 24, 0x8a00, 1 << 24, 45); 1 },
    smtp => sub {
      my $end = qr/^\d{3}(?: .*)?\r?\n/m;                                        # the last line of an answer does not have a "-"
      $read->($end) =~ /^220/ or exit 1; $say->("EHLO peek.invalid\r\n");
      my $can = $read->($end); $can =~ /^(?!250)/m and exit 1; $can =~ /^250[ -]STARTTLS\s*$/mi or return 0;
      $say->("STARTTLS\r\n"); $read->($end) =~ /^220/ or exit 1; 1 },
    imap => sub {
      my $can = $read->(qr/\n/); $can =~ /^\* OK/i or exit 1;                    # the greeting can already have the list
      $say->("a CAPABILITY\r\n"); $can .= $read->(qr/^a .*\n/m); $say->("b STARTTLS\r\n"); my $word = $read->(qr/^b .*\n/m);
      return 1 if $word =~ /^b OK/mi;
      $can !~ /STARTTLS/i && ($can =~ /^a OK/mi || $word =~ /^b BAD/mi) ? 0 : exit 1 });   # a "NO" can be about this moment only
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
    if (!$line) { open my $file, ">", "$mark.no"; close $file; exit 1 }
    open my $file, ">", $mark; close $file;
    if ($start && !$start{$start}->()) { open my $file, ">", "$mark.open"; close $file; exit }
  }
  my $both = IO::Select->new($line, *STDIN);
  while (my @ready = $both->can_read) {
    for my $from (@ready) {
      if (!sysread $from, my $bytes, 65536) { exit if $from == $line; $both->remove($from); next }
      else { syswrite $from == $line ? *STDOUT : $line, $bytes }
    }
  }'
# It makes the file NAME.up when the server is there, NAME.up.open if that server does not encrypt, and NAME.up.no if nobody is there.
connect() { # NAME HOST PORT
  if [ "$has_perl" ]; then keep "$1" perl -MSocket -MIO::Socket::IP -MIO::Select -e "$wire" $$ $((wait * 3 + 10)) connect "$2" "$3" "$1.up" "$family" "$start"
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

# Send standard input to a server. Read until READER understands the answer. Other results: "unreachable", and "open" for a database
# or a mail server that does not encrypt.
talk() ( # HOST PORT READER...
  ulimit -f 128   # a first answer is small, so nobody can fill the disk
  folder; cat >"$d/message"; : >"$d/answer"; host=$1 port=$2 in=$d/message; shift 2
  # At the end of its input, nc can hang up. So it gets a pipe that stays open. Perl does not need one, and the sh of macOS cannot always open one:
  # if a helper ends at that moment, it gives up with "Interrupted system call", and then the other side waits without an end.
  [ "$has_perl" ] || { in=$d/in; mkfifo "$in"; }
  { helper "$d/caller" && connect "$d/line" "$host" "$port" >"$d/answer" <"$in"; : >"$d/caller.end"; } 2>/dev/null &
  exec 2>/dev/null
  [ "$has_perl" ] || { exec 3>"$in" || exit; cat "$d/message" >&3; }
  i=0
  while [ $i -lt "${wait}0" ]; do
    if [ -e "$d/line.end" ]; then i=${wait}0; fi
    heard=$("$@" "$d/answer"); [ "$heard" = unfinished ] || break
    sleep 0.1; i=$((i + 1))
  done
  if [ ! -s "$d/answer" ]; then
    # If Perl did not start, or started too late, we do not know if somebody is there. So it must say that itself.
    if [ -e "$d/line.up.no" ] || { [ -z "$has_perl" ] && [ -e "$d/line.end" ]; }; then heard=unreachable; fi
    [ ! -e "$d/line.up.open" ] || heard=open
  fi
  quit "$d/line"; printf '%s\n' "$heard"
)

# Print each address of a name on its own line. IPv6 comes first, because most programs try that first.
# shellcheck disable=SC2016
addresses_of() { # HOST PORT
  perl -MSocket=:DEFAULT,:addrinfo -e '
    my ($host, $port, $limit) = @ARGV; my %seen; alarm $limit;
    # Skip IPv6 if this computer does not use it. But the address itself can be IPv6, and "localhost" has ::1 also without a network.
    my $flags = $host =~ /:|(^|\.)localhost$/i ? 0 : eval { AI_ADDRCONFIG() } || 0;
    my (undef, @found) = getaddrinfo($host, $port, { socktype => SOCK_STREAM, flags => $flags });
    my @all = map { (getnameinfo($_->{addr}, NI_NUMERICHOST, NIx_NOSERV))[1] // () } @found;
    print "$_\n" for grep { !$seen{$_}++ } (grep { /:/ } @all), grep { !/:/ } @all' -- "$1" "$2" "$wait"
} 2>/dev/null   # if the alarm ends Perl, the shell writes about that too

# A server can pick only a lock from the message that it got. If it says another one, do not trust its answer.
fits() { case " $2 tls1.2 refused unfinished none open unreachable " in *" $1 "*) echo "$1";; *) echo other;; esac; }   # ANSWER LOCKS

# Send a TLS message to each address of a server. They can have different locks, and a program can use any of them.
# So print the worst answer. If they differ, say which address it was, for example "001d over IPv4" or "001d at 10.0.0.2".
ask() ( # HOST PORT LOCKS, and on standard input the message that offers these locks
  folder; cat >"$d/first"
  [ "$has_perl" ] || { fits "$(talk "$1" "$2" locks_in 02 <"$d/first")" "$3"; exit; }
  n=0 port=$2
  for to in ${addresses:-$(addresses_of "$1" "$port" | head -n 16)}; do
    n=$((n + 1)); case $to in *:*) family=inet6;; *) family=inet;; esac
    { heard=$(fits "$(talk "$to" "$port" locks_in 02 <"$d/first")" "$3"); echo "$heard $family $to" >"$d/heard.$n"; } &
  done
  wait
  i=0 worst=unreachable rank=9 six=0 four=0 differ='' where='' spot=''
  while [ $i -lt $n ]; do
    i=$((i + 1)); { read -r heard family to <"$d/heard.$i"; } 2>/dev/null || heard=other   # this answer is lost, so it cannot be GOOD
    if [ "$heard" = unreachable ]; then   # but if it answered before, it belongs to this name
      if [ -n "$reached" ] && grep -qxF -e "$to" "$reached"; then heard=other; else continue; fi
    fi
    [ -z "$reached" ] || echo "$to" >>"$reached"
    if [ "$family" = inet6 ]; then six=$((six + 1)); else four=$((four + 1)); fi
    case $heard:$(lock_age "$heard") in open:*) this=1;; *:old) this=2;; *:new) this=4;; *) this=3;; esac
    [ $rank = 9 ] || [ "$heard" = "$worst" ] || differ=yes
    [ $this -ge $rank ] || worst=$heard rank=$this where=$family spot=$to
  done
  case $differ:$rank:$where:$six:$four in
    :*|yes:4:*) echo "$worst";; yes:?:inet6:1:*) echo "$worst over IPv6";; yes:?:inet:*:1) echo "$worst over IPv4";; *) echo "$worst at $spot";;
  esac
)
split() { over=''; case $answer in *' '*) over=" ${answer#* }" answer=${answer%% *};; esac; }

# Write our own first message. It offers only new locks, or the common ones of both kinds.
size() { printf "%0$1x" $((${#2} / 2)); }
greeting() { # HOST full|new|both LOCKS. "full" also has a key for the new lock, as most programs send it. Only its size is real
  case $1 in
    *:*) n='';;
    *[!0-9.]*) n=$(printf %s "$1" | hex); n=00$(size 4 "$n")$n; n=$(size 4 "$n")$n; n=0000$(size 4 "$n")$n;;
    *) n='';;   # a plain address such as 10.0.0.1 has no name to send
  esac
  share=003300020000; [ "$2" != full ] || share=003304c604c411ec04c0$(printf %02304d 0)$(hex -N64 /dev/urandom)
  if [ "$2" != both ]; then ciphers=130113021303 versions=0304
  else ciphers=130113021303c02bc02fc02cc030cca9cca8009c002f versions=03040303; fi
  list=$(printf %s "$3" | tr -d ' '); list=$(size 4 "$list")$list versions=$(size 2 "$versions")$versions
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
  sent="11ec 11eb 11ed 0201 0200 0202"; [ "$3" != both ] || sent="11ec 001d 0017 0018 0019 001e"
  answer=$(greeting "$1" "$3" "$sent" 2>/dev/null | ask "$1" "$2" "$sent"); split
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

# Read at most the first request line. Match the protocol too, since RTSP also uses OPTIONS.
http_line() {
  od -An -v -tu1 -N8192 "$1" | awk '
    { for (i=1; i<=NF; i++) {
        n++
        if ($i==10) { sub(/\r$/, "", line); done=1; exit }
        if (($i<32 && $i!=13) || $i>126 || (n==1 && ($i<65 || $i>90))) { other=1; exit }
        line=line sprintf("%c",$i)
      }
    }
    END {
      if (other) exit
      if (!done) { if (n<8192) print "more"; exit }
      if (line ~ /^[A-Z][A-Z0-9_-]* [!-~]+ HTTP\/1\.[01]$/ || line=="PRI * HTTP/2.0") print "yes"
    }'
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
  i=0 over=0 caught='' http=''
  while [ $i -lt "${wait}0" ]; do
    offered=$(locks_in 01 "$d/hello")
    if [ "$offered" = other ]; then
      http=$(http_line "$d/hello")
      [ "$http" = more ] || break
    elif [ "$offered" != unfinished ]; then break; fi
    case $(cat "$d/wants") in ''|CONNECT*) ;; *) break;; esac
    [ ! -e "$d/program.end" ] || over=$((over + 1)); [ $over -lt 4 ] || break
    sleep 0.1; i=$((i + 1))
  done
  # Stop the program first and close the line after that. While the line is open, the program waits for an answer.
  [ -e "$d/program.end" ] || caught=yes
  end_group "$d/program"; quit "$d/line"; quit "$d/cat"
}

# ---- The five checks ----

# Expand valid IPv6 literals in current checks and in saved peek-v1 reports.
ip_words='
    function ipv6(s,    tail,b,i,k,left,right,n,m,a,out) {
      s=tolower(s)
      if (s !~ /:/ || s ~ /[^0-9a-f:.]|:::/) return ""
      if (s ~ /\./) {
        tail=s; sub(/^.*:/,"",tail)
        if (split(tail,b,/[.]/)!=4) return ""
        for (i=1;i<=4;i++) if (b[i]!~/^[0-9]+$/ || b[i]~/^0./ || b[i]+0>255) return ""
        s=substr(s,1,length(s)-length(tail)) sprintf("%x:%x",256*b[1]+b[2],256*b[3]+b[4])
      }
      k=index(s,"::")
      if (k) {
        left=substr(s,1,k-1); right=substr(s,k+2)
        if (index(right,"::")) return ""
        n=(left=="" ? 0 : split(left,a,":")); m=(right=="" ? 0 : split(right,b,":"))
        if (n+m>=8) return ""
        for (i=n+1;i<=8-m;i++) a[i]="0"
        for (i=1;i<=m;i++) a[8-m+i]=b[i]
      } else if (split(s,a,":")!=8) return ""
      for (i=1;i<=8;i++) {
        if (length(a[i])>4 || a[i]!~/^[0-9a-f]+$/) return ""
        sub(/^0+/,"",a[i]); out=out (i==1 ? "" : ":") (a[i]=="" ? "0" : a[i])
      }
      return out
    }
    function endpoint(value,    host,key) {
      host=value; sub(/:[0-9]+$/, "", host)
      if (host !~ /:/) return value
      key=ipv6(host)
      return key=="" ? "" : key substr(value,length(host)+1)
    }'
ipv6() {
  printf '%s\n' "$1" | awk "$ip_words"'{ key=ipv6($0); if (key=="") exit 1; print key }'
}
# Split https://example.com:8443/page into a host and a port.
address() { # ADDRESS DEFAULT_PORT
  literal=''
  host=${1#*://}; host=${host%%[/?#]*}; host=${host##*@} port=$2
  case $host in \[\]*|\[*[!0-9A-Fa-f:.]*\]*) ;; \[*\]|\[*\]:[0-9]*)   # an IPv6 address, such as [::1]:443
    port=${host##*\]}; port=${port#:}; port=${port:-$2} host=${host#\[}; host=${host%%\]*}
    literal=$(ipv6 "$host") || cannot "\"$(shown "$1")\" is not a server address"
    case $port in *[!0-9]*) host='';; *) real_port "$1"; return;; esac;;
  esac
  case $host in *:*:*) cannot "\"$(shown "$1")\" is not a server address";; *:*) port=${host##*:} host=${host%:*};; esac
  case $host:$port in :*|*[!A-Za-z0-9.:_-]*|*:|*:*[!0-9]*|-*) cannot "\"$(shown "$1")\" is not a server address";; esac
  real_port "$1"
}
# Linux takes 65979 for 443, because it cuts the number. Then the answer would be about another server.
real_port() { [ ${#port} -lt 6 ] && [ "$port" -gt 0 ] && [ "$port" -lt 65536 ] || cannot "\"$(shown "$1")\" is not a server address"; }
# An address can hold a password, also after a "?". Show only the kind of server, its name and its port, and "..." for the rest.
shown() { # ADDRESS
  case $1 in *[:=/?#]*|?*@*) ;; *) printf '%s\n' "$1"; return;; esac
  kind='' rest=${1#*://}; [ "$rest" = "$1" ] || kind=${1%%://*}
  case ${kind#jdbc:} in *[!A-Za-z0-9+._-]*) kind=...;; esac
  name=${rest%%[/?#]*}
  ! two_ways "$1" || name=...
  name=${name##*@}
  case $name in
    \[*[!0-9A-Fa-f:.]*\]*|\[*\]*[!0-9:]*) name=...;; \[*\]|\[*\]:*) ;;   # an IPv6 address
    *[!A-Za-z0-9.:_-]*) name=...;; *:*[!0-9]*) name=${name%%:*}:...;;
  esac
  printf '%s\n' "${kind:+"$kind://"}$name"
}
# A password can have a space. Then each word before the "@" can have a part of it. So show only what comes before the first ":".
shown_start() { # WORD
  kind='' rest=${1#*://}; [ "$rest" = "$1" ] || kind=${1%%://*}
  case ${kind#jdbc:} in *[!A-Za-z0-9+._-]*) kind=...;; esac
  case $rest in *:*) name=${rest%%:*}:;; *) name='';; esac
  case ${name%:} in *[!A-Za-z0-9._-]*) name='';; esac
  printf '%s\n' "${kind:+"$kind://"}$name..."
}
# An image can have a digest at its end, such as @sha256:0123... In me:password@sha256.example.com:5000/x, that is not a digest.
no_digest() { # IMAGE
  case ${#1}:${1##*@} in *:sha256:*[!0-9a-f]*|*:sha512:*[!0-9a-f]*) ;; *:sha256:?*|*:sha512:?*) digest=${1##*@}
    case ${#digest} in 71|135) printf '%s\n' "${1%@*}"; return;; esac;; esac
  printf '%s\n' "$1"
}
# One line of a list without a password. Somebody can forget the first word, and then the address is there.
shown_line() { # CHECK NAME END. The result is in "first" and "second"
  first=$1 second=$2
  case $1 in *[:@/?#]*|?*=*|-*) case "$2 $3" in *@*) first=$(shown_start "$1");; *) first=$(shown "$1");; esac
    case $2 in ''|until) ;; *) second=...;; esac; return;; esac   # the password can go on in the next word
  keep=''; case $1:$(no_digest "$2") in *://*|*@*@*|*:*:*@*|image:*@*) ;; image:*|ssh:*) keep=yes;; esac
  case $2 in *[?#=]*) keep='';; esac   # the name of an image does not have these, and a secret can come after them
  case $keep:$3 in yes:|yes:"until "*) return;; esac
  case $3 in *@*) second=$(shown_start "$2");; *) second=$(shown "$2");; esac
}
# In me:12/34@example.com, is the server "me", or is "12/34" a password? Programs do not agree on that. In me:1@2/3@example.com, it can be "2".
two_ways() { # ADDRESS
  rest=${1#*://}
  # A web address can have an "@" after the name of the server. The name of a database does not have one.
  case $1 in [Hh][Tt][Tt][Pp]*://*|[Ww][Ss][Ss]://*|[Tt][Ll][Ss]://*) ;; *://*) case $rest in *[/?#]*@*) return 0;; esac; return 1;; esac
  case ${rest%%[/?#]*} in *@*|*:*) ;; *) return 1;; esac
  case $rest in *[/?#]*@*) return 0;; esac; return 1
}

# An address that an app uses says which kind of server it is, for example postgresql+asyncpg://me@db.example.com/app
# This sets "usual" (the port that such a server has), "start" (which words come before TLS) and "what".
kind_of_server() { # ADDRESS
  usual=443 start='' what="TLS server"
  case $1 in
    *://*) ;;
    [Pp][Oo][Ss][Tt][Gg][Rr][Ee][Ss]*:*[!0-9]*|[Mm][Yy][Ss][Qq][Ll]*:*[!0-9]*|[Mm][Aa][Rr][Ii][Aa][Dd][Bb]:*[!0-9]*|[Jj][Dd][Bb][Cc]:*)
      # Is "postgres" the kind of server, or the name of a user? But mysql:3306 is a name and a port.
      cannot "I can read that address in two ways." "Give me the kind and the server, for example: postgres://db.example.com";;
    *) return;;
  esac
  case $(printf %s "${1%%://*}" | tr '[:upper:]' '[:lower:]') in
    http) cannot "that is a plain HTTP address, and plain HTTP does not have a lock." "To check HTTPS, leave out http://";;
    https|wss|tls) ;; smtps) usual=465;; imaps) usual=993;;
    smtp) usual=587 start=smtp what="mail server (SMTP)";; imap) usual=143 start=imap what="mail server (IMAP)";;
    *+ssh|*+srv|*+unix) cannot "that address does not lead straight to the server, and I cannot follow it.";;
    postgres|postgresql|postgres+*|postgresql+*|jdbc:postgresql) usual=5432 start=postgres what="PostgreSQL server";;
    mysql|mysql2|mariadb|mysql+*|mariadb+*|jdbc:mysql|jdbc:mariadb) usual=3306 start=mysql what="MySQL server";;
    # Without this, mongodb://db.example.com gets the answer of the web server on the same name.
    *) cannot "I do not know that kind of server." "I can check https, postgres, mysql, smtp and imap." "If it starts with TLS, give me only its name and its port.";;
  esac
}
open="Anybody on the way can read it today, without a quantum computer."
# The settings of an address can lead the app to another server, and they can switch encryption off. In an address, "dis%61ble" is "disable".
# Some words, such as "no-verify" and "skip-verify", only leave out the check of the certificate. With those, the app does encrypt.
check_settings() { # ADDRESS
  case $1 in *\?*) ;; *) return 0;; esac
  settings=$(printf '%s\n' "${1#*\?}" | awk -v kind="$start" '
    function clear(t,  out, i, two) {
      while (i = index(t, "%")) { two = tolower(substr(t, i + 1, 2)); out = out substr(t, 1, i - 1) (two in sign ? sign[two] : "%"); t = substr(t, i + (two in sign ? 3 : 1)) }
      return tolower(out t) }
    function judge(t,  i, n, cut, name, value, no, yes, other, off, on, allow, unclear, kerberos) { n = split(t, part, "&")
      for (i = 1; i <= n; i++) if (cut = index(part[i], "=")) { name = clear(substr(part[i], 1, cut - 1)); value = clear(substr(part[i], cut + 1))
        no = value ~ /^(0|f|n|no|false|none|off|disabled?)$/; yes = value ~ /^(1|t|y|yes|true|on)$/
        if (name ~ /^(host|hostaddr|port|service|socket|socketpath|pipe|unix_sock.*|localsocket.*)$/) other = 1
        # With ssl=false, the drivers for Java and Node.js still encrypt, at least if the server can. Other ones do not.
        else if (name == "ssl" && kind == "postgres" && no && value != "disable") unclear = 1
        else if (name ~ /^(sslmode|ssl[-_]mode|ssl|usessl|tls)$/) { if (no) off = 1; else on = 1; if (value == "allow") allow = 1 }
        else if (name ~ /^(auto_tls|starttls)$/) { if (no) off = 1; else on = 1 }
        else if (name ~ /^(ssl_disabled|ignoretls)$/) { if (yes) off = 1; else on = 1 }
        else if (name ~ /^require(ssl|tls)$/ && yes) on = 1
        else if (name == "gssencmode") { if (value == "require") kerberos = 1; if (value == "prefer") on = 1 } }
      return other ? "other" : kerberos ? "kerberos" : on && (off || unclear) ? "both" : off ? "off" : unclear ? "unclear" : allow ? "allow" : "fine" }
    BEGIN { for (i = 32; i < 127; i++) sign[sprintf("%02x", i)] = sprintf("%c", i) }
    # For most programs, the settings end at a "#". For the ones of PostgreSQL, a password can have a "#", and more settings can follow.
    { all = judge($0); sub(/#.*/, ""); print (judge($0) == all ? all : "two") }') || settings=''
  case $settings in
    fine) ;;
    other) cannot "that address has a second server in its settings." "Give me only the one to check, for example: postgres://db.example.com";;
    both) cannot "that address has several settings for encryption, and one of them switches it off." \
      "Apps do not agree on which one counts. Leave only one, and try again.";;
    off) address "$1" "$usual"   # if that is not an address, stop here
      bad "that address switches encryption off, so an app that uses it has no lock." "$open" "Take that setting out, and then check the server.";;
    two) cannot "I can read that address in two ways, because it has a \"#\"." "If a password has a \"#\", write %23 in its place.";;
    kerberos) cannot "with that address, an app encrypts with Kerberos, and I cannot check that.";;
    unclear) cannot "that address has an \"ssl\" setting that apps read in different ways." \
      "Write sslmode=disable or sslmode=require in its place, and try again.";;
    allow) cannot "with that address, an app first tries without encryption." "Write require in place of allow, and then check the server.";;
    *) cannot "I cannot read the settings of that address.";;
  esac
}

nobody() { cannot "I cannot connect to $host on port $port." "Is the address right, and is the server up?"; }
not_open() { [ "$answer" != open ] || bad "$at does not encrypt$over." "$open" "Only its owner can change that." "If it is yours: $fixes"; }
check_server() {
  kind_of_server "$1"
  ! two_ways "$1" || cannot "I can read that address in two ways." "Give me only the server, for example: https://example.com:8443"
  [ -z "$start" ] || check_settings "$1"
  address "$1" "$usual"
  [ -z "$start" ] || [ "$has_perl" ] || cannot "I need Perl to check this kind of server."
  about="This is about recordings. It does not say that $host is safe from hackers."
  [ -z "$start" ] || about="This is about the server. Your app can still use an old lock, or no lock."
  # If the long message fails, try a short one. If only that one works, try the long one again, because a server can fail once.
  at=$host; case $host:$port in *:443) ;; *:*:*) at="[$host]:$port";; *) at=$host:$port;; esac
  # Look up the name one time only, and remember which computers answered. If one of them failed and then goes away, that is not a GOOD.
  if [ "$has_perl" ]; then folder; reached=$d/reached addresses=$(addresses_of "$host" "$port" | head -n 16); : >"$reached"; [ "$addresses" ] || nobody; fi
  for kind in full new full; do
    answer_to "$host" "$port" $kind
    [ "$answer" != unreachable ] || nobody
    not_open
    case $kind:$(lock_age "$answer") in
      full:new) good "$at accepts the new lock, $(lock_name "$answer")." "$about";;
      new:new) ;;
      new:*) break;;
    esac
  done
  [ "$kind" = new ] || cannot "$at has the new lock, but it does not answer a long first message." \
    "Most programs send a long one, so they can fail here." "A device in front of the server may drop it."
  # A refusal can have other reasons. Offer old locks too before we blame the new one.
  answer_to "$host" "$port" both; not_open
  case $(lock_age "$answer") in
    # The server can have more old locks than the one that it picked, so do not say "only P-256".
    old) set -- "If it is yours: $fixes"
      case $start in
        postgres) set -- "If it is yours, use PostgreSQL 18 or newer with OpenSSL 3.5." "Set this, and reload it:" "  ssl_groups = 'X25519MLKEM768:X25519:prime256v1'" \
          "With an older OpenSSL, the server cannot start again with that line.";;
        mysql) set -- "If it is yours, use MySQL 26.7 or newer. MariaDB needs OpenSSL 3.5.";;
      esac
      bad "$at accepts only old locks$over, such as $(lock_name "$answer")." "$quantum_risk" "Only its owner can change that." "$@";;
  esac
  [ -z "$start" ] || cannot "$at did not answer like a $what with encryption." "Is that the right kind of server, and the right port?"
  cannot "$at did not answer like a TLS server." "This check is for HTTPS and for other servers that start with TLS."
}

check_servers() { # HOST...
  [ $# -gt 1 ] || check_server "$1"
  # A shell cuts "postgres://me:one two@db.example.com" at the space. Do not connect to a part of a password, and do not show it.
  for one; do case $one in *@*) case ${one%%@*} in *://*) ;; *) cannot "one of these words has an \"@\", but it does not start like an address." \
    "If a password has a space, write %20 in its place. If not, start with https://";; esac;; esac; done
  for one; do case ${one%%[/?#]*} in *=*) cannot "one of these words has an \"=\", but it does not start like an address." \
    "Give me only the server, for example: postgres://db.example.com";; esac; done
  # A setting after the "?" can be the first half of a password too. We know only of "sslmode" that it is not one.
  left=$#
  for one; do left=$((left - 1)); case $left:$one in 0:*) ;; *\?*) case ${one#*\?} in *[!A-Za-z_=-]*|*=*=*) ;; [Ss][Ss][Ll][Mm][Oo][Dd][Ee]=*|[Ss][Ss][Ll]-[Mm][Oo][Dd][Ee]=*) continue;; esac
    cannot "one of these words can have a password, and another word comes after it." \
      "If it has a space, write %20 in its place. If not, leave out the \"?\" and the text after it.";; esac; done
  for one; do case $one in ''|*[!!-~]*) cannot "\"$(shown "$one")\" is not a server address";; esac; done
  printf 'server %s\n' "$@" >"$tmp/list"; [ $(($(wc -l 2>/dev/null <"$tmp/list") + 0)) = $# ] || cannot "I cannot write to $tmp. Is the disk full?"
  check_many "$tmp/list" servers
}

# Check each line of a file, and print one line for each. A line is "server HOST", "image NAME" or "ssh HOST".
# With "until 2027-06-30" at its end, a known BAD can pass until that day.
check_list() { # FILE
  case $1 in *://*) cannot "give me a file, not an address.";; esac   # it can have a token
  [ -f "$1" ] && [ -r "$1" ] || cannot "I cannot read the file $(typed "$1")."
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
  all=$n n=0 old=0 unknown=0 accepted=0 or='' today=$(date -u +%Y%m%d)
  while read -r kind name until; do
    passes='' lock=''; n=$((n + 1)); line=$(grep '^\(GOOD\|BAD\|STOP\): ' "$tmp/$n.answer" | sed -n '$p'); answer=${line%%:*} line=${line#*: }
    # For an image, say which tools we checked. They are not the app itself.
    case $kind:$answer in image:GOOD|image:BAD) line="$name: $([ "$answer" = BAD ] && echo old || echo new) lock in$(awk -v w="$answer" '$1 == w { printf " %s", $2 }' "$tmp/$n.answer")";; esac
    case $answer in
      GOOD) lock=$(lock_in "$line");;
      BAD) lock=$(lock_in "$line") missing=''; ! grep -q '^  STOP ' "$tmp/$n.answer" || missing=yes line="$line (I could not check all of its tools)"
        if [ -z "$until" ] || [ "$(echo "${until#until }" | tr -d -)" -lt "$today" ]; then
          old=$((old + 1)); [ "$lock" != none ] || or=" or no lock"; [ -z "$until" ] || line="$line (you accepted it $until)"
        elif [ "$missing" ]; then unknown=$((unknown + 1))
        else accepted=$((accepted + 1)) passes=${until#until } line="$line (accepted $until)"; fi;;
      *) unknown=$((unknown + 1)) answer=STOP;;
    esac
    shown_line "$kind" "$name" "$until"
    # Some answers say only "that address", and in a list, that can be any of them. A server can have the name "app" or "it", so look for "that" first.
    if [ "$first" = server ]; then host=${second#*://}
      case $line in *"that address"*|*"that kind of"*|"that is "*) ;; *"${host%:*}"*) host='';; esac; [ -z "$host" ] || line="$second: $line"; fi
    printf '  '; word "$answer"; [ "$answer" != BAD ] || printf ' '; printf '  %s\n' "$line" | tr -cd '\012\040-\176'
    [ -z "$csv" ] || row "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$first" "$second" "$answer" "$lock" "$passes" "$line" >&3 || lost=yes
  done <"$1"
  echo
  [ -z "$lost" ] || cannot "I could not write the whole table."
  if [ $unknown = 0 ]; then set -- "$2"; else set -- "$2" "I could not check $unknown of them."; fi
  what=$1; shift
  [ -z "$or" ] || set -- "$@" "Anybody on the way can read a connection without a lock today."
  [ $old = 0 ] || bad "$old of $all $what use$(s $old) an old lock$or." "$@" "$quantum_risk" "Fixes: $fixes"
  [ $unknown = 0 ] || cannot "I could not check $unknown of $all $what."
  set --; ! cat "$tmp"/*.answer | grep -q '^  This is about the server\.' || set -- "For a database or a mail server, this is about the server." "Your app can still use an old lock, or no lock."
  [ $accepted = 0 ] || good "you accepted $accepted BAD, and I did not find another one in the list." "$@"
  good "all $all $what use the new lock." "$@"
}
# One row of the table. A spreadsheet runs a cell that starts with one of these signs, and a name can come from somebody else.
row() { comma=; for field; do printf '%s"%s"' "$comma" "$(printf %s "$field" | tr -d '\000-\037\177' | sed "s/^[=+@-]/'&/; s/\"/\"\"/g")"; comma=,; done; echo; }
# The name of the lock is behind the last comma of our sentence, for example "github.com accepts only old locks, such as X25519."
lock_in() { case $1 in *"TLS 1.2."*) echo TLS 1.2;; *" does not encrypt"*|*" switches encryption off"*) echo none;; *) printf '%s\n' "$1" | sed -n 's/, such as /, /; s/.* lock[^,]*, \([^,()]*\)\.$/\1/p';; esac; }
one_check() { # CHECK NAME [until DATE]
  shown_line "$1" "$2" "$3"
  case $3 in ''|"until "20[0-9][0-9]-0[1-9]-[0-3][0-9]|"until "20[0-9][0-9]-1[0-2]-[0-3][0-9]) ;; *) cannot "\"$first $second\" has an end that I do not know. Write: until 2027-06-30";; esac   # the end can be a part of a password
  case $3 in *-00|*-3[2-9]|*-02-3[01]|*-0[469]-31|*-11-31) cannot "\"$3\" is not a day.";;
    *-02-29) day=${3#until }; [ $((${day%%-*} % 4)) = 0 ] || cannot "\"$3\" is not a day.";; esac
  case $1:$2 in server:?*) check_server "$2";; image:[!-]*) check_image "$2";; ssh:[!-]*) check_ssh "$2";; esac
  cannot "\"$first $second\" is not a check that I know."
}

check_ssh() { # HOST, or options of ssh and HOST
  # An address of git, such as git@github.com:you/project.git, has a path at the end. ssh does not want it.
  n=$# said=ssh
  while [ "$n" -gt 0 ]; do
    word=$1; shift; n=$((n - 1))
    case $word in -*|*://*|*[=[]*|*@*:*:*) ;; *@*:*) word=${word%%:*};; esac
    set -- "$@" "$word"
    # An option can have a whole command in it, with a password. So show only the name of such an option.
    case $word in *[!!-~]*|*=*) word=${word%%[:=]*}; word=${word%%[!!-~]*}...;; *:*@*) word=${word%%:*}:...@${word##*@};; esac
    said="$said $word"
  done
  settings=$(ssh -G "$@" 2>"$tmp/why") || cannot "ssh does not understand: $said" "$(first_line <"$tmp/why")"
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
  case $theirs in *mlkem*|*sntrup*) ;; *) bad "ssh and $host use an old lock, $picked." "$host has only old locks." "$quantum_risk" "Fixes: $fixes";; esac
  # Find a line that this ssh understands and that gives a new lock. An ssh that does not know a name in it stops working.
  fix="put this line at the top of ~/.ssh/config."
  case $* in *[Kk]ex[Aa]lgorithms*) fix="use this in place of your own option.";; -F*|*" -F"*) fix="put this line at the top of your file for -F.";; esac
  for line in ^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com ^sntrup761x25519-sha512@openssh.com; do
    settings=$(ssh -o "KexAlgorithms=$line" -G "$@" 2>/dev/null) || continue
    case $(first_match "$(setting kexalgorithms)" "$theirs") in *mlkem*|*sntrup*) ;; *) continue;; esac
    bad "ssh and $host use an old lock, $picked." "$host has a new lock, so the fix is on your side." "$quantum_risk" \
      "Fix: $fix I tried it here." "  KexAlgorithms $line"
  done
  bad "ssh and $host use an old lock, $picked." "$host has a new lock, so the fix is on your side." "$quantum_risk" "Fixes: $fixes"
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

# Keep reports separate from stdout, which can contain a whole build log.
# Only a finished check writes an end record. A failed or interrupted job cannot replace a baseline.
start_report() {
  [ -n "$report" ] || return 0
  if [ -e "$report" ] || [ -L "$report" ]; then cannot "give me a new report file in a writable folder."; fi
  case $app in ''|*[!A-Za-z0-9_.+-]*) app="command";; esac
  (umask 077; set -C; printf 'peek-v1\t%s\t%s\t%s\t%s\n' "$operation" "${expected:--}" "$system" "$build" >"$report") 2>/dev/null ||
    cannot "give me a new report file in a writable folder."
}
destination() {
  while [ "${port#0}" != "$port" ]; do port=${port#0}; done
  target=$(printf '%s:%s' "${literal:-$host}" "$port" | tr '[:upper:]' '[:lower:]')
}
first_peer() { # answer group [side [coverage]]
  [ -n "$report" ] || return 0
  printf 'peer\t%s\t%s\t%s\t%s\t1\t%s\nend\t-\t%s\t1\n' "$app" "$target" "$1" "$2" "${3:--}" "${4:-complete}" >>"$report" ||
    cannot "I could not write the report."
}
check_app() { # The application supplies the group from its own completed connection.
  [ $# = 2 ] || cannot "give me a host and four hex digits from the app."
  case $1 in ''|*[!A-Za-z0-9_.:\[\]-]*) cannot "give just a host and optional port.";; esac
  address "$1" 443; destination
  [ -z "$expected" ] || [ "$target" = "$expected" ] || cannot "expected $expected but the app reported $target."
  case $2 in [0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]) ;; *) cannot "give four hex digits for the group.";; esac
  selected=$(printf %s "$2" | tr ABCDEF abcdef)
  start_report
  group=$(lock_name "$selected")
  case $(lock_age "$selected") in
    new) first_peer GOOD "$group"; good "the app reported $group for $target.";;
    old) first_peer BAD "$group"; bad "the app reported $group for $target.";;
    *) cannot "the app reported an unknown group or a draft for $target.";;
  esac
}
# Refuse partial files and different scopes. Each process and destination can have more than one group.
compare_reports() {
  [ -f "$1" ] && [ -f "$2" ] || cannot "give me two report files."
  case $1 in /*) before=$1;; *) before=./$1;; esac
  case $2 in /*) after=$2;; *) after=./$2;; esac
  awk -F '\t' "$ip_words"'
    function fail() { broken=1; exit 2 }
    FNR==1 {
      f++
      if (NF!=5 || $1!="peek-v1" || $2!~/^(run|all|image|app)$/) fail()
      if ($2=="image" && ($4!~/^[a-z0-9]+\/[a-z0-9_]+(\/[a-z0-9_.-]+)?$/ || $5!~/^sha256:[0-9a-f]+$/ || length($5)!=71)) fail()
      if ($2!="image" && ($4!="-" || $5!="-")) fail()
      $3=endpoint($3); if ($3=="") fail()
      scope=$2 FS $3 FS $4
      if (f==2 && scope!=first) fail()
      first=scope; expect=$3; image[f]=$5; mode=$2; next
    }
    ended[f] { fail() }
    $1=="end" {
      if (NF!=4 || $4!=count[f] || $3!="complete" || $2!=(mode=="all" ? "0" : "-")) fail()
      ended[f]=1; next
    }
    {
      if (NF!=7 || $1!="peer" || $2!~/^[A-Za-z0-9_.+-]+$/ || $3!~/^[A-Za-z0-9_.:-]+:[0-9]+$/ ||
          $4!~/^(GOOD|BAD)$/ || $5=="" || $6!~/^[1-9][0-9]*$/) fail()
      $3=endpoint($3); if ($3=="") fail()
      # Older versions could label a refusal as complete without a successful replay.
      if ($5=="refused" || $5=="unconfirmed") fail()
      count[f]+=$6
      if ($3==expect || expect=="-") met[f]=1
      k=$2 " " $3; keys[k]=1; seen[f,k]=1
      if (!has[f,k,$5]++) {
        groups[f,k]=groups[f,k] (groups[f,k] ? ", " : "") $5
        if (f==2 && !has[1,k,$5]) changed[k]=1
        kinds[f,k]++
      }
      if ($4=="BAD") { old[f,k]=1; if (f==2) bad=1 }
    }
    END {
      if (broken || f!=2 || !ended[1] || !ended[2] || !met[1] || !met[2]) exit 2
      if (mode=="image") print "Images: " image[1] " -> " image[2]
      for (k in keys) {
        if (!seen[2,k]) { status="MISSING"; missing=1 }
        else if (!seen[1,k]) status="ADDED"
        else if (old[1,k] && !old[2,k]) status="IMPROVED"
        else if (!old[1,k] && old[2,k]) status="REGRESSION"
        else status=(!changed[k] && kinds[1,k]==kinds[2,k] ? "UNCHANGED" : "CHANGED")
        print status, k, (groups[1,k] ? groups[1,k] : "-"), "->", (groups[2,k] ? groups[2,k] : "-")
      }
      exit (missing ? 2 : (bad ? 4 : 3))
    }' "$before" "$after" && result=0 || result=$?
  case $result in
    3) good "the current report has only new locks for the connections shown.";;
    4) bad "the current report still has old locks or plain traffic.";;
    *) cannot "reports differ in scope, lack a connection or are incomplete.";;
  esac
}

check_command() { # LABEL ADDRESS_OF_THIS_COMPUTER COMMAND...
  label=$1 here=$2; shift 2
  mode=proxy plain_web='' ssh_to=
  for word; do
    ! has_mark "$word" || mode=direct
    case $word in
      ssh://*) to=${word#ssh://}; to=${to%%/*}; who=${to%"${to##*@}"} to=${to##*@} number=
        case $to in *]) ;; *:*) number="-p ${to##*:} " to=${to%:*};; esac; case $who in *:*) who=${who%%:*}@;; esac
        ssh_to=$number$who$(printf %s "$to" | tr -d '[]');;
      *[!A-Za-z0-9._@-]*@*:*) ;; *@*:*) ssh_to=${word%%:*};; esac
  done
  if [ "$expected$report" ] && [ "$mode" = direct ]; then cannot "PEEK tests an offer only. Give the real destination."; fi
  start_report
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
      *\ http://*) wants=${wants#* }; address "${wants%% *}" 80; plain_web=yes;;
      *) nothing "$label";;
    esac
    destination
    if [ "$expected" ] && [ "$target" != "$expected" ]; then cannot "expected $expected but the first connection was $target."; fi
    if [ "$plain_web" ]; then
      first_peer BAD HTTP
      bad "$label talks to $host without any lock." "It uses plain HTTP, so anybody on the way can read it today."
    fi
  fi
  case $offered in
    unfinished) nothing "$label";;
    other) if [ "$http" = yes ]; then
        [ "$mode" != proxy ] || first_peer BAD HTTP
        bad "$label talks without any lock." "It uses plain HTTP, so anybody on the way can read it today."
      fi
      cannot "$label sent something that is not TLS.";;
  esac
  ours=$(list_age "$offered")
  [ "$ours" != unknown ] || cannot "$label offers only locks that I do not know."
  if [ "$mode" = direct ]; then
    [ "$ours" != new ] || good "$label offers post-quantum key exchange." "The server must select a post-quantum group."
    bad "$label did not offer a supported post-quantum group." "$quantum_risk" "Fixes: $fixes"
  fi
  if [ "$own_proxy" ]; then answer=proxy
  else answer=$(head -c "$(locks_in size "$d/hello")" "$d/hello" | ask "$host" "$port" "$offered"); split; fi
  # A server can pick only what the program offers.
  case " $offered tls1.2 refused unreachable proxy " in *" $answer "*) ;; *) answer=other;; esac
  replay="I replayed the first message from $label. $host chose to use"
  case $(lock_age "$answer") in
    new) selected=$(lock_name "$answer"); first_peer GOOD "$selected"
      good "$replay the new lock, $selected." "I stopped before the connection completed.$([ "$image" ] || echo ' For a whole command: sh peek.sh all')";;
    draft) cannot "$replay $(lock_name "$answer") of the new lock." "Many servers do not accept it any more, so update $label.";;
    old) selected=$(lock_name "$answer"); what="$replay an old lock$over, $selected.";;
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
        if [ "$(lock_age "$answer")" = new ]; then
          first_peer BAD refused "program side at least" partial
          bad "$label did not offer a supported post-quantum group." "$host refused the replay and accepted the new lock in a separate check." "$quantum_risk" "Fixes: $fixes"
        fi
      fi
      first_peer BAD unconfirmed "program side at least" partial
      bad "$label did not offer a supported post-quantum group." "$problem, so I did not check that side." "$quantum_risk" "Fixes: $fixes";;
  esac
  # Which side has to change?
  answer_to "$host" "$port" new
  case $answer in refused) theirs=old;; *) theirs=$(lock_age "$answer");; esac
  case $ours:$theirs in
    new:new) side=settings who="Both sides have the new one, but their settings put an old one first.";;
    new:old) side="server side" who="$label offers the new one. $host does not accept it.";;
    old:new) side="program side" who="$host accepts the new one. $label does not offer it.";;
    old:old) side="both sides" who="$label does not offer the new one, and $host does not accept it.";;
    new:*) side=unknown who="$label offers the new one. I could not find out if $host accepts it.";;
    *) side="program side at least" who="$label does not offer the new one. I could not find out if $host accepts it.";;
  esac
  first_peer BAD "$selected" "$side"
  bad "$what" "$who" "$quantum_risk" "Fixes: $fixes"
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
  [ $old = 0 ] || bad "$old of $((all + unknown)) tools $what failed the local check." "Check the TLS groups each client offers and the first method in your SSH settings." "$@" "$quantum_risk" "$how"
  [ $unknown = 0 ] || cannot "$all of $((all + unknown)) tools $what passed the local check. I could not check $unknown more."
  good "$all of $all tools $what passed the local check."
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

is_image() { case $(no_digest "$1") in *://*|*@*|*[?#=]*) return 1;; esac; }   # an address can hold a password, so do not show it
check_image() {
  image=$1; shift
  is_image "$image" || cannot "\"$(shown "$image")\" is not the name of an image."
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
    if [ "$report" ]; then
      # Some Podman versions lack the optional Variant field in their inspection template.
      meta=$($box image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}{{with .Variant}}/{{.}}{{end}}' "$image" 2>/dev/null) ||
        { [ "$box" = podman ] && meta=$($box image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}' "$image"); } ||
        cannot "cannot read the local image ID."
      image=${meta%% *} system=${meta#* } id=${image#sha256:}
      case $id in *[!0-9a-f]*) cannot "cannot read the image ID.";; esac
      [ "${#id}" = 64 ] && [ "$system" != "${system#*/}" ] || cannot "cannot read the image platform."
      build=sha256:$id
    fi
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
        $c = "-" if $c =~ /[\t\r\n]/;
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
    my $out = IO::Socket::IP->new(PeerHost => $host, PeerPort => $port, Timeout => 10, $host =~ /:/ ? (GetAddrInfoFlags => 0) : ());
    if (!$out) { note("$id.down", ""); syswrite $in, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"; exit }
    if ($tunnel) { syswrite $in, "HTTP/1.1 200 OK\r\n\r\n" }
    else { $head =~ s{^(\S+) http://[^/ ]*/?}{$1 /}; $head =~ s{\r\n(?:Connection|Proxy-[\w-]+):[^\r]*}{}gi;
      $head =~ s{\r\n}{\r\nConnection: close\r\n}; syswrite $out, $head }
    # In plain HTTP, pass on only the body that belongs to this request. The next request can be for another server.
    my $body = $head =~ /\r\nContent-Length:[ \t]*(\d+)/i ? $1 : 0;
    my $chunked = $head =~ /\r\nTransfer-Encoding:/i; my ($rest, $part) = (0, "");   # chunked: a size, that many bytes, and so on, until size 0
    my $leave = sub { kill KILL => getppid; exit };
    my $back = fork; my ($from, $dest, $name) = $back ? ($out, $in, "answer") : ($in, $out, "hello"); my $kept = 0;
    my $first = 1; my $prefix = "";
    while (sysread $from, my $bytes, 65536) {
      # Only mark the protocol. Never record a plain request, even when its method spans reads.
      if ($tunnel && !$back && defined $prefix) {
        $prefix .= substr($bytes, 0, 8192 - length($prefix));
        note("$id.http", "1") if $prefix =~ m{^(?:[A-Z][A-Z0-9_-]* [!-~]+ HTTP/1\.[01]|PRI \* HTTP/2\.0)\r?\n};
        undef $prefix if $prefix =~ /^[^A-Z]|\n/ || length($prefix) >= 8192;
      }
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
  start_report
  name=${1##*/}; case $name:$1 in env:*|sh:*|bash:*|*@*:*|*:*[:=]*) name="Your command";; esac   # with one of those marks, it can be a password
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
      exec { $ARGV[0] } @ARGV or print STDERR $ARGV[0] =~ /[:=\@]/ ? "Your command" : $ARGV[0], ": $!\n"; exit 127' "$d/command" "$@"
  ) <&3 3<&- & command=$!
  while :; do code=0; wait $command || code=$?; kill -0 $command 2>/dev/null || break; done
  # A Control-C can end the "wait" at the same moment as the command. Then ask for the exit code again.
  if [ "$code" = 130 ]; then again=0; wait $command 2>/dev/null || again=$?; [ "$again" = 127 ] || code=$again; fi
  # Look at least two more times. If a program of the command still runs in the background, give it some time to end.
  # An interactive program can use Control-C as input. Keep the interruption for a saved report.
  [ "$report" ] || stopped=''
  i=0 first='' running=0 slow=0; [ "$code" != 130 ] || stopped=yes
  while [ $i -lt "${wait}0" ] && [ -z "$stopped" ]; do
    read -r turn running slow 2>/dev/null <"$d/turn" || turn=0
    [ "$first" ] || first=$turn; [ "$turn" -lt $((first + 2)) ] || [ "$running" != 0 ] || break
    sleep 0.1; i=$((i + 1))
  done
  quit_group "$d/line" KILL

  # One line for each connection: the word, the program, the server and its lock. Then count the same lines.
  : >"$d/peers" || cannot "cannot prepare the results."
  : >>"$d/around"; for to in "$d/around" "$d"/*.to; do
    if [ "$to" = "$d/around" ]; then
      cat "$to"
      if [ "$report" ]; then
        awk -F '\t' "$ip_words"'NF==4 {
          dest=""
          if ($3~/^[A-Za-z0-9_.:%\[\]-]+:[0-9]+$/) {
            gsub(/[][]/,"",$3)
            dest=($3 ~ /%/ ? $3 : endpoint($3))
          }
          printf "%s\t%s\tSTOP\twent around me\t-\n", ($2~/^[A-Za-z0-9_.+-]+$/ ? $2 : "-"), (dest=="" ? "-" : dest)
        }' "$to" >>"$d/peers"
      fi
      continue
    fi
    [ -e "$to" ] || break
    id=${to%.to} who=; read -r host port how <"$to"; [ ! -s "$id.who" ] || who=$(awk 'NR == 1 { print $1 }' "$id.who")
    while [ "${port#0}" != "$port" ]; do port=${port#0}; done
    peer=$host:$port side=-
    case $host in *:*) if addr=$(ipv6 "$host"); then peer=$addr:$port; else : >"$id.down"; fi;; esac
    if { [ "$how" != CONNECT ] || [ -e "$id.http" ]; } && [ ! -e "$id.down" ]; then answer=BAD lock="no lock, plain HTTP"; [ "$port" = 80 ] || host=$host:$port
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
    if [ "$expected$report" ]; then
      case $who in ''|*[!A-Za-z0-9_.+-]*) who=-;; esac
      printf '%s\t%s\t%s\t%s\t%s\n' "$who" "$peer" "$answer" "${lock%%,*}" "$side" >>"$d/peers"
    fi
    printf '%s\t%s\t%s\t%s\n' "$answer" "${who:--}" "$host" "$lock"
  done | tr -cd '\011\012\040-\176' | sort | uniq -c | sort -k2,2 -k1,1nr >"$d/table"
  count() { awk -v word="$1" 'word == "" || $2 == word { n += $1 } END { print n + 0 }' "$d/table"; }
  all=$(count '') old=$(count BAD) unknown=$(count STOP)
  if [ "$all" -eq 0 ]; then
    [ -z "$report" ] || printf 'end\t%s\tpartial\t0\n' "$code" >>"$report"
    if [ "$expected" ]; then cannot "expected $expected but I did not see a connection." "Command exit code $code."; fi
    cannot "$name did not make a connection that I can see."
  fi
  printf '\n%s made %s connection%s:\n\n' "$name" "$all" "$([ "$all" = 1 ] || echo s)"
  while read -r times answer rest; do
    printf '  '; word "$answer"; [ "$answer" != BAD ] || printf ' '
    printf '%s\n' "$rest" | awk -F '\t' -v n="$times" '{ printf "  %-15s %-28s %s%s\n", $1, $2, $3, (n > 1 ? ", " n " times" : "") }'
  done <"$d/table"
  echo
  # After the child exits, an interrupt while we write a report must leave it without a complete footer.
  [ -z "$report" ] || trap 'exit 2' INT
  coverage=complete gap='' missing=''
  if [ "$expected" ] && ! awk -F '\t' -v dest="$expected" 'tolower($2)==dest && $3!="STOP" {found=1} END {exit !found}' "$d/peers"; then
    missing="expected $expected but I did not see a result for it."
  fi
  if [ "$stopped" ]; then gap="you stopped the command, so I may not have seen everything."
  elif [ "$code" != 0 ]; then gap="$name ended with code $code, so I may not have seen everything."
  elif [ "$turn" -lt $((first + 2)) ] || [ "$slow" -ge 6 ]; then gap="this computer is too busy, so I may not have seen everything. Try it again later."
  elif [ "$running" != 0 ]; then gap="$name ended, but a program that it started still runs, so I may not have seen everything."
  elif [ -e "$d/blind" ]; then gap="$name started a program that hides its connections from me. A program does that if it runs as another user, for example with sudo."
  elif [ "$unknown" != 0 ]; then gap="I could not check $unknown of $all connections."
  fi
  [ -z "$gap$missing" ] || coverage=partial
  if [ "$report" ]; then
    sort "$d/peers" >"$d/sorted" || cannot "cannot sort the report."
    awk -F '\t' -v total="$all" -v coverage="$coverage" '
      function send() { if (n) printf "peer\t%s\t%s\t%s\t%s\t%d\t%s\n", prog, dest, state, group, n, side }
      $0!=last { send(); n=0; last=$0; prog=$1; dest=tolower($2); state=$3; group=$4; side=$5 }
      { n++ }
      END { send(); if (coverage=="complete" && NR!=total) exit 1 }' "$d/sorted" >>"$report" || cannot "the report is incomplete."
    printf 'end\t%s\t%s\t%s\n' "$code" "$coverage" "$all" >>"$report" || cannot "cannot finish the report."
  fi
  if [ "$missing" ]; then cannot "$missing" "$gap"; fi
  if [ "$old" != 0 ]; then
    [ -z "$gap" ] || printf 'Incomplete: %s\n' "$gap" | no_password
    bad "$old of $all connections lacked post-quantum key exchange." "$quantum_risk" "Fixes: $fixes"
  fi
  [ -z "$gap" ] || cannot "$gap"
  good "the first server reply selected a post-quantum group on each observed connection." "I can miss a program that ignores the proxy, and a service such as Docker."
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
  function known(platform) { gsub(/["\047]/, "", platform); return platform !~ /[$]/ ? platform : platform ~ /^[$][{]?(BUILD|TARGET)PLATFORM[}]?$/ ? "" : "unknown" }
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
    platform = known(platform); if (platform == "") platform = "-"; else if (platform ~ /[^A-Za-z0-9\/._-]/) platform = "unknown"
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
    exit odd || held != "" }' <"$1"   # awk takes a file name with a "=" as a setting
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

# A command or a path in a Dockerfile can have a password in any form. So in a change that we show, each step but FROM has only its images.
no_secrets() {
  no_password | awk '/^[-+]/ { gsub(/\?[^ \t}]*/, "?...") } /^[-+][^A-Za-z#]*[Ff][Rr][Oo][Mm][ \t]/ || !/^[-+]/ { print; next } {
    match($0, /^.[ \t]*/); line = substr($0, 1, RLENGTH); n = split(substr($0, 2), word); i = 1
    if (word[1] !~ /^--/) { line = line word[1]; i = 2 }   # RUN or COPY. If FROM is on the line before, it is the image
    for (; i <= n && word[i] ~ /^--[^"]*$/; i++) { one = word[i]; list = "," substr(one, 9)   # with quotes, a value can have a space
      if (one ~ /^--mount=/ && match(list, /,[Ff][Rr][Oo][Mm]=[^,]*/))   # a path can have "=from=" too
        one = "--mount=" (RSTART > 1 ? "...," : "") substr(list, RSTART + 1, RLENGTH - 1) (RSTART + RLENGTH <= length(list) ? ",..." : "")
      else if (one !~ /^--from=/) sub(/=.*/, "=...", one)
      line = line (i > 1 ? " " : "") one }
    print line (i > n ? "" : " ...") }'
}
check_fix() { # DOCKERFILE|IMAGE
  [ -f "$1" ] || is_image "$1" || cannot "\"$(shown "$1")\" is not the name of an image."
  if [ -f "$1" ]; then images_in "$1"; else echo "$1 $1"; fi >"$tmp/images" ||
    cannot "I cannot read $1." "It has an \"# escape\" line, it sets TARGETPLATFORM itself, or its last line ends with a \"\\\"."
  [ -s "$tmp/images" ] || cannot "I found no FROM line in $1."
  # awk ends each line. If only the new file had an end after its last line, that line would look like a change.
  [ ! -f "$1" ] || { awk 1 <"$1" >"$tmp/old" && cp "$tmp/old" "$tmp/new"; } || cannot "I cannot write to $tmp. Is the disk full?"
  olds=0 fixed=0 better=0 unknown=0
  while read -r now text platform <&4; do
    is_image "$now" || { unknown=$((unknown + 1)); printf '  '; word STOP; printf '  "%s" is not the name of an image.\n' "$(shown "$now")"; continue; }
    case $platform in -) platform=;;
      unknown) unknown=$((unknown + 1)); printf '  '; word STOP; printf '  %s: I cannot tell its platform, so I do not know which one to check.\n' "$now"; continue;;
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
    awk -v last="FROM $wanted" 'NR == 1 { sub(/^\357\273\277/, "") } toupper($1) == "FROM" { exit } { print } END { print last }' "$tmp/old" >"$tmp/try"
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
  if [ -f "$1" ] && ! cmp -s "$tmp/old" "$tmp/new"; then color=; [ ! -t 1 ] || [ "${NO_COLOR:-}" ] || color=yes
    # Show only the lines that change. The next line can be the second half of a password.
    echo; diff -U0 "$tmp/old" "$tmp/new" | plain | no_secrets | awk -v file="$1" -v color="$color" '
      NR < 3 { $0 = substr($0, 1, 4) file } { c = /^-/ ? 31 : /^[+]/ ? 32 : 0 }
      { print (c && color ? "\033[" c "m" $0 "\033[0m" : $0) }'
    # Names of the old system, and packages with a version in their name, can stop the build. Show only that name, because the line can have a password.
    lines=$(awk 'tolower($0) !~ /^[ \t]*(#|from )/ && match($0, /buster|bullseye|bookworm|jammy|noble|python3\.[0-9]+|php[78]\.[0-9]+|openjdk-[0-9]+/) {
      print "  line " NR ": " substr($0, RSTART, RLENGTH) }' "$tmp/new")
    [ ! "$lines" ] || printf '\n%s\n%s\n' "Look at these lines too. They can belong to the old system:" "$lines"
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

# Read each version of each file in a git repo, and print one line for each file with a lock: KIND, name, lock, day.
# A file of today is old, same, rotate, kept, was, other, unsure, early, moved or good. One that went away is left or lost. The shell part below has their sentences.
# Other lines are about the whole repo: gone, short, modules, lfs and remote. The last line is "end". No part of this uses a key or opens a file.
# shellcheck disable=SC2016
locked_files='
  my ($dir, $since, $room) = @ARGV; my $code = 3; binmode STDOUT;
  # Somebody else can write the settings of a repo. A setting can start a program or hide a file. It can also give git a file that never ends,
  # and then git takes all the memory of the computer. So the ones that matter are fixed here.
  delete @ENV{grep { /^GIT_/ && !/^GIT_(CONFIG|EXEC_PATH)/ } keys %ENV};
  @ENV{qw(GIT_NO_LAZY_FETCH GIT_ALLOW_PROTOCOL GIT_NO_REPLACE_OBJECTS GIT_GRAFT_FILE GIT_OPTIONAL_LOCKS)} = (1, "none", 1, "/dev/null", 0);
  my @git = ("git", "-C", $dir, "--no-pager", map { ("-c", $_) }
    qw(core.fsmonitor=false core.commitGraph=false log.showSignature=false log.showRoot=true log.diffMerges=separate log.mailmap=false diff.relative=false diff.orderFile=/dev/null));
  # Give each part of what git prints to a small function. If git fails, its own words are in our standard error.
  sub git { my ($end, $do, @words) = @_;
    open my $from, "-|", @git, @words or exit $code; binmode $from; local $/ = $end;
    while (defined(my $part = <$from>)) { chomp $part; $do->($part) }
    close $from or exit $code }
  sub row { print join("\t", map { (my $t = $_) =~ s/([^ -~])/sprintf "\\%03o", ord $1/ge; $t } @_), "\n" }   # odd characters as git shows them

  # ---- Which locks does one file have? Each way to lock a file adds what it finds to the list: old, new, or other if we cannot judge it.
  # Each pattern has a limit, or it stops where the next one can start. Without that, a file of 1 MB can keep us busy for hours.
  my ($on, @seals, @keys, @blocks);
  my $sops_base = qr/RU5DW0FFUzI1Nl9HQ00s|VOQ1tBRVMyNTZfR0NNL|FTkNbQUVTMjU2X0dDTS/;   # "ENC[AES256_GCM," in base64, for each place in a group of 3 bytes
  my $code_text = qr/[A-Za-z0-9+\/]{40}|(?:[A-Za-z0-9+\/]{4,39}\s{1,99}){9}|(?:[A-Za-z0-9+\/]{1,39}\s{1,99}){20}/;   # the start of a real block, also in short lines, and not only words about one
  my $pointer = qr/^version (?:https:\/\/(?:git-lfs|hawser)\.github\.com\/spec\/v1|http:\/\/git-media\.io\/v\/2)\s/;   # a file in Git LFS, with its new and its two old names
  sub found { my ($age, $name) = @_; $on->{$age}{$name} = 1 }
  sub unbase { my $t = $_[0]; my $out = ""; $t =~ tr{A-Za-z0-9+/}{}cd; $t =~ tr{A-Za-z0-9+/}{ -_};   # some systems have no MIME::Base64
    $out .= unpack "u", chr(32 + int(length($1) * 3 / 4)) . $1 while $t =~ /(.{1,60})/gs; $out }
  sub age { # the start of a file that age locked. There, each line with "->" is one lock
    my ($lines, $mark) = $_[0] =~ /^age-encryption\.org\/v1\r?\n(.*?)\n---(?: ([\w+\/]{43}))?/s; my $n = 0;
    push @blocks, "age $mark" if $mark;   # one file can have several of these. Each time that age locks a password, this mark is another one
    for (($lines // "") =~ /^-> (\S+)/mg) {   # the names are from "age-inspect" of age 1.4
      next if /-grease$/; $n++;
      if (/^mlkem768(x25519|p256tag(v2)?)$/) { found(new => "ML-KEM") }
      elsif (/^(X25519|ssh-ed25519|ssh-rsa|piv-p256|p256tag(v2)?|tpm-ecc|tlock|ledger-k256)$/) { found(old => $_) }
      elsif ($_ eq "scrypt") { found(new => "a passphrase") }
      else { found(other => "age with $_") }
    }
    $n or found(other => "an age file that I cannot read") }
  sub age_text { # the same file as text: in YAML, behind the "#" of a comment, or in one long string
    my $text = $_[0]; my $at = 0;
    # Each block must start with the right words. If one does not, somebody can still repair and open it
    for ($text =~ /-----BEGIN AGE ENCRYPTED FILE-----.{0,300}?($code_text)/sg) { /^YWdlLWVuY3J5cHRpb24ub3Jn/ or found(other => "an age file that I cannot read") }
    (my $joined = $text) =~ tr/ \t\r\n//d; my $n = () = $joined =~ /YWdlLWVuY3J5cHRpb24ub3Jn/g; $n -= () = $text =~ /YWdlLWVuY3J5cHRpb24ub3Jn/g;
    found(other => "an age file that I cannot read") if $n;   # the first words go over two lines
    while (($at = index $text, "YWdlLWVuY3J5cHRpb24ub3Jn", $at) >= 0) {
      my $near = $at < 99 ? $at : 99; my $before = substr $text, $at - $near, $near;
      $before =~ s/.*\n//s or $at == $near or $before = "";   # only what is on the same line
      pos $text = $at; my $lines = "";
      $lines .= $1 while $text =~ /\G(?:[^\S\n]*\n(?:\Q$before\E|\s*))?([A-Za-z0-9+\/]+)/gc;
      $at = pos $text; age(unbase($lines));
    } }
  sub pgp { # the start of a PGP message. It has one part for each key that opens it, and the part has the number of the kind of key
    my $raw = $_[0]; my ($n, $at) = (0, 0);
    while (substr($raw, $at, 6) =~ /^(?:\xc1(?:([\x00-\xbf])|([\xc0-\xdf].)|\xff(.{4}))|\x84(.)|\x85(..)|\x86(.{4}))/s) {
      my $size = defined $2 ? (ord($2) - 192) * 256 + ord(substr $2, 1) + 192 : unpack "N", substr "\0\0\0" . ($1 // $3 // $4 // $5 // $6), -4;
      my $part = substr $raw, $at + $+[0], $size; $at += $+[0] + length $part; $n++;
      my $kind = $part =~ /^\x03.{8}(.)/s ? ord $1 : 0;
      found($kind =~ /^(8|35|36)$/ ? (new => "ML-KEM") : $kind =~ /^(1|2|3|16|18|25|26)$/ ? (old => "PGP") : (other => "PGP"));
    }
    # After the keys comes the locked text. If something else comes, it can be one more key in a form that we do not know
    $n && substr($raw, $at, 1) =~ /[\xd2\xd4\xc9\xa4-\xa7]/ or found(other => "PGP") }
  sub sops_keys { # SOPS seals the values with an inner key. For each lock, the part "sops" has a copy of that key with the name "enc"
    my ($text, $n) = ($_[0], 0); my $start = $text =~ /(?:^[^\S\n]*|[{,]\s*)["\x27]?(?:sops["\x27]?\s*:|\[sops\]|sops_)/m ? $-[0] : 0;
    my $keys = substr $text, $start; $text = substr $text, 0, $start;
    $keys =~ s{(?:\b|_)enc["\x27]?\s*[:=]\s*(?:[|>][-+\d]*\s+)?["\x27]?(-----BEGIN ([A-Z ]+)-----[^-]*+(?:-(?!----)[^-]*+)*+-----END|[^\s"\x27,\}]*)}{
      my ($copy, $kind, $all) = ($1, $2 // "", $&);
      if ($copy =~ /^ENC\[/) { $all } else {
        $n++; $copy =~ s/^-----.*?-----|-----END$//sg; $copy =~ s/^.*?\n\s*\n//s if $kind =~ /^PGP/;
        if ($kind =~ /^AGE/) { age(unbase($copy)) } elsif ($kind =~ /^PGP/) { pgp(unbase($copy)) } else { found(other => "a key of a cloud, or one that I do not know") }
        $copy =~ s/\s+//g; push @keys, "key " . substr $copy, -80 if length $copy > 40; "" } }gse;
    $n or found(other => "SOPS without its keys");
    # With groups, one old key can be only a part of what opens the file
    if ($on->{old} && ($on->{new} || $on->{other}) && $keys =~ /key_groups|shamir_threshold/ && $keys !~ /shamir_threshold["\x27]?\s*[:=]\s*["\x27]?1\b/) {
      $on = { other => { "groups of old and new keys" => 1 } } }
    "$text$keys" }
  sub locks { my ($raw, @names) = @_; ($on, @seals, @keys, @blocks) = ({});
    $raw =~ tr/\0//d if $raw =~ /^(\xff\xfe|\xfe\xff)/;   # Windows can write two bytes for each letter
    age($raw) if $raw =~ /^age-encryption\.org\//;
    # An age file can also be inside another one, such as a tar file. In a text about age, the lines after the locks are readable
    while ($raw =~ /(?<=.)age-encryption\.org\/v\d[^\n]{0,99}\n(?=-> )/sg) { my $first = $-[0];
      1 while $raw =~ /\G(?:-> [^\n]*|[\w+\/]*=*\r?)\n/gc;
      $raw =~ /\G--- [\w+\/]{43}[^\n]*\n(.{32})/sgc or next; my $end = $-[1];
      age(substr $raw, $first, $end - $first) if $1 =~ /[^\t\r\n -~]/ }
    found(other => "git-crypt") if $raw =~ /^\0GITCRYPT\0/;
    # The first byte of a PGP file says what it is. A file with only a public key is not a locked one
    my $byte = ord $raw; my $sort = $byte & 64 ? $byte & 63 : ($byte & 63) >> 2;
    found(other => "PGP") if $byte > 127 && $sort =~ /^(1|3|9|18)$/ && grep { /\.(gpg|pgp|secret)$/i } @names
      or $raw =~ /^[\x8c\xc3].(?:\x04[\x01-\x0d]|\x05[\x01-\x0d][\x01-\x03]|\x06.[\x01-\x0d][\x01-\x03].)(?:[\x00\x01\x03][\x01-\x0e]|\x04)/s   # with a passphrase
      or $raw =~ /^(?:\x84.|\x85..|\x86.{4}|\xc1(?:[\x00-\xbf]|[\xc0-\xdf].|\xff.{4}))(?:\x03.{8}|\x06(?:\x15\x04.{20}|\x21\x06.{32}|\x00))[\x01-\x03\x08\x10\x12\x19\x1a\x23\x24]/s;
    found(other => "S/MIME") if $raw =~ /^\x30.{1,5}\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x03/s;
    found(other => "a file in Git LFS") if $raw =~ $pointer && grep { /\.(age|asc|gpg|pgp|enc|sops|eyaml|ejson|env)\b|secret/i } @names;

    # From here on, it is about text. In JSON, "\n" is the end of a line, "\/" is a "/", and "\u002B" is a "+".
    # Kubernetes can put a whole locked file into base64
    (my $text = $raw) =~ s/(?<!\\)\\++[nr]/\n/g; $text =~ s/(?<!\\)\\++\//\//g; $text =~ s/(?<!\\)\\++u00([2-7][0-9A-Fa-f])/chr hex $1/ge;
    $text .= "\n" . unbase($1) while $raw =~ /(LS0tLS1CRUdJTiB(?:BR0Ug|QR1Ag)[A-Za-z0-9+\/\s]+)/g;
    (my $joined = $raw) =~ tr/ \t\r\n//d;   # the base64 can be on one line, or on many
    if ($joined =~ $sops_base) { while ($raw =~ /(?<![\w+\/])([\w+\/]{40,}+(?:\s{1,99}+[\w+\/]{40,}+)*+(?:\s{1,99}+[\w+\/]++)?+)/g) {
      my $more = unbase($1); $text .= "\n$more" if $more =~ /ENC\[AES256_GCM,/ } }
    # A text about SOPS has short examples. In a real value, the random start value (iv) alone has more than 40 letters
    @seals = $text =~ /ENC\[AES256_GCM,data:[^,\]]*,(iv:[\w+\/=]{40,}+(?:,tag:[\w+\/=]*+)?)[^\]\[]*+\]/g; if (@seals) { my @before = @blocks; $text = sops_keys($text); @blocks = @before }
    if ((() = $text =~ /-----BEGIN (?:AGE|PGP)/g) > 1000) { found(other => "it has more than 1,000 locks") }   # else this can take minutes
    else { age_text($text); found(other => "PGP") if $text =~ /-----BEGIN PGP MESSAGE.{0,300}?$code_text/s }
    for ($text =~ /ENC\[([A-Z]\w+),[A-Za-z0-9+\/]{20}/g) { found($_ eq "PKCS7" ? (old => "RSA of eyaml") : (other => "eyaml with $_")) }
    found(other => "S/MIME") if $text =~ /(?<!PKCS7,)MI[A-Q][\w+\/]{0,8}(?:YJKoZIhvcNAQcD|BgkqhkiG9w0BBwOg|GCSqGSIb3DQEHA6)/;
    found(old => "secp256k1 of dotenvx") if $text =~ /(?:["\x27]|=[ \t]*)encrypted:/ && $text =~ /^DOTENV_PUBLIC_KEY|(?:["\x27]|=[ \t]*)encrypted:B[A-Za-z0-9+\/]{100}/m;
    found(old => "X25519 of ejson") if $text =~ /EJ\[1:[A-Za-z0-9+\/]{40,}=*:[A-Za-z0-9+\/]{30,}=*:/;
    # A README, or the file that teaches Kubernetes the word SealedSecret, has the same words but no locked value
    if ($text =~ /kind["\x27]?\s*:\s*["\x27]?SealedSecret\b/ && $text =~ /encryptedData["\x27]?\s*:/ && grep { tr/A-Za-z0-9+\/// > 189 && /[A-Z]/ } $text =~ /(?:[A-Za-z0-9+\/]{20,}+\s{0,99}+)+[A-Za-z0-9+\/]*/g) {
      found(old => "RSA of Sealed Secrets") }
    elsif ($text =~ /(?<![\w+\/=])Ag[A-D](?!AA)[A-Za-z0-9+\/]{680}/) { found(other => "a value that looks like Sealed Secrets") }
    %$on ? $on : undef }
  my $sign = qr/ENC\[[A-Z]\w+,[\w+\/:]{20}|EJ\[1:|SealedSecret\b|BEGIN (?:AGE|PGP MESSAGE)|age-encryption\.org|YWdlLWVuY3J5cHRpb24|LS0tLS1CRUdJTiB|$sops_base|(?:["\x27]|=[ \t]*)encrypted:|\bAg[A-D][A-Za-z0-9+\/]{80}/;

  # ---- Which versions of which files are there?
  # The function gets: the mode, the version, how it changed, the name, the day, the version before it, the commit, and how many parents that has.
  sub versions { my ($do, @from) = @_; my ($day, $entry, $commit, @parents);
    git("\0", sub { my $part = $_[0];
      if ($entry) { my $old = pop @$entry; $do->(@$entry, $part, $day, $old, $commit, scalar @parents); undef $entry }
      elsif ($part =~ /^\n?\x01(\w+) ([\w ]*),(.*)/s) { ($commit, @parents) = ($1, split " ", $2); $day = $3 =~ /(\d{4}-\d\d-\d\d)/ ? $1 : "an unknown day" }
      elsif ($part =~ /^\n?:\d+ (\d+) (\w+) (\w+) (\w)/) { $entry = [$1, $3, $4, $2] }
      elsif ($part =~ /\S/) { exit $code }
    }, qw(log -z --raw -m --no-abbrev --no-renames --no-color --no-show-signature --no-ext-diff --no-textconv --ignore-submodules=none --date=short), "--format=%x01%H %P,%cd", @from, "--") }
  git("\n", sub {}, "rev-parse", "--verify", "HEAD^{commit}");
  git("\n", sub { row("short", 1) if $_[0] ne "false" }, "rev-parse", "--is-shallow-repository");
  $code = 4; git("\n", sub { $since = $_[0] }, "rev-parse", "--verify", "$since^{commit}") if $since ne "";
  $code = 5; my (%names, %seen, %now, %rest, %gone, @all, $modules);
  versions(sub { my ($mode, $id, $how, $name, $day) = @_;
    $modules = 1 if $mode eq "160000"; return if $mode eq "160000" || $how eq "D" || $seen{"$id $name"}++;
    push @{$names{$id}}, $name; push @all, [$id, $name, $day] }, "--all");
  git("\0", sub { my ($mode, $sort, $id, $name) = $_[0] =~ /^(\d+) (\w+) (\w+)\t(.*)/s or exit $code;
    $modules = 1 if $sort eq "commit"; return if $sort ne "blob"; $now{$name} = $id;
    if (!$seen{"$id $name"}++) { push @{$names{$id}}, $name; push @all, [$id, $name, "today"] } }, "ls-tree", "-r", "-z", "--full-tree", "HEAD");
  # A tag can point at a file directly, and git log does not show that one. This list has everything that the repo keeps.
  # So it also has each file that we saw before. If not, git broke off without a word.
  my ($listed, $heard) = (0, 0);
  git("\n", sub { my ($gone, $id, $name) = $_[0] =~ /^(\??)(\w+)(?: (.*))?/s or return; $listed++ if $names{$id};
    if ($gone) { $gone{$id} = 1 } elsif (defined $name && !$names{$id}) { $rest{$id} = $name } }, "rev-list", "--objects", "--missing=print", "--all");
  $listed == keys %names or exit $code;
  sub ask { open my $list, ">", "$room/ids" or exit $code; print $list map { "$_\n" } @_; close $list or exit $code; open STDIN, "<", "$room/ids" or exit $code }
  if (%rest) { ask(sort keys %rest); git("\n", sub { my ($id, $sort) = split " ", $_[0]; $heard++; $gone{$id} = 1 if $sort eq "missing"; return if $sort ne "blob";
    my $name = $rest{$id} eq "" ? "a file behind a tag" : $rest{$id}; push @{$names{$id}}, $name; push @all, [$id, $name, "an unknown day"] }, "cat-file", "--batch-check") }
  $heard == keys %rest or exit $code;

  my (%lock, %seals, %values, %blocks, %keys, %number, %left, %away); my $most = 2_000_000; $left{$_->[0]} = 1 for @all;
  sub numbers { [map { $number{$_} //= keys %number } @_] }   # a number needs less memory than a long text
  ask(sort keys %left); open my $from, "-|", @git, "cat-file", "--batch" or exit $code; binmode $from;
  while (my $line = <$from>) {
    my ($id, $sort, $size) = split " ", $line; delete $left{$id};
    if ($sort ne "blob") { $sort eq "missing" or exit $code; $gone{$id} = 1; next }
    my $text = ""; $size -= read($from, $text, $size <= $most ? $size : $most / 2) // 0; my ($big, $edge) = (0, substr $text, -200);
    if ($size) { # a big file. The locks of age are at its start, and those of SOPS at its end. So for the rest, only look if there can be one
      $big = $text =~ $sign;
      while ($size > 0) { my $n = read $from, my $more, $size < $most ? $size : $most or last; $size -= $n; $big ||= "$edge$more" =~ $sign; $edge = substr $more, -200 }
    }
    exit $code if $size; read $from, my $end, 1;
    locks($text, @{$names{$id}}); found(other => "a lock in a file over 2 MB") if $big && !$on->{old} && $text !~ /^age-encryption\.org\//;
    $away{$id} = 1 if $text =~ $pointer; next if !%$on; $lock{$id} = $on;
    $seals{$id} = numbers(@seals); $keys{$id} = numbers(@keys); $values{$id} = numbers(map { (split /,/)[0] } @seals); $blocks{$id} = numbers(@blocks) if @blocks;
  }
  close $from or exit $code; exit $code if %left;

  # ---- What do the locks of the past open? If two versions have one seal in common, or one copy of a key, they have the same inner key.
  # Then an old lock on one of them opens the other one too, also over several steps. So put them in one group.
  my (%up, %opens, %last, %old, %before, %again, %then, %later, @steps);
  if ($since ne "") { # COMMIT: the user says that all passwords changed after this one
    git("\n", sub { $later{$_[0]} = 1 }, "rev-list", "--ancestry-path", "--all", "^$since");   # the commits that have COMMIT in their past
    versions(sub { my ($id, $name) = @_[1, 3]; $again{"$id $name"} = 1 if $lock{$id} }, "--all", "^$since");   # an old file can come back, as it was
    versions(sub { my ($id, $name, $from, $commit) = @_[1, 3, 5, 6]; $before{"$id $name"} = 1 if $lock{$id}; $then{$commit} = 1 if $lock{$id} || $lock{$from} }, $since);
    versions(sub { my ($id, $name, $from, $commit, $parents) = @_[1, 3, 5, 6, 7]; push @steps, [$commit, $parents, $from, $id, $name] if $lock{$id} || $lock{$from} }, "--date-order", "--all");
  }
  sub top { my $t = $_[0]; while (defined $up{$t}) { my $next = $up{$t}; $up{$t} = $up{$next} if defined $up{$next}; $t = $next } $t }
  sub group { my ($first) = (@{$seals{$_[0]}}, @{$keys{$_[0]}}); defined $first ? top($first) : "none" }
  for my $id (keys %lock) { my $first = group($id); for (@{$seals{$id}}, @{$keys{$id}}) { my $t = top($_); $up{$t} = $first if $t ne $first } }
  sub names { join ", ", sort keys %{$_[0]} }
  for (@all) { my ($id, $name, $day) = @$_; my $has = $lock{$id} or next;
    for my $age (grep { $has->{$_} } "old", "other") {
      $opens{group($id)}{$age} = names($has->{$age}) if group($id) ne "none"; $old{$name} = 1;
      next if $before{"$id $name"} && !$again{"$id $name"};
      $last{$age}{$name} = [names($has->{$age}), $day] if !$last{$age}{$name} || $day gt $last{$age}{$name}[1];
    } }

  # ---- With COMMIT, a GOOD needs more: an old lock must not open the inner key of today in a way that the seals do not show.
  # A new list of keys and all new values can come in one commit. Then not one seal is the same, but the inner key can be.
  # "sops rotate" shows itself: it makes a new inner key, and each value keeps its random start value (iv). So the same iv in another group
  # means that this group is newer, and its inner key was new on that day. Without that sign, two versions of a file can have the same inner key.
  my (%first, %fresh, %beside, %known, %near, %at, %went, %came, %maybe, %held, $time);
  sub differ { my %iv = map { $_ => 1 } @{$values{$_[0]}}; scalar grep { $iv{$_} } @{$values{$_[1]}} }   # only for versions of two groups
  while (@steps) { # one commit at a time, and the oldest one first
    my $commit = $steps[-1][0]; my (@now, %times); push @now, pop @steps while @steps && $steps[-1][0] eq $commit; $time++;
    $times{$_->[4]}++ for @now; my @new = grep { $lock{$_->[3]} && group($_->[3]) ne "none" } @now;
    for (@new) { my ($parents, $id) = @$_[1, 3]; my $g = group($id); next if ($first{$g} //= $time) < $time;
      if (grep { $known{$_} } @{$values{$id}}) { $fresh{$g} = 1 } elsif (!$later{$commit}) { $beside{$g} = 1 }
      else { push @{$came{"$commit^$_"}}, $g for 1 .. $parents } }
    # In one commit, an old file can get another name, and another file can take its old name. So its inner key can be in each version that is new there.
    my $spot = "commit $time"; $near{$spot}{$_} = 1 for grep { $first{$_} == $time && !$fresh{$_} } map { group($_->[3]) } @new;
    for (@new) { my ($parents, $from, $id, $name) = @$_[1 .. 4]; my $g = group($id); $known{$_} = 1 for @{$values{$id}};
      next if !$lock{$from} || $times{$name} < $parents;   # a merge that took the file of one parent is not a new step
      my $h = group($from); next if $h eq "none" || $h eq $g || differ($from, $id); $near{$h}{$spot} = 1;
      next if $first{$g} == $first{$h} ? $fresh{$g} && $fresh{$h} : $fresh{$first{$g} > $first{$h} ? $g : $h};
      $near{$g}{$h} = $near{$h}{$g} = 1 }
    for (@now) { $went{$_->[4]}{$then{$commit} ? "then" : "later"} = 1 if $lock{$_->[2]} && !$lock{$_->[3]} }
  }
  # An old file can stay for a while after COMMIT. So a new file can be a copy of each file that was there just before it.
  for my $there (sort keys %came) { git("\0", sub { my ($id) = $_[0] =~ /^\d+ blob (\w+)\t/ or return;
    if ($lock{$id}) { $near{group($id)}{$_} = 1 for @{$came{$there}} } }, "ls-tree", "-r", "-z", "--full-tree", $there) }
  if ($since ne "") {
    my (%old_group, @groups);
    for (@all) { my ($id, $name) = @$_; next if !$lock{$id}; my $g = group($id);
      $went{$name}{later} = 1 if !$went{$name} && !($now{$name} && $lock{$now{$name}});   # only another branch or a tag has it
      next if $g eq "none"; $at{$g}{$name} = 1; $old_group{$g} = 1 if $before{"$id $name"} }
    # A file that went away can come back with another name. So its inner key can be in each file that came with it or after it,
    # but not if it went away before COMMIT and the other file came after that.
    @groups = grep { !$fresh{$_} && !$opens{$_} } keys %at; my @todo = grep { $at{$_} } keys %opens;
    # Somebody can also copy an old file and change all of the copy in the same commit. Git does not show that. So before COMMIT, and on a branch
    # beside it, the inner key of the first old file can be in each file that came with it or after it.
    my ($oldest) = sort { $a <=> $b } map { $first{$_} // 0 } @todo;
    # Git does not show when a file behind a tag came, so that one can be a copy too.
    push @todo, grep { !$opens{$_} && !$maybe{$_}++ } (grep { !$fresh{$_} && $first{$_} >= $oldest } keys %beside), grep { !defined $first{$_} } keys %at if @todo;
    while (defined(my $g = shift @todo)) { my @next = keys %{$near{$g} || {}};
      for my $name (grep { $went{$_} } keys %{$at{$g}}) { @groups = grep { !$maybe{$_} } @groups;
        push @next, grep { ($first{$_} // 0) >= ($first{$g} // 0) && ($went{$name}{later} || $old_group{$_} || $at{$_}{$name}) } @groups }
      for (@next) { push @todo, $_ if !$opens{$_} && !$maybe{$_}++ }
    } }
  # Did each value change since COMMIT, and after "sops rotate"? If one did not, it keeps its iv.
  sub parts { my ($id) = @_; ($id, map { "value $_" } @{$values{$id}}, @{$blocks{$id} || []}) }
  my $away = grep { $went{$_} } keys %old;
  for (@all) { my ($id, $name) = @$_; next if !$lock{$id}; my $g = group($id); my @its = parts($id);
    if ($before{"$id $name"}) { $held{$old{$name} ? "kept" : "moved"}{$_} = 1 for @its }
    if ($opens{$g} || $maybe{$g}) { $held{early}{$_} = 1 for @its } }
  my @today = map { [$now{$_}, $_] } sort keys %now;
  # With COMMIT, another branch can still have the old inner key or an old password. So also judge the last version of each file there.
  # An old lock there already gets the line "was" or "left", so this is only about files with new locks.
  my %other; for (@all) { my ($id, $name) = @$_; my $has = $lock{$id};
    $other{"$id $name"} = 1 if $since ne "" && $has && !$has->{old} && !$has->{other} && ($now{$name} // "") ne $id && !($before{"$id $name"} && !$again{"$id $name"}) }
  # A merge can keep the file of this branch. Then the other branch still has its own one, also after the merge. But if the merge took that file,
  # it is an older version of ours. A tag does not move, so the ones behind us are history too.
  if (%other) { my (%merged, %ours); git("\n", sub { $merged{$_[0]} = 0 }, "for-each-ref", "--no-merged=HEAD", "--format=%(refname)");
    git("\n", sub { $merged{$_[0]} = 1 }, "for-each-ref", "--merged=HEAD", "--format=%(refname)", "refs/heads", "refs/remotes");
    versions(sub { $ours{"$_[1] $_[3]"} = 1 }, "--first-parent", "HEAD");
    for my $tip (sort keys %merged) { (my $where = $tip) =~ s{^refs/(?:heads|tags|remotes)/}{};
      git("\0", sub { my ($id, $name) = $_[0] =~ /^\d+ blob (\w+)\t(.*)/s or return;
        push @today, [$id, $name, "$name on $where"] if !($merged{$tip} && $ours{"$id $name"}) && delete $other{"$id $name"} }, "ls-tree", "-r", "-z", "--full-tree", $tip) }
    push @today, map { [@$_[0, 1], $_->[1]] } grep { exists $rest{$_->[0]} && delete $other{"$_->[0] $_->[1]"} } @all }
  for (@today) {
    my ($id, $name, $place) = @$_; my $has = $lock{$id} or next; my $g = group($id); my $past = $opens{$g} || {}; my $here = $place // $name;
    my ($was, $unsure) = map { $place ? undef : $last{$_}{$name} } "old", "other"; my $all = names({%{$has->{new} || {}}, %{$has->{other} || {}}});
    my ($kept, $early, $moved) = map { my $held = $held{$_}; scalar grep { $held->{$_} } parts($id) } qw(kept early moved);
    my $also = $has->{other} ? "-other" : "";   # we cannot judge the lock of today either
    if ($has->{old}) { row("old", $here, names($has->{old})) }
    elsif ($past->{old}) { row("same$also", $here, $past->{old}) }
    elsif ($maybe{$g}) { row("rotate", $here, $all) }
    elsif ($kept || $moved && $old{$name}) { row("kept", $here, $all) }   # also if somebody copied another file over it
    elsif ($was) { row("was$also", $here, @$was) }
    elsif ($has->{other}) { row("other", $here, names($has->{other})) }
    elsif ($past->{other} || $unsure) { row("unsure", $here, $past->{other} || $unsure->[0]) }
    elsif ($since ne "" && $early) { row("early", $here, $all) }
    elsif ($moved && $away) { row("moved", $here, $all) }
    elsif (!$place) { row("good", $here, $all) }
  }
  for my $age ("old", "other") { for (sort keys %{$last{$age}}) {
    next if $now{$_} && $lock{$now{$_}} || $age eq "other" && $last{old}{$_}; row($age eq "old" ? "left" : "lost", $_, @{$last{$age}{$_}}) } }
  my %late = map { $_ => 1 } map { @$_ } values %came; my $late = grep { $lock{$_} && $late{group($_)} } values %now;
  row("came", $late) if $late && %opens; row("gone", scalar keys %gone) if %gone; row("modules", 1) if $modules;
  my %far = map { $_ => 1 } map { @{$names{$_}} } keys %away; row("lfs", scalar keys %far);
  git("\n", sub { row("remote", $_[0]) }, "remote"); row("end", 1); close STDOUT or exit $code'

# Check how encrypted files in Git protect their keys.
check_repo() { # [DIR [COMMIT]]
  dir=${1:-.} since=${2:-}
  case "$dir $since" in *://*) cannot "give me a folder, not an address." "If the repo is on a server, clone it first.";; esac   # it can have a token
  case $since in -*) cannot "\"${since%%=*}\" is not a commit.";; esac
  perl -e 1 2>/dev/null || cannot "I need Perl to read a git repo."
  command -v git >/dev/null 2>&1 || cannot "this computer has no git."
  case $(uname):$(command -v git) in Darwin:/usr/bin/git) xcode-select -p >/dev/null 2>&1 || cannot "this computer has no git.";; esac
  echo "The locked files in this git repo, and in its history:"; echo
  perl -e "$locked_files" -- "$dir" "$since" "$tmp" >"$tmp/locked" 2>"$tmp/why"
  case $? in
    0) [ "$(sed -n '$p' "$tmp/locked" 2>/dev/null | cut -c 1-3)" = end ] || cannot "I cannot write to $tmp. Is the disk full?"; set --;;
    3) set -- "I cannot read a git repo with a commit in \"$(typed "$dir")\".";;
    4) cannot "this repo does not have the commit $(typed "$since").";;
    *) set -- "I could not read every file of this repo." "Make a full clone, and run this again.";;
  esac
  [ $# = 0 ] || { why=$(sed -n -e 's/^fatal: //p' -e 's/^error: //p' "$tmp/why" | first_line); cannot "$@" ${why:+"git says: $why"}; }
  all=0 lines=0 old=0 same=0 rotate=0 kept=0 early=0 moved=0 was=0 unsure=0 mixed=0 public='' came=0 gone=0 short='' subs='' lfs=0 remote='' tab=$(printf '\t')   # zsh has its own "modules"
  while IFS=$tab read -r kind name lock day; do
    answer=STOP today="new lock, but"
    case $kind in *-other) kind=${kind%-other} today="I cannot judge its lock of today, and" mixed=$((mixed + 1));; esac
    case $kind in
      old) answer=BAD old=$((old + 1)) text="old lock, $lock"; case $name in *.age) public=yes;; esac;;
      same) answer=BAD old=$((old + 1)) same=$((same + 1)) text="$today git history has its inner key under $lock";;
      rotate) rotate=$((rotate + 1)) text="new lock, but I cannot see that you ran sops rotate";;
      kept) kept=$((kept + 1)) text="it still has a value from before that commit";;
      early) early=$((early + 1)) text="it has a value from before you ran sops rotate";;
      moved) moved=$((moved + 1)) text="it has a value from before that commit, and an old file that went away can have it too";;
      was) was=$((was + 1)) text="$today git history has it with $lock ($day)";;
      left) was=$((was + 1)) all=$((all - 1)) text="not locked here now, but git history has it with $lock ($day)";;
      other) unsure=$((unsure + 1)) text="I cannot judge its lock: $lock";;
      unsure) unsure=$((unsure + 1)) text="I cannot judge its lock in git history: $lock";;
      lost) unsure=$((unsure + 1)) all=$((all - 1)) text="not locked here now, and I cannot judge its lock in git history: $lock";;
      good) answer=GOOD; case $lock in ML-KEM*) text="new lock, $lock";; *) text=$lock;; esac;;
      came) came=$name; continue;; gone) gone=$name; continue;; short) short=yes; continue;; modules) subs=yes; continue;; lfs) lfs=$name; continue;; remote) [ "$remote" = origin ] || remote=$name; continue;; *) continue;;
    esac
    all=$((all + 1)) lines=$((lines + 1)); printf '  '; word "$answer"; [ "$answer" != BAD ] || printf ' '; printf '  %s\n' "$name: $text"
  done <"$tmp/locked"
  [ $lines = 0 ] || echo
  if [ $old -gt 0 ]; then
    more=$((rotate + kept + early + moved + was + unsure))
    [ $more = 0 ] || set -- "I could not judge $more more."
    [ $same = 0 ] || set -- "$@" "SOPS seals the values with an inner key, and a new list of keys does not" "change that one. So the old lock in git history still opens the file."
    set -- "$@" "A sufficiently powerful quantum computer can break" "RSA and elliptic-curve protection for file keys."
    [ -z "$public" ] || set -- "$@" "For an .age file, it also needs your public key."
    bad "an old lock opens $old of $all locked files here." "$@" "Repair it in this order: move to a new key. For SOPS, run sops rotate." "Then change the passwords, because the old versions stay open." "Fixes: $fixes"
  fi
  [ $rotate = 0 ] || set -- "$@" "I cannot see that you ran sops rotate for $rotate of $all locked files." \
    "If you did not, the old lock in git history still opens the file. Run it now," "and commit. Then change the passwords, commit, and give me the first commit."
  [ $kept = 0 ] || set -- "$@" "$kept of $all locked files still have a value from before that commit." "Git history can have the same value with an old lock. Change each password," "or check that the value is not a secret. SOPS locks comments too."
  [ $early = 0 ] || set -- "$@" "$early of $all locked files have a value from before you ran sops rotate." "The old lock in git history still opens that value. Change it again."
  [ $moved = 0 ] || set -- "$@" "$moved of $all locked files have a value from before that commit." "A file with an old lock went away, and it can have the same password." "Change each password, or check that the old file had other ones."
  [ $was = 0 ] || set -- "$@" "an old lock opens $was file$([ $was = 1 ] || echo s) in git history." "Those versions stay open. For SOPS, run sops rotate first, and then" \
    "change the passwords. One that you changed before sops rotate is still open." "When all is done, give me the last commit before that:" "  sh peek.sh repo DIR COMMIT"
  unsure=$((unsure + mixed)); [ $unsure = 0 ] || set -- "$@" "I cannot judge the lock of $unsure file$([ $unsure = 1 ] || echo s)."
  [ "$gone" = 0 ] || set -- "$@" "this clone does not have $gone of the old files. Make a full clone."
  [ -z "$short" ] || set -- "$@" "this clone does not have the full history. Run: git fetch --unshallow"
  [ -z "$subs" ] || set -- "$@" "I did not read the submodules of this repo. Check each one on its own."
  [ $lines -gt 0 ] || set -- "I did not find a locked file." "I know SOPS, age, Sealed Secrets, eyaml, dotenvx and ejson." "$@"
  [ $# = 0 ] || cannot "$@"
  set -- "I read only what is in a commit. I know SOPS, age, Sealed Secrets," "eyaml, dotenvx and ejson."
  [ -z "$since" ] || set -- "$@" "I cannot see if each new value is also a new password. If one is not," "an old lock in git history still opens it."
  [ "$came" = 0 ] || set -- "$@" "$came of these files came after that commit. If one began as a copy of an" "old version from git history, run sops rotate for it."
  [ "$lfs" = 0 ] || set -- "$@" "This repo keeps $lfs file$([ "$lfs" = 1 ] || echo s) in Git LFS, and I did not read $([ "$lfs" = 1 ] && echo it || echo them)."
  case $remote in -*|*[!A-Za-z0-9._/+-]*) remote=REMOTE;; esac   # somebody else can choose this name, and git can take it as an option
  [ -z "$remote" ] || set -- "$@" "Other branches and pull requests can have more. Get them, and run this again:" "  git fetch $remote '+refs/*:refs/remotes/all/*'"
  good "$([ $all = 1 ] && echo "the one locked file here has" || echo "all $all locked files here have") only new locks, $([ "$since" ] && echo since that commit || echo also in git history)." "$@"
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
  # Choose the name first. Then a Control-C cannot leave a folder that we do not know.
  # The same Control-C can also arrive twice, and the second one must not stop the cleanup.
  tmp='' closing=''; trap clean_up EXIT; trap '[ "$closing" ] || { closing=yes; exit 2; }' HUP INT PIPE TERM
  tmp=${TMPDIR:-/tmp}/peek.$(hex -N8 /dev/urandom)
  mkdir -m 700 "$tmp" 2>/dev/null || { tmp=''; cannot "there is no temporary folder"; }
  image='' box='' gentle='' proxy='' platform='' csv='' lost='' start='' addresses='' reached='' family=any
  (: 3<&0) 2>/dev/null || exec </dev/null   # some build systems close our input
  expected='' report=${PEEK_REPORT:-} system=- build=- app='' operation=''
  unset PEEK_REPORT
  if [ "${1:-}" = expect ]; then
    shift
    case ${1:-} in ''|*[!A-Za-z0-9_.:\[\]-]*) cannot "expect needs a host and optional port, without credentials.";; esac
    address "$1" 443; destination; expected=$target; shift
    if [ "${1:-}" = -- ]; then shift; set -- run "$@"; fi
  fi
  [ "$has_perl" ] || [ "${1:-}" = repo ] || [ "${1:-}" = app ] || [ "${1:-}" = compare ] || command -v nc >/dev/null 2>&1 || cannot "this computer has no Perl and no nc, and I need one of them."
  if [ "$expected$report" ] || [ "${1:-}" = app ]; then
    operation=${1:-}
    case $operation in
      app) app=application;;
      run|all) app=${2:-};;
      image) [ $# -ge 3 ] || cannot "give an image and its command."; app=$3;;
      *) cannot "use expect or PEEK_REPORT with run, all, app or image with a command.";;
    esac
    app=${app##*/}
  fi
  [ $# -gt 0 ] || check_computer
  case $1 in
    app) shift; check_app "$@";;
    compare) [ $# -eq 3 ] || cannot "give me two report files."; compare_reports "$2" "$3";;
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
    repo) shift; [ $# -le 2 ] || cannot "give me one folder and one commit, for example: sh peek.sh repo . 1a2b3c4"; check_repo "$@";;
    help|-h|--help) sed -n '2,/^$/s/^# \{0,1\}//p' "$0" 2>/dev/null; exit 0;;
    -*) cannot "I do not know \"${1%%=*}\"." "For help: sh peek.sh help";;   # after the "=", it can have a password
    *.*|*:*|localhost)   # a word with a dot is a server, but not if it is a file
      for one; do
        case $one in *://*) continue;; ./*|/*|../*) ;; *) [ -e "$one" ] || continue;; esac
        # With an "@" in one of the words, each word can be a part of a password. So do not show it.
        case $* in *@*) [ -e "$one" ] || continue; cannot "one of these words is a file." "To run it: sh peek.sh run FILE";; esac
        cannot "$one is a file." "To run it: sh peek.sh run $one" "To check each line in it: sh peek.sh list $one"; done
      check_servers "$@";;
    *) cannot "I do not know \"${1%%=*}\"." "For help: sh peek.sh help";;
  esac
}
main "$@"
