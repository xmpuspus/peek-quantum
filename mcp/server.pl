#!/usr/bin/perl
# An MCP server for peek-quantum. An assistant without a terminal, such as Claude Desktop, can then use peek.sh.
# It runs on your own computer, and it needs only the Perl that macOS and most Linux systems have.
#   claude mcp add peek-quantum -- perl /path/to/mcp/server.pl
# It has three checks. It leaves out "run", "all", "image" and "fix", because they start your own commands or images.
use strict;
use warnings;
use Encode ();
use File::Basename qw(dirname);
use File::Spec;
use JSON::PP;

my $here = dirname(File::Spec->rel2abs(__FILE__));
my ($peek) = grep { -f } "$here/peek.sh", "$here/../peek.sh";
$peek or die "peek.sh must be beside this file, or one folder above it.\n";
my $source = do { local (@ARGV, $/) = $peek; <> };
my ($version) = $source =~ /^# Version ([\d.]+),/m;

my @old = qw(2025-11-25 2025-06-18 2025-03-26 2024-11-05);    # these versions of MCP start with a handshake
my $new = "2026-07-28";                                       # this one does not
my %me = (name => "peek-quantum", title => "peek-quantum", version => $version);

my $limits = "This answer is only about recordings: can somebody record the connection now and open it later with a quantum computer? "
  . "GOOD does not mean that the service is safe from hackers. BAD with an old lock does not mean that it is unsafe today. "
  . "BAD without a lock does: anybody on the way can read it now. STOP means unknown. "
  . "Not checked: the certificate, passwords, stored data and HTTP/3.";
my $here_only = "These are the tools that this app can find. Your terminal can use other ones.";
my $host = {type => "string", description => "A host name, with a port if it is not the usual one. Example: example.com:8443. "
  . "For a database or a mail server, put its kind in front: postgres, mysql, smtp or imap. Example: postgres://db.example.com:5432. "
  . "Never give a user, a password or anything that comes after the port."};
my %local = (readOnlyHint => JSON::PP::true, destructiveHint => JSON::PP::false, openWorldHint => JSON::PP::false);
my %online = (%local, openWorldHint => JSON::PP::true);
my @tools = (
  {
    name => "check_servers",
    title => "Check web, database and mail servers for post-quantum key exchange",
    description => "Tests if each server accepts post-quantum key exchange (ML-KEM) over TLS, from this computer. "
      . "It does not log in. For a database, the answer is about the server, and the app can still use something older. It sends up to three first messages to each address of a server and hangs up. It does not judge the security of the service.",
    inputSchema => {type => "object", properties => {servers => {type => "array", items => $host, minItems => 1, maxItems => 16}},
      required => ["servers"], additionalProperties => JSON::PP::false},
    annotations => \%online,
  },
  {
    name => "check_ssh",
    title => "Check SSH with one server",
    description => "Tests which key exchange the SSH settings of this computer give with one server. It does not log in. "
      . "If the settings are the cause of an old one, the answer has the line that fixes them.",
    inputSchema => {type => "object", properties => {server => {type => "string", description => "Example: github.com"}},
      required => ["server"], additionalProperties => JSON::PP::false},
    annotations => \%online,
  },
  {
    name => "check_this_computer",
    title => "Check the tools on this computer",
    description => "Tests which tools on this computer, such as git, curl and python3, offer post-quantum key exchange. "
      . "It starts each tool for a moment, and it does not send anything to the internet. $here_only",
    inputSchema => {type => "object", additionalProperties => JSON::PP::false},
    annotations => \%local,
  },
);

# Run peek.sh without a shell in between, so that a host name can never start a command.
sub peek {
  local %ENV = (%ENV, NO_COLOR => 1);
  $ENV{PATH} = join ":", grep { defined && length } $ENV{PATH}, qw(/opt/homebrew/bin /usr/local/bin /usr/bin /bin /usr/sbin /sbin);
  open my $out, "-|", "sh", $peek, @_ or return ("STOP: I cannot start peek.sh.", "STOP");
  my $text = do { local $/; <$out> } // "";
  close $out;
  # The end of the script and its last word must say the same. If something stopped it, that is not an answer.
  for (["GOOD", 0], ["BAD", 1]) { return ($text, $_->[0]) if $? == $_->[1] << 8 && $text =~ /^$_->[0]: /m }
  return ($text =~ /^STOP: /m ? $text : "${text}STOP: something stopped the check, so I do not have an answer.", "STOP");
}

# A host name, an address, or [::1], and a port. Refuse the rest, because "-o" would be an option of ssh.
sub is_host { my ($word) = @_; defined $word && !ref $word && $word =~ /\A(?:[A-Za-z0-9_](?:[A-Za-z0-9._-]{0,252})|\[[0-9A-Fa-f:.]{2,45}\])(?::\d{1,5})?\z/ }
# The same with its kind in front, such as postgres://db.example.com. We refuse an address with a user or a password. Other programs
# on this computer could see it while the script runs.
sub is_server { my ($word) = @_; defined $word && !ref $word && $word =~ m{\A(?:[A-Za-z][A-Za-z0-9+.:-]{0,40}://)?([^/]*)\z} && is_host($1) }

sub call {
  my ($name, $in) = @_;
  $in = {} if ref $in ne "HASH";
  my @words;
  if ($name eq "check_servers") {
    my $list = ref $in->{servers} eq "ARRAY" ? $in->{servers} : [];
    return ("Give me 1 to 16 host names in \"servers\".", undef) if !@$list || @$list > 16;
    for (@$list) {
      return ("One of the servers is not a host name. Write it like example.com, example.com:8443 or postgres://db.example.com:5432. "
        . "Leave out the user, the password and all that comes after the port.", undef) if !is_server($_);
    }
    @words = ("server", @$list);
  } elsif ($name eq "check_ssh") {
    return ("Give me one host name in \"server\", such as github.com.", undef) if !is_host($in->{server}) || $in->{server} =~ /:/;
    @words = ("ssh", $in->{server});
  } elsif ($name ne "check_this_computer") { return }
  my ($text, $answer) = peek(@words);
  $text =~ s/\s+\z//;
  $text .= "\n\n$here_only" if !@words;
  return ("$text\n\n$limits", {answer => $answer, checked_at => scalar gmtime() . " UTC"});
}

my $json = JSON::PP->new->utf8->canonical;
sub send_out { print $json->encode({jsonrpc => "2.0", @_}), "\n" }
sub fail { my ($id, $code, $message, @data) = @_; send_out(id => $id, error => {code => $code, message => $message, @data}) }

$| = 1;
binmode STDIN;
binmode STDOUT;
while (defined(my $line = <STDIN>)) {
  next if $line !~ /\S/;
  my $request = eval { $json->decode($line) };
  if (ref $request ne "HASH") { fail(undef, $@ ? -32700 : -32600, $@ ? "This is not JSON." : "This is not a request."); next }
  my ($id, $method, $params) = @$request{qw(id method params)};
  next if !exists $request->{id};    # a notification does not get an answer
  if (!defined $method || ref $method) { fail($id, -32600, "This is not a request."); next }
  $params = {} if ref $params ne "HASH";

  # The newer version of MCP sends its number with each request. The older ones send it once, in "initialize".
  my $meta = ref $params->{_meta} eq "HASH" ? $params->{_meta} : {};
  my $asked = $meta->{"io.modelcontextprotocol/protocolVersion"};
  if (defined $asked && $asked ne $new) {
    fail($id, -32022, "Unsupported protocol version", data => {supported => [$new, @old], requested => $asked});
    next;
  }
  my @extra = defined $asked || $method eq "server/discover"
    ? (resultType => "complete", _meta => {"io.modelcontextprotocol/serverInfo" => \%me}) : ();
  my @keep = @extra ? (ttlMs => 3600000, cacheScope => "public") : ();

  if ($method eq "initialize") {
    my $want = $params->{protocolVersion} // "";
    my ($use) = grep { $_ eq $want } @old;
    send_out(id => $id, result => {protocolVersion => $use // $old[0], capabilities => {tools => {}}, serverInfo => \%me, instructions => $limits});
  } elsif ($method eq "server/discover") {
    send_out(id => $id, result => {supportedVersions => [$new, @old], capabilities => {tools => {}}, instructions => $limits, @extra, @keep});
  } elsif ($method eq "ping") {
    send_out(id => $id, result => {@extra});
  } elsif ($method eq "tools/list") {
    send_out(id => $id, result => {tools => \@tools, @extra, @keep});
  } elsif ($method eq "tools/call") {
    my $name = $params->{name} // "";
    my ($text, $data) = call($name, $params->{arguments});
    if (!defined $text) { fail($id, -32602, "Unknown tool: $name"); next }
    send_out(id => $id, result => {
      content => [{type => "text", text => Encode::decode("UTF-8", $text)}],
      $data ? (structuredContent => $data) : (), isError => $data ? JSON::PP::false : JSON::PP::true, @extra});
  } else {
    fail($id, -32601, "Method not found: $method");
  }
}
