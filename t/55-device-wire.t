#!perl
use 5.010;
use strict;
use warnings;
use FindBin ();
use lib "$FindBin::Bin/lib";
use Test::More;

BEGIN {
    plan skip_all => 'Hyperman required for the wire tests'
        unless eval { require Hyperman; 1 };
    plan skip_all => 'DBI and DBD::SQLite required (workers share the store)'
        unless eval { require DBI; require DBD::SQLite; 1 };
}
use File::Temp ();
use HTTP::Tiny;
use IO::Socket::INET ();
use Socket ();
use Time::HiRes ();

# The device grant's attempt limit through Punk's OWN limiter - $c->rate_hit
# over Hyperman's shared arena - which an in-process test cannot reach. Two
# prefork workers, so the count is only right if it is shared between them.
# A hard alarm guards against any stall.
alarm 60;

my $port = do {
    socket(my $s, Socket::PF_INET(), Socket::SOCK_STREAM(), 0) or die $!;
    bind($s, Socket::pack_sockaddr_in(0, Socket::inet_aton('127.0.0.1')))
        or die $!;
    my $p = (Socket::unpack_sockaddr_in(getsockname $s))[0];
    close $s;
    $p;
};
my $base   = "http://127.0.0.1:$port";
my $dbfile = "/tmp/pox-devwire-$$.db";
unlink $dbfile;
END { unlink $dbfile if $dbfile }

my @inc = ("$FindBin::Bin/lib", "$FindBin::Bin/../lib", grep { !ref } @INC);
my $inc = join ",\n    ", map { "'$_'" } @inc;
my $script = File::Temp->new(TEMPLATE => 'podevXXXXXX', TMPDIR => 1,
                             SUFFIX => '.pl');
print {$script} <<"EOF";
use strict; use warnings;
use lib (
    $inc
);
use Punk::OAuth2::Server::Store;
my \$store = Punk::OAuth2::Server::Store->new(dsn => 'dbi:SQLite:dbname=$dbfile');
\$store->client_put({ client_id => 'tv', scopes => 'read', public => 1,
    grant_types => 'urn:ietf:params:oauth:grant-type:device_code' });
{
    package WireDev;
    use Punk;
    use Punk::Plugin::OAuth2;
    plugin 'OAuth2';
    oauth2_server '/oauth' => {
        issuer => '$base', store => \$store,
        authenticate => sub { 'alice' },
        device => 1,      # the default: Punk's rate_hit
    };
    get '/pid' => sub { \$_[0]->text(\$\$) };   # which worker answered
}
require Hyperman;
Hyperman->run(app => WireDev->to_app, host => '127.0.0.1', port => $port,
              workers => 2);
EOF
close $script;

my $out = File::Temp->new(TEMPLATE => 'podevoutXXXXXX', TMPDIR => 1);
my $pid = fork // die "fork: $!";
if (!$pid) {
    open STDOUT, '>&', $out or die;
    open STDERR, '>&', $out or die;
    exec $^X, "$script" or die "exec: $!";
}
for (1 .. 200) {
    last if IO::Socket::INET->new(PeerAddr => "127.0.0.1:$port");
    Time::HiRes::sleep(0.05);
}

# no keep-alive, so each request is a new connection any worker may accept
my $http = HTTP::Tiny->new(timeout => 10, keep_alive => 0);
my $res = $http->post_form("$base/oauth/device_authorization",
                           { client_id => 'tv', scope => 'read' });
is $res->{status}, 200, 'device authorization over the wire';
my ($user_code) = $res->{content} =~ /"user_code":"([A-Z-]+)"/;
ok $user_code, 'a user code';

my (@status, %pids);
for (1 .. 5) {
    push @status, $http->get("$base/oauth/device?user_code=BCDF-BCDF")->{status};
    $pids{ $http->get("$base/pid")->{content} }++;
}
is_deeply \@status, [(400) x 5],
    'Punk\'s limiter is live: five wrong codes are looked up (not 503)';
is $http->get("$base/oauth/device?user_code=BCDF-BCDF")->{status}, 429,
    'the sixth attempt is refused, across two workers';
is $http->get("$base/oauth/device?user_code=$user_code")->{status}, 429,
    'and so is the right code once the limit is reached';
$pids{ $http->get("$base/pid")->{content} }++ for 1 .. 10;
cmp_ok scalar(keys %pids), '>=', 2,
    'the requests were spread over more than one worker';

kill 'TERM', $pid;
for (1 .. 200) { last if waitpid($pid, 1) == $pid; Time::HiRes::sleep(0.05) }
kill 'KILL', $pid if kill 0, $pid;
my $log = do { open my $fh, '<', "$out" or die; local $/; <$fh> };
unlike $log, qr/not enforcing/, 'no fail-closed warning under Hyperman';

done_testing();
