#!/usr/bin/perl
# fangelsi - FreeBSD-style jails on Linux using Alpine. Core Perl only.
use strict;
use warnings;
use File::Path qw(make_path remove_tree);
use File::Find ();
use Getopt::Long qw(GetOptionsFromArray);
use Digest::SHA qw(sha256_hex);
use POSIX ();
use Cwd qw(abs_path);

$ENV{PATH} = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';

my $NAME    = 'fangelsi';
my $BASE    = $ENV{FANGELSI_BASE} // "/var/$NAME";
my $BR      = "${NAME}0";
my $SUBNET  = '10.10.0';
my $UIDBASE = 100000;
my $CG      = '/sys/fs/cgroup';
my $MIRROR  = 'https://dl-cdn.alpinelinux.org/alpine';
my $FW_FWD  = 'FANGELSI-FWD';
my $FW_IN   = 'FANGELSI-IN';
my @PRIVATE = qw(10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10);
my $DROP    = join ',', map {"-$_"} qw(sys_module sys_rawio sys_boot sys_time
                sys_ptrace mknod audit_control mac_admin mac_override sys_pacct syslog);

my %JAIL_KEYS  = map { $_ => 1 } qw(mem pids cpu forward autostart links lan readonly seccomp);
my %RUN_KEYS   = map { $_ => 1 } qw(cmd workdir env user uid restart restart_max
                                    health health_interval health_retries health_start);
my %BUILD_KEYS = map { $_ => 1 } qw(packages run copy);

# seccomp: syscall numbers per architecture (denylist profile)
my %SC = (
    x86_64 => {
        audit => 0xC000003E, x32 => 1,
        clone => 56, clone3 => 435, unshare => 272, setns => 308,
        deny => {
            kexec_load => 246, kexec_file_load => 320, init_module => 175, finit_module => 313,
            delete_module => 176, reboot => 169, swapon => 167, swapoff => 168, acct => 163,
            iopl => 172, ioperm => 173, bpf => 321, perf_event_open => 298, userfaultfd => 323,
            add_key => 248, request_key => 249, keyctl => 250, open_by_handle_at => 304,
            lookup_dcookie => 212, settimeofday => 164, clock_settime => 227,
            clock_adjtime => 305, adjtimex => 159,
        },
    },
    aarch64 => {
        audit => 0xC00000B7, x32 => 0,
        clone => 220, clone3 => 435, unshare => 97, setns => 268,
        deny => {
            kexec_load => 104, kexec_file_load => 294, init_module => 105, finit_module => 273,
            delete_module => 106, reboot => 142, swapon => 224, swapoff => 225, acct => 89,
            bpf => 280, perf_event_open => 241, userfaultfd => 282,
            add_key => 217, request_key => 218, keyctl => 219, open_by_handle_at => 265,
            lookup_dcookie => 18, settimeofday => 170, clock_settime => 112,
            clock_adjtime => 266, adjtimex => 171,
        },
    },
);

# ---------- helpers ----------
sub die_  { die "$NAME: @_\n" }
sub run_ok { system(@_) == 0 or die_("command failed: @_") }
sub silent {
    open(my $oe, '>&', \*STDERR);
    open(my $oo, '>&', \*STDOUT);
    open(STDERR, '>', '/dev/null');
    open(STDOUT, '>', '/dev/null');
    my $r = system(@_);
    open(STDOUT, '>&', $oo);
    open(STDERR, '>&', $oe);
    return $r == 0;
}
sub qx_ { open(my $p, '-|', @_) or return ''; local $/; my $o = <$p>; close $p; $o // '' }
sub sq  { my $s = shift; $s =~ s/'/'\\''/g; "'$s'" }
sub slurp { open(my $f, '<', $_[0]) or return; local $/; scalar <$f> }
sub spew  { my ($p, $d) = @_; open(my $f, '>', $p) or die_("write $p: $!"); print $f $d; close $f }
sub append { my ($p, $d) = @_; open(my $f, '>>', $p) or die_("append $p: $!"); print $f $d; close $f }
sub which { for my $d (split /:/, $ENV{PATH}) { return "$d/$_[0]" if -x "$d/$_[0]" } return }
sub jdir  { "$BASE/jails/$_[0]" }
sub vdir  { "$BASE/volumes/$_[0]" }
sub jails {
    opendir(my $dh, "$BASE/jails") or return ();
    my @j = sort grep { !/^\./ && -f "$BASE/jails/$_/jail.conf" } readdir $dh;
    closedir $dh; @j;
}
sub valid_name { $_[0] =~ /^[a-z][a-z0-9-]{0,30}$/ or die_("invalid name (a-z, 0-9, '-', max 31 chars)") }

sub host_ns {
    my @ns;
    for my $f ('/run/systemd/resolve/resolv.conf', '/etc/resolv.conf') {
        my $t = slurp($f);
        next unless defined $t;
        @ns = grep { /^\d+\.\d+\.\d+\.\d+$/ && !/^127\./ } $t =~ /^nameserver\s+(\S+)/mg;
        last if @ns;
    }
    @ns = ('1.1.1.1', '9.9.9.9') unless @ns;
    return @ns;
}
sub host_dns { join '', map {"nameserver $_\n"} host_ns() }
sub link_list { my $c = shift; grep { length } split /\s*,\s*/, $c->{links} }

# ---------- INI parsing ----------
sub parse_ini {
    my ($text, $what) = @_;
    my @secs = (['', []]);
    for my $ln (split /\n/, $text) {
        $ln =~ s/^\s+|\s+$//g;
        next if $ln eq '' || $ln =~ /^[#;]/;
        if ($ln =~ /^\[(\w+)\]$/) { push @secs, [$1, []]; next }
        $ln =~ /^(\w+)\s*=\s*(.*)$/ or die_("$what: bad line: $ln");
        push @{ $secs[-1][1] }, [$1, $2];
    }
    return \@secs;
}
sub ini_all {
    my ($secs, $s) = @_;
    return map { @{ $_->[1] } } grep { $_->[0] eq $s } @$secs;
}

# ---------- config ----------
sub new_conf {
    return { mem => '512M', pids => 512, cpu => '50000 100000', forward => '', autostart => 0,
             links => '', lan => 'no', readonly => 'no', seccomp => 'off', tmpfs => [], volumes => [],
             user => 'app', uid => 1000,
             restart => 'no', restart_max => 5, health => '',
             health_interval => 10, health_retries => 3, health_start => 5,
             cmd => '', workdir => '', env => [], template => '', template_hash => '', ip => '' };
}
sub set_env {
    my ($c, $kv) = @_;
    my ($k, $v) = split /=/, $kv, 2;
    defined $v && $k =~ /^[A-Za-z_][A-Za-z0-9_]*$/ or die_("bad env '$kv' (use NAME=value)");
    @{ $c->{env} } = grep { (split /=/, $_, 2)[0] ne $k } @{ $c->{env} };
    push @{ $c->{env} }, "$k=$v" if length $v;
}
sub check_vol {
    my ($v, $p) = @_;
    $v =~ /^[A-Za-z0-9][A-Za-z0-9_.-]{0,40}$/ or die_("bad volume name '$v'");
    $p =~ m{^/[\w./-]*$} && $p ne '/' && $p !~ m{(^|/)\.\.(/|$)} && $p !~ m{^/(proc|sys|dev|tmp)(/|$)}
        or die_("bad volume path '$p'");
}
sub set_mount {
    my ($c, $kv) = @_;
    my ($v, $p) = split /:/, $kv, 2;
    defined $p or die_("bad mount '$kv' (use NAME:/path)");
    check_vol($v, $p);
    @{ $c->{volumes} } = grep { (split /:/, $_, 2)[0] ne $v } @{ $c->{volumes} };
    push @{ $c->{volumes} }, "$v:$p";
}
sub set_tmpfs {
    my ($c, $kv) = @_;
    my ($p, $size) = split /:/, $kv, 2;
    $size //= '64m';
    check_vol('x', $p);
    $size =~ /^\d+[kKmMgG]$/ or die_("bad tmpfs size '$size' (e.g. 64m)");
    @{ $c->{tmpfs} } = grep { (split /:/, $_, 2)[0] ne $p } @{ $c->{tmpfs} };
    push @{ $c->{tmpfs} }, "$p:$size";
}
sub apply_ini {
    my ($c, $secs, $what, $allow_ip) = @_;
    for my $sec (@$secs) {
        my ($s, $kvs) = @$sec;
        for my $kv (@$kvs) {
            my ($k, $v) = @$kv;
            if ($s eq 'jail') {
                if ($k eq 'ip' && $allow_ip) { $c->{ip} = $v; next }
                $JAIL_KEYS{$k} or die_("$what: unknown or not allowed key '$k' in [jail]");
                $c->{$k} = $v;
            } elsif ($s eq 'run') {
                $RUN_KEYS{$k} or die_("$what: unknown key '$k' in [run]");
                $k eq 'env' ? set_env($c, $v) : ($c->{$k} = $v);
            } elsif ($s eq 'volume') {
                if    ($k eq 'mount') { set_mount($c, $v) }
                elsif ($k eq 'tmpfs') { set_tmpfs($c, $v) }
                else  { die_("$what: unknown key '$k' in [volume] (use mount or tmpfs)") }
            } elsif ($s eq 'build') {
                $BUILD_KEYS{$k} or die_("$what: unknown key '$k' in [build]");
            } elsif ($s eq '') {
                $allow_ip && ($k eq 'template' || $k eq 'template_hash') ? ($c->{$k} = $v)
                    : die_("$what: key '$k' must be inside a [section]");
            } else {
                die_("$what: unknown section [$s]");
            }
        }
    }
}
sub load_conf {
    my $n = shift;
    my $t = slurp(jdir($n) . '/jail.conf');
    defined $t or die_("no such jail: $n");
    my $c = new_conf();
    apply_ini($c, parse_ini($t, "$n/jail.conf"), "$n/jail.conf", 1);
    return $c;
}
sub save_conf {
    my ($n, $c) = @_;
    my $o = '';
    $o .= "template = $c->{template}\ntemplate_hash = $c->{template_hash}\n\n" if length $c->{template};
    $o .= "[jail]\n";
    $o .= "$_ = $c->{$_}\n" for qw(ip mem pids cpu forward autostart links lan readonly seccomp);
    $o .= "\n[run]\n";
    $o .= "user = $c->{user}\n";
    $o .= "uid = $c->{uid}\n";
    $o .= "restart = $c->{restart}\nrestart_max = $c->{restart_max}\n";
    if (length $c->{health}) {
        $o .= "$_ = $c->{$_}\n" for qw(health health_interval health_retries health_start);
    }
    $o .= "cmd = $c->{cmd}\n"         if length $c->{cmd};
    $o .= "workdir = $c->{workdir}\n" if length $c->{workdir};
    $o .= "env = $_\n" for @{ $c->{env} };
    if (@{ $c->{volumes} } || @{ $c->{tmpfs} }) {
        $o .= "\n[volume]\n";
        $o .= "mount = $_\n" for @{ $c->{volumes} };
        $o .= "tmpfs = $_\n" for @{ $c->{tmpfs} };
    }
    spew(jdir($n) . '/jail.conf', $o);
}
sub used_ips {
    my $except = shift // '';
    my %u;
    for my $j (jails()) { next if $j eq $except; $u{ load_conf($j)->{ip} } = 1 }
    return \%u;
}
sub alloc_ip {
    my $u = used_ips();
    for my $i (2 .. 254) { return "$SUBNET.$i" unless $u->{"$SUBNET.$i"} }
    die_("no free IP addresses");
}
sub validate_conf {
    my ($c, $n, $skip_ip) = @_;
    unless ($skip_ip) {
        $c->{ip} =~ /^\Q$SUBNET\E\.(\d+)$/ && $1 >= 2 && $1 <= 254 or die_("ip must be $SUBNET.2 - $SUBNET.254");
        used_ips($n)->{ $c->{ip} } and die_("ip $c->{ip} already in use");
    }
    $c->{mem}       =~ /^(\d+[KMGkmg]?|max)$/    or die_("bad mem (e.g. 512M)");
    $c->{pids}      =~ /^(\d+|max)$/             or die_("bad pids");
    $c->{cpu}       =~ /^(\d+|max) \d+$/         or die_("bad cpu (e.g. '50000 100000')");
    $c->{forward}   =~ /^(\d+:\d+(,\d+:\d+)*)?$/ or die_("bad forward (e.g. 8080:80,8443:443)");
    $c->{autostart} =~ /^[01]$/                  or die_("autostart must be 0 or 1");
    $c->{lan}       =~ /^(yes|no)$/              or die_("lan must be yes or no");
    $c->{readonly}  =~ /^(yes|no)$/              or die_("readonly must be yes or no");
    $c->{seccomp}   =~ /^(off|default|strict)$/  or die_("seccomp must be off, default or strict");
    $c->{links}     =~ /^([a-z][a-z0-9-]{0,30}(\s*,\s*[a-z][a-z0-9-]{0,30})*)?$/
                                                 or die_("bad links (comma-separated jail names)");
    $c->{workdir}   =~ m{^(/[\w./-]*)?$}         or die_("workdir must be an absolute path");
    $c->{cmd}       =~ /\n/ and die_("cmd must be one line");
    $c->{user}      =~ /^(root|[a-z_][a-z0-9_-]{0,30})$/ or die_("bad user (use 'root' or a lowercase name)");
    $c->{uid}       =~ /^\d+$/ && $c->{uid} >= 1 && $c->{uid} <= 60000 or die_("uid must be 1-60000");
    $c->{restart}     =~ /^(yes|no)$/ or die_("restart must be yes or no");
    $c->{restart_max} =~ /^\d+$/      or die_("bad restart_max");
    $c->{health}      =~ /^(tcp:\d{1,5}|cmd:\S.*)?$/ or die_("bad health (use tcp:PORT or cmd:COMMAND)");
    $c->{$_} =~ /^[1-9]\d*$/ or die_("bad $_") for qw(health_interval health_retries);
    $c->{health_start} =~ /^\d+$/ or die_("bad health_start");
    my %paths;
    for (@{ $c->{volumes} }) {
        my ($v, $p) = split /:/, $_, 2;
        check_vol($v, $p);
        $paths{$p}++ and die_("two volumes mounted at $p");
    }
    for (@{ $c->{tmpfs} }) {
        my ($p) = split /:/, $_, 2;
        check_vol('x', $p);
        $paths{$p}++ and die_("tmpfs and volume both use $p");
    }
}

# ---------- firewall / network ----------
sub ipt_add { my ($t, $ch, @r) = @_; silent('iptables', '-w', '-t', $t, '-C', $ch, @r) or run_ok('iptables', '-w', '-t', $t, '-A', $ch, @r) }
sub ipt_del { my ($t, $ch, @r) = @_; silent('iptables', '-w', '-t', $t, '-D', $ch, @r) }
sub ipt_first {
    my ($t, $ch, @r) = @_;
    silent('iptables', '-w', '-t', $t, '-C', $ch, @r) or run_ok('iptables', '-w', '-t', $t, '-I', $ch, '1', @r);
}

sub setup_bridge {
    unless (silent('ip', 'link', 'show', $BR)) {
        run_ok('ip', 'link', 'add', $BR, 'type', 'bridge');
        run_ok('ip', 'addr', 'add', "$SUBNET.1/24", 'dev', $BR);
        run_ok('ip', 'link', 'set', $BR, 'up');
    }
    spew('/proc/sys/net/ipv4/ip_forward', "1\n");
    silent('modprobe', 'br_netfilter');
    if (open(my $f, '>', '/proc/sys/net/bridge/bridge-nf-call-iptables')) { print $f "1\n"; close $f }
    else { warn "$NAME: br_netfilter unavailable, jail-to-jail rules cannot be enforced\n" }
    ipt_add('nat', 'POSTROUTING', '-s', "$SUBNET.0/24", '!', '-o', $BR, '-j', 'MASQUERADE');
}

sub forwards {
    my ($act, $c) = @_;
    for my $pair (grep { length } split /,/, $c->{forward}) {
        my ($h, $j) = split /:/, $pair;
        my @r = ('-p', 'tcp', '--dport', $h, '-j', 'DNAT', '--to-destination', "$c->{ip}:$j");
        my @loc = ('-m', 'addrtype', '--dst-type', 'LOCAL');
        if ($act eq 'add') { ipt_add('nat', 'PREROUTING', @r); ipt_add('nat', 'OUTPUT', @loc, @r) }
        else               { ipt_del('nat', 'PREROUTING', @r); ipt_del('nat', 'OUTPUT', @loc, @r) }
    }
}

sub firewall_sync {
    my ($xn, $xc) = @_;
    my %run;
    for my $n (jails()) {
        my $c = eval { load_conf($n) } or next;
        $run{$n} = $c if pid_of($n);
    }
    $run{$xn} = $xc if defined $xn;

    my (@fwd, @in);
    push @fwd, ['-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED', '-j', 'ACCEPT'];
    for my $n (sort keys %run) {
        my $c = $run{$n};
        for my $pair (grep { length } split /,/, $c->{forward}) {
            my (undef, $j) = split /:/, $pair;
            push @fwd, ['-d', $c->{ip}, '-p', 'tcp', '--dport', $j, '-m', 'conntrack', '--ctstate', 'DNAT', '-j', 'ACCEPT'];
        }
    }
    for my $ns (host_ns()) {
        push @fwd, ['-s', "$SUBNET.0/24", '-d', $ns, '-p', $_, '--dport', '53', '-j', 'ACCEPT'] for qw(udp tcp);
    }
    for my $n (sort keys %run) {
        my $c = $run{$n};
        for my $l (link_list($c)) {
            next if $l eq $n;
            my $lc = $run{$l} // eval { load_conf($l) } or next;
            push @fwd, ['-s', $c->{ip}, '-d', $lc->{ip}, '-j', 'ACCEPT'];
        }
    }
    push @fwd, ['-s', "$SUBNET.0/24", '-d', "$SUBNET.0/24", '-j', 'DROP'];
    for my $n (sort keys %run) {
        my $c = $run{$n};
        if ($c->{lan} eq 'yes') { push @fwd, ['-s', $c->{ip}, '-j', 'ACCEPT'] }
        else                    { push @fwd, ['-s', $c->{ip}, '-d', $_, '-j', 'DROP'] for @PRIVATE }
    }
    push @fwd, ['-i', $BR, '-j', 'ACCEPT'];
    push @fwd, ['-j', 'DROP'];

    push @in, ['-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED', '-j', 'ACCEPT'];
    push @in, ['-p', 'icmp', '-j', 'ACCEPT'];
    push @in, ['-j', 'DROP'];

    my $t = "*filter\n:$FW_FWD - [0:0]\n:$FW_IN - [0:0]\n";
    $t .= "-A $FW_FWD @$_\n" for @fwd;
    $t .= "-A $FW_IN @$_\n"  for @in;
    $t .= "COMMIT\n";
    open(my $p, '|-', 'iptables-restore', '--noflush') or die_("iptables-restore: $!");
    print $p $t;
    close($p) or die_("iptables-restore failed");

    for (1 .. 3) {
        silent('iptables', '-w', '-D', 'FORWARD', '-i', $BR, '-j', 'ACCEPT');
        silent('iptables', '-w', '-D', 'FORWARD', '-o', $BR, '-j', 'ACCEPT');
    }
    ipt_first('filter', 'FORWARD', '-o', $BR, '-j', $FW_FWD);
    ipt_first('filter', 'FORWARD', '-i', $BR, '-j', $FW_FWD);
    ipt_first('filter', 'INPUT',   '-i', $BR, '-j', $FW_IN);
}

# ---------- cgroups ----------
sub cg_write { my ($f, $v) = @_; if (open(my $h, '>', $f)) { print $h $v; close($h) or warn "$NAME: cannot set $f\n" } }
sub cg_setup {
    my ($n, $c) = @_;
    cg_write("$CG/cgroup.subtree_control", '+memory +pids +cpu');
    make_path("$CG/$NAME-$n");
    cg_write("$CG/$NAME-$n/memory.max", $c->{mem});
    cg_write("$CG/$NAME-$n/pids.max",   $c->{pids});
    cg_write("$CG/$NAME-$n/cpu.max",    $c->{cpu});
}
sub cg_add { my ($n, $pid) = @_; cg_write("$CG/$NAME-$n/cgroup.procs", $pid) }

# ---------- state ----------
sub pid_of {
    my $p = slurp(jdir($_[0]) . '/pid');
    return unless defined $p;
    chomp $p;
    return ($p =~ /^\d+$/ && -d "/proc/$p") ? $p : undef;
}
sub octet { my $c = shift; $c->{ip} =~ /(\d+)$/; $1 }

# ---------- Alpine base ----------
sub download {
    my ($u, $o) = @_;
    which('curl') ? run_ok('curl', '-fsSL', '-o', $o, $u) : run_ok('wget', '-q', '-O', $o, $u);
}
sub alpine_base {
    my $arch = qx_('uname', '-m'); chomp $arch;
    my $t = "$BASE/templates/alpine-$arch.tar.gz";
    return $t if -s $t;
    make_path("$BASE/templates");
    my $base = "$MIRROR/latest-stable/releases/$arch";
    download("$base/latest-releases.yaml", "$BASE/templates/releases.yaml");
    my ($seen, $file) = (0, undef);
    for (split /\n/, slurp("$BASE/templates/releases.yaml") // '') {
        $seen = 1 if /flavor:\s*alpine-minirootfs/;
        if ($seen && /file:\s*(\S+)/) { $file = $1; last }
    }
    $file or die_("cannot find Alpine minirootfs in release list");
    download("$base/$file", $t);
    return $t;
}
sub make_root {
    my $n = shift;
    my $d = jdir($n);
    my $t = alpine_base();
    make_path("$d/root");
    run_ok('tar', '-xzf', $t, '-C', "$d/root");
    spew("$d/root/etc/resolv.conf", host_dns());
    spew("$d/root/etc/hostname", "$n\n");
    run_ok('chown', '-R', '-h', "$UIDBASE:$UIDBASE", "$d/root");
}

# ---------- users inside the jail ----------
sub ensure_user {
    my ($n, $c) = @_;
    return if $c->{user} eq 'root';
    my ($u, $uid) = ($c->{user}, $c->{uid});
    my $r = jdir($n) . '/root';
    my $pw = slurp("$r/etc/passwd") // '';
    my $gr = slurp("$r/etc/group")  // '';
    unless ($pw =~ /^\Q$u\E:/m) {
        $pw =~ /^[^:]*:[^:]*:$uid:/m and die_("uid $uid is already used inside $n; pick another uid");
        $gr =~ /^[^:]*:[^:]*:$uid:/m and die_("gid $uid is already used inside $n; pick another uid");
        append("$r/etc/passwd", "$u:x:$uid:$uid:$u:/home/$u:/bin/sh\n");
        append("$r/etc/group",  "$u:x:$uid:\n") unless $gr =~ /^\Q$u\E:/m;
        append("$r/etc/shadow", "$u:!:19000:0:99999:7:::\n");
    }
    my $home = "$r/home/$u";
    unless (-d $home) {
        make_path($home);
        chown $UIDBASE + $uid, $UIDBASE + $uid, $home;
        chmod 0755, $home;
    }
}
sub user_ids {
    my ($n, $u) = @_;
    my $pw = slurp(jdir($n) . '/root/etc/passwd') // '';
    $pw =~ /^\Q$u\E:[^:]*:(\d+):(\d+):[^:]*:([^:]*):/m or return;
    return ($1, $2, $3);
}
sub service_owner { my $c = shift; $c->{user} eq 'root' ? $UIDBASE : $UIDBASE + $c->{uid} }

# ---------- template files ----------
sub load_template {
    my ($file) = @_;
    my $path = abs_path($file) // die_("no such template: $file");
    my $text = slurp($path);
    defined $text or die_("cannot read template: $file");
    my $secs = parse_ini($text, $file);
    my $c = new_conf();
    apply_ini($c, $secs, $file, 0);
    validate_conf($c, '', 1);
    my $dir = $path; $dir =~ s{/[^/]*$}{};
    for my $kv (ini_all($secs, 'build')) {
        my ($k, $v) = @$kv;
        if ($k eq 'copy') {
            my ($src, $dst) = split /:/, $v, 2;
            defined $dst && $dst =~ m{^/} && $dst !~ m{(^|/)\.\.(/|$)} or die_("$file: copy needs SRC:/absolute/DEST ($v)");
            my $s = $src =~ m{^/} ? $src : "$dir/$src";
            -e $s or die_("$file: copy source not found: $s");
        } elsif ($k eq 'packages') {
            length $v or die_("$file: empty packages line");
        }
    }
    return ($c, $secs, $path, sha256_hex($text), $dir);
}

sub cmd_template {
    my ($sub, $file) = @_;
    ($sub // '') eq 'check' && defined $file or usage();
    load_template($file);
    print "template ok: $file\n";
}

# ---------- seccomp ----------
sub seccomp_filter {
    my $mode = shift;
    my $m = qx_('uname', '-m'); chomp $m;
    my $p = $SC{$m} or die_("seccomp is not supported on $m (supported: " . join(', ', sort keys %SC) . ")");
    my @deny = sort { $a <=> $b } values %{ $p->{deny} };
    push @deny, $p->{unshare}, $p->{setns} if $mode eq 'strict';

    my %op = (ld => 0x20, jeq => 0x15, jge => 0x35, jset => 0x45, ret => 0x06);
    my @i;
    push @i, { op => 'ld',  k => 4 };
    push @i, { op => 'jeq', k => $p->{audit}, f => 'kill' };
    push @i, { op => 'ld',  k => 0 };
    push @i, { op => 'jge', k => 0x40000000, t => 'deny' } if $p->{x32};
    push @i, { op => 'jeq', k => $_, t => 'deny' } for @deny;
    if ($mode eq 'strict') {
        push @i, { op => 'jeq', k => $p->{clone3}, t => 'enosys' };
        push @i, { op => 'jeq', k => $p->{clone},  t => 'clonechk' };
    }
    push @i, { op => 'ret',  k => 0x7fff0000 };
    push @i, { op => 'ld',   k => 16, label => 'clonechk' };
    push @i, { op => 'jset', k => 0x7E020000, t => 'deny' };
    push @i, { op => 'ret',  k => 0x7fff0000 };
    push @i, { op => 'ret',  k => 0x00050001, label => 'deny' };
    push @i, { op => 'ret',  k => 0x00050026, label => 'enosys' };
    push @i, { op => 'ret',  k => 0x80000000, label => 'kill' };

    my %at;
    for my $n (0 .. $#i) { $at{ $i[$n]{label} } = $n if defined $i[$n]{label} }
    my $out = '';
    for my $n (0 .. $#i) {
        my $x = $i[$n];
        my @j = (0, 0);
        for my $s ([0, $x->{t}], [1, $x->{f}]) {
            next unless defined $s->[1];
            my $off = $at{ $s->[1] } - ($n + 1);
            $off >= 0 && $off <= 255 or die_("seccomp: internal jump error");
            $j[ $s->[0] ] = $off;
        }
        $out .= pack('SCCL', $op{ $x->{op} }, $j[0], $j[1], $x->{k});
    }
    return $out;
}

sub setpriv_has_seccomp { qx_('setpriv', '--help') =~ /--seccomp-filter/ ? 1 : 0 }

# ---------- jail runtime ----------
sub inner_script {
    my ($n, $r, $c, $idle) = @_;
    my $R  = sq($r);
    my $ro = !$idle && $c->{readonly} eq 'yes';
    my %vp = map { ((split /:/, $_, 2)[1] => 1) } @{ $c->{volumes} };
    my %tm;
    unless ($idle) {
        for (@{ $c->{tmpfs} }) { my ($p, $s) = split /:/, $_, 2; $tm{$p} = $s }
        if ($ro) { for my $p (qw(/run /var/tmp)) { $tm{$p} //= '16m' unless $vp{$p} } }
    }
    my $tfs = '';
    for my $p (sort { length $a <=> length $b } keys %tm) {
        my $dst = sq("$r$p");
        $tfs .= "mkdir -p $dst\nmount -t tmpfs -o mode=1777,size=$tm{$p} tmpfs $dst\n";
    }
    my $vol = '';
    for my $v (sort { length((split /:/, $a, 2)[1]) <=> length((split /:/, $b, 2)[1]) } @{ $c->{volumes} }) {
        my ($vn, $vpath) = split /:/, $v, 2;
        my ($dst, $src) = (sq("$r$vpath"), sq(vdir($n) . "/$vn"));
        $vol .= "mkdir -p $dst\nmount --bind $src $dst\n";
    }
    my $rodo = $ro ? "mount -o remount,bind,ro $R\n" : '';
    return <<"EOS";
set -e
hostname $n
mount --bind $R $R
mount -t tmpfs -o mode=1777 tmpfs $R/tmp
mount -t tmpfs -o mode=755,size=2m tmpfs $R/dev
for x in null zero full random urandom tty; do
  : > $R/dev/\$x
  mount --bind /dev/\$x $R/dev/\$x
done
mkdir -p $R/dev/pts $R/dev/shm
mount -t devpts -o newinstance,ptmxmode=0666,mode=620 devpts $R/dev/pts
mount -t tmpfs tmpfs $R/dev/shm
ln -sf pts/ptmx $R/dev/ptmx
ln -sf /proc/self/fd   $R/dev/fd
ln -sf /proc/self/fd/0 $R/dev/stdin
ln -sf /proc/self/fd/1 $R/dev/stdout
ln -sf /proc/self/fd/2 $R/dev/stderr
$tfs$vol
mkdir -p $R/.old
$rodo
cd $R
pivot_root . .old
umount -l /.old
rmdir /.old 2>/dev/null || true
if [ -s /etc/$NAME-start ]; then exec sh /etc/$NAME-start; else exec tail -f /dev/null; fi
EOS
}

sub start_script {
    my $c = shift;
    return '' unless length $c->{cmd};
    my $body = '';
    $body .= 'cd ' . sq($c->{workdir}) . "\n" if length $c->{workdir};
    for (@{ $c->{env} }) { my ($k, $v) = split /=/, $_, 2; $body .= "export $k=" . sq($v) . "\n" }
    $body .= "$c->{cmd}\n";
    return $body if $c->{user} eq 'root';
    return "exec su -s /bin/sh $c->{user} -c " . sq($body) . "\n";
}

sub write_hosts {
    my ($n, $c) = @_;
    my $t = "127.0.0.1 localhost\n::1 localhost\n$c->{ip} $n\n";
    for my $l (link_list($c)) {
        next if $l eq $n;
        my $lc = eval { load_conf($l) };
        if ($lc) { $t .= "$lc->{ip} $l\n" } else { warn "$NAME: $n links to '$l' which does not exist\n" }
    }
    spew(jdir($n) . '/root/etc/hosts', $t);
}

sub prepare_volumes {
    my ($n, $c) = @_;
    return unless @{ $c->{volumes} };
    make_path(vdir($n));
    chmod 0755, "$BASE/volumes", vdir($n);
    my $owner = service_owner($c);
    for my $v (@{ $c->{volumes} }) {
        my ($vn) = split /:/, $v, 2;
        my $src = vdir($n) . "/$vn";
        next if -d $src;
        make_path($src);
        chown $owner, $owner, $src;
        chmod 0755, $src;
    }
}

sub overlay_config {
    my $n = shift;
    my $cd = jdir($n) . '/config';
    return unless -d $cd;
    my $r = jdir($n) . '/root';
    run_ok('cp', '-a', "$cd/.", "$r/");
    chown $UIDBASE, $UIDBASE, $r;
    chmod 0755, $r;
    File::Find::find({ no_chdir => 1, wanted => sub {
        my $rel = substr($File::Find::name, length $cd);
        return if $rel eq '';
        my $t = "$r$rel";
        chown $UIDBASE, $UIDBASE, $t unless -l $t;
    } }, $cd);
}

sub do_start {
    my ($n, $c, $idle) = @_;
    my ($d, $oct) = (jdir($n), octet($c));
    my $r = "$d/root";
    my ($ns, $h, $p) = ("$NAME-$n", "fh$oct", "fp$oct");

    my @sec;
    if (!$idle && $c->{seccomp} ne 'off') {
        setpriv_has_seccomp() or die_("this util-linux has no 'setpriv --seccomp-filter'; use seccomp = off or upgrade util-linux");
        spew("$d/seccomp.bpf", seccomp_filter($c->{seccomp}));
        @sec = ('setpriv', '--seccomp-filter', "$d/seccomp.bpf");
    }

    spew("$r/etc/resolv.conf", host_dns());
    write_hosts($n, $c);
    ensure_user($n, $c);
    prepare_volumes($n, $c);
    setup_bridge();
    cg_setup($n, $c);
    silent('ip', 'netns', 'del', $ns);
    silent('ip', 'link', 'del', $h);
    run_ok('ip', 'netns', 'add', $ns);
    silent('ip', 'netns', 'exec', $ns, 'sysctl', '-qw', 'net.ipv4.ping_group_range=0 2147483647');
    silent('ip', 'netns', 'exec', $ns, 'sysctl', '-qw', 'net.ipv4.ip_unprivileged_port_start=0');
    run_ok('ip', 'link', 'add', $h, 'type', 'veth', 'peer', 'name', $p);
    run_ok('ip', 'link', 'set', $h, 'master', $BR, 'up');
    run_ok('ip', 'link', 'set', $p, 'netns', $ns);
    for my $a (['link', 'set', 'lo', 'up'], ['link', 'set', $p, 'name', 'eth0'],
               ['addr', 'add', "$c->{ip}/24", 'dev', 'eth0'], ['link', 'set', 'eth0', 'up'],
               ['route', 'add', 'default', 'via', "$SUBNET.1"]) {
        run_ok('ip', 'netns', 'exec', $ns, 'ip', @$a);
    }
    firewall_sync($n, $c);
    unless ($idle) { forwards('add', $c); overlay_config($n) }

    spew("$r/etc/$NAME-start", $idle ? '' : start_script($c));
    run_ok('chown', '-h', "$UIDBASE:$UIDBASE", "$r/etc/$NAME-start");
    make_path("$r/dev", "$r/proc", "$r/tmp");
    spew("$d/inner.sh", inner_script($n, $r, $c, $idle));

    my $pid = fork();
    defined $pid or die_("fork failed");
    if (!$pid) {
        POSIX::setsid();
        open(STDIN, '<', '/dev/null');
        open(STDOUT, '>', "$d/jail.log");
        open(STDERR, '>&', \*STDOUT);
        exec('ip', 'netns', 'exec', $ns, 'setpriv', '--bounding-set', $DROP,
             'unshare', '--user', "--map-users=0:$UIDBASE:65536", "--map-groups=0:$UIDBASE:65536",
             '--setuid', '0', '--setgid', '0',
             '--pid', '--mount', '--uts', '--ipc', '--fork', "--mount-proc=$r/proc",
             @sec, 'sh', "$d/inner.sh") or POSIX::_exit(127);
    }
    my $jpid;
    for (1 .. 40) {
        select(undef, undef, undef, 0.1);
        ($jpid) = split /\n/, qx_('pgrep', '-P', $pid);
        last if $jpid;
    }
    unless ($jpid) {
        my $log = slurp("$d/jail.log") // '';
        cmd_stop($n, 1);
        die_("jail failed to start:\n$log");
    }
    spew("$d/pid", "$jpid\n");
    cg_add($n, $jpid);
    return $jpid;
}

sub nsenter_cmd {
    my ($n, $uid, $gid) = @_;
    my $pid = pid_of($n);
    defined $pid or die_("$n is not running");
    return ('nsenter', '-t', $pid, '-U', '-S', $uid // 0, '-G', $gid // 0,
            '-n', '-m', '-u', '-i', '-p', '-r', '-w');
}
sub jail_run {
    my ($n, @cmd) = @_;
    system(nsenter_cmd($n), @cmd) == 0 or die_("step failed: @cmd");
}

sub copy_in {
    my ($n, $src, $dst) = @_;
    $dst =~ m{^/} && $dst !~ m{(^|/)\.\.(/|$)} or die_("destination must be an absolute path without '..'");
    -e $src or die_("no such file: $src");
    my $target = jdir($n) . "/root$dst";
    (my $parent = $target) =~ s{/[^/]*$}{};
    my @made = make_path($parent);
    chown $UIDBASE, $UIDBASE, @made if @made;
    run_ok('cp', '-a', $src, $target);
    run_ok('chown', '-R', '-h', "$UIDBASE:$UIDBASE", $target);
}

sub build_jail {
    my ($n, $c, $secs, $dir) = @_;
    my @steps = ini_all($secs, 'build');
    return unless @steps;
    print "building $n ...\n";
    my $ok = eval {
        do_start($n, $c, 1);
        for my $kv (@steps) {
            my ($k, $v) = @$kv;
            if    ($k eq 'packages') { jail_run($n, 'apk', 'add', '--no-cache', split ' ', $v) }
            elsif ($k eq 'run')      { jail_run($n, 'sh', '-c', $v) }
            elsif ($k eq 'copy')     {
                my ($src, $dst) = split /:/, $v, 2;
                copy_in($n, $src =~ m{^/} ? $src : "$dir/$src", $dst);
            }
        }
        1;
    };
    my $err = $@;
    eval { cmd_stop($n, 1) };
    unless ($ok) {
        chomp $err; $err =~ s/^\Q$NAME\E: //;
        die_("build failed: $err");
    }
}

# ---------- commands ----------
sub cmd_create {
    my ($n, @a) = @_;
    defined $n or usage();
    valid_name($n);
    my %o;
    GetOptionsFromArray(\@a, \%o, 'template=s', 'ip=s', 'mem=s', 'pids=s', 'cpu=s', 'cmd=s',
                        'forward=s', 'workdir=s', 'links=s', 'lan=s', 'user=s', 'uid=s', 'autostart',
                        'restart=s', 'health=s', 'seccomp=s',
                        'readonly', 'tmpfs=s@', 'env=s@', 'mount=s@') or exit 1;
    my $d = jdir($n);
    -e $d and die_("jail exists: $n");

    my ($c, $secs, $dir) = (new_conf());
    if ($o{template}) {
        my ($tc, $ts, $tpath, $hash, $tdir) = load_template($o{template});
        ($c, $secs, $dir) = ($tc, $ts, $tdir);
        $c->{template} = $tpath;
        $c->{template_hash} = $hash;
    }
    $c->{$_} = $o{$_} for grep { defined $o{$_} } qw(mem pids cpu forward cmd workdir links lan user uid restart health seccomp);
    $c->{autostart} = 1 if $o{autostart};
    $c->{readonly} = 'yes' if $o{readonly};
    set_env($c, $_)   for @{ $o{env}   // [] };
    set_mount($c, $_) for @{ $o{mount} // [] };
    set_tmpfs($c, $_) for @{ $o{tmpfs} // [] };
    $c->{ip} = $o{ip} // alloc_ip();
    validate_conf($c, $n);

    my $had_vol = -d vdir($n);
    make_path($d);
    chmod 0755, $BASE, "$BASE/jails", $d;
    make_root($n);
    make_path("$d/config");
    save_conf($n, $c);
    if ($secs) {
        unless (eval { build_jail($n, $c, $secs, $dir); 1 }) {
            my $e = $@; chomp $e;
            remove_tree($d);
            remove_tree(vdir($n)) unless $had_vol;
            die "$e (jail removed)\n";
        }
    }
    print "created $n  ip=$c->{ip}  user=$c->{user}\n";
}

sub cmd_rebuild {
    my ($n, @a) = @_;
    defined $n or usage();
    valid_name($n);
    my %o;
    GetOptionsFromArray(\@a, \%o, 'reset') or exit 1;
    my $d = jdir($n);
    my $c = load_conf($n);
    length $c->{template} or die_("$n was not created from a template");
    my ($tc, $secs, $tpath, $hash, $tdir) = load_template($c->{template});

    my $bakconf = slurp("$d/jail.conf");
    if ($o{reset}) {
        my $ip = $c->{ip};
        $c = $tc;
        $c->{ip} = $ip;
        $c->{template} = $tpath;
    }
    $c->{template_hash} = $hash;
    validate_conf($c, $n);

    if (-d "$d/root.old") { -d "$d/root" ? remove_tree("$d/root.old") : rename("$d/root.old", "$d/root") }
    my $was = pid_of($n) ? 1 : 0;
    cmd_stop($n, 1);
    rename("$d/root", "$d/root.old") or die_("cannot move old root: $!");
    my $ok = eval {
        make_root($n);
        save_conf($n, $c);
        build_jail($n, $c, $secs, $tdir);
        1;
    };
    my $err = $@;
    unless ($ok) {
        eval { cmd_stop($n, 1) };
        remove_tree("$d/root");
        rename("$d/root.old", "$d/root");
        spew("$d/jail.conf", $bakconf);
        chomp $err;
        die "$err (old jail restored)\n";
    }
    remove_tree("$d/root.old");
    print "rebuilt $n from $tpath", ($o{reset} ? " (settings reset to template)" : ''), "\n";
    cmd_start($n) if $was;
}

sub cmd_clone {
    my ($src, $new) = @_;
    defined $new or usage();
    valid_name($new);
    pid_of($src) and die_("stop $src before cloning");
    my $c = load_conf($src);
    -e jdir($new) and die_("jail exists: $new");
    run_ok('cp', '-a', '--reflink=auto', jdir($src), jdir($new));
    unlink map { jdir($new) . "/$_" } qw(pid jail.log want health restarts);
    $c->{ip} = alloc_ip();
    $c->{forward} = '';
    save_conf($new, $c);
    spew(jdir($new) . '/root/etc/hostname', "$new\n");
    print "cloned $src -> $new  ip=$c->{ip}", (@{ $c->{volumes} } ? "  (volumes start empty)" : ''), "\n";
}

sub cmd_start {
    my ($n, $internal) = @_;
    defined $n or usage();
    valid_name($n);
    my $c = load_conf($n);
    validate_conf($c, $n);
    pid_of($n) and die_("$n is already running");
    my $pid = do_start($n, $c, 0);
    spew(jdir($n) . '/want', "1\n");
    unlink map { jdir($n) . "/$_" } qw(restarts health) unless $internal;
    print "started $n  ip=$c->{ip}  pid=$pid  user=$c->{user}  mem=$c->{mem}  pids=$c->{pids}  lan=$c->{lan}  readonly=$c->{readonly}  seccomp=$c->{seccomp}",
          (length $c->{links} ? "  links=$c->{links}" : ''),
          (@{ $c->{volumes} } ? "  volumes=" . scalar(@{ $c->{volumes} }) : ''), "\n";
    print "note: the service runs as root inside the jail; set user = app to run it as non-root\n"
        if $c->{user} eq 'root' && length $c->{cmd};
}

sub cmd_stop {
    my ($n, $quiet) = @_;
    defined $n or usage();
    my $c = load_conf($n);
    my $pid = pid_of($n);
    cg_write("$CG/$NAME-$n/cgroup.kill", '1');
    kill 9, $pid if $pid;
    unlink jdir($n) . '/pid';
    unlink jdir($n) . '/health';
    unlink jdir($n) . '/want' unless $quiet;
    forwards('del', $c);
    for (1 .. 20) { last if !-d "$CG/$NAME-$n" || rmdir "$CG/$NAME-$n"; select(undef, undef, undef, 0.1) }
    silent('ip', 'netns', 'del', "$NAME-$n");
    silent('ip', 'link', 'del', 'fh' . octet($c));
    eval { firewall_sync() };
    print "stopped $n\n" unless $quiet;
}

sub cmd_restart { cmd_stop($_[0]); cmd_start($_[0]) }

sub cmd_destroy {
    my ($n, @a) = @_;
    defined $n or usage();
    valid_name($n);
    my %o;
    GetOptionsFromArray(\@a, \%o, 'purge') or exit 1;
    load_conf($n);
    cmd_stop($n, 1);
    remove_tree(jdir($n));
    if ($o{purge}) { remove_tree(vdir($n)); print "destroyed $n (volumes removed)\n" }
    else { print "destroyed $n", (-d vdir($n) ? " (volumes kept in " . vdir($n) . ")" : ''), "\n" }
}

sub cmd_exec {
    my ($n, @cmd) = @_;
    defined $n or usage();
    @cmd = ('/bin/sh', '-l') unless @cmd;
    my @ns = nsenter_cmd($n);
    cg_add($n, $$);
    exec(@ns, @cmd) or die_("nsenter failed");
}

sub cmd_console {
    my ($n, $user) = @_;
    defined $n or usage();
    my ($uid, $gid, $home) = (0, 0, '/root');
    $user //= 'root';
    if ($user ne 'root') {
        ($uid, $gid, $home) = user_ids($n, $user);
        defined $uid or die_("no such user in $n: $user");
    }
    my @ns = nsenter_cmd($n, $uid, $gid);
    my @env = $uid ? ('env', "HOME=$home", "USER=$user", "LOGNAME=$user") : ();
    cg_add($n, $$);
    exec(@ns, @env, '/bin/sh', '-l') or die_("nsenter failed");
}

sub cmd_set {
    my ($n, @kv) = @_;
    defined $n && @kv or usage();
    my $c = load_conf($n);
    for (@kv) {
        /^(\w+)=(.*)$/ or die_("bad setting: $_");
        my ($k, $v) = ($1, $2);
        if    ($k eq 'env')     { set_env($c, $v) }
        elsif ($k eq 'mount')   { set_mount($c, $v) }
        elsif ($k eq 'unmount') { @{ $c->{volumes} } = grep { (split /:/, $_, 2)[0] ne $v } @{ $c->{volumes} } }
        elsif ($k eq 'tmpfs')   { set_tmpfs($c, $v) }
        elsif ($k eq 'untmpfs') { @{ $c->{tmpfs} } = grep { (split /:/, $_, 2)[0] ne $v } @{ $c->{tmpfs} } }
        elsif ($k eq 'ip' || $JAIL_KEYS{$k} || $RUN_KEYS{$k}) { $c->{$k} = $v }
        else  { die_("unknown setting: $k") }
    }
    validate_conf($c, $n);
    save_conf($n, $c);
    if (pid_of($n)) { print "saved (restart $n to apply)\n" } else { print "saved\n" }
}

sub cmd_edit {
    my $n = shift;
    defined $n or usage();
    load_conf($n);
    my $f = jdir($n) . '/jail.conf';
    my $bak = slurp($f);
    my $ed = $ENV{VISUAL} // $ENV{EDITOR} // 'vi';
    system(split(' ', $ed), $f);
    my $ok = eval { validate_conf(load_conf($n), $n); 1 };
    unless ($ok) { print STDERR $@; spew($f, $bak); die_("invalid config, changes reverted") }
    print "saved", (pid_of($n) ? " (restart $n to apply)" : ''), "\n";
}

sub cmd_push {
    my ($n, $src, $dst) = @_;
    defined $dst or usage();
    load_conf($n);
    copy_in($n, $src, $dst);
    print "pushed $src -> $n:$dst  (owned by jail root; readable by all users if mode allows)\n";
}

sub cmd_volumes {
    printf "%-14s %-14s %-9s %-8s %s\n", qw(JAIL VOLUME STATE SIZE HOST-PATH);
    opendir(my $dh, "$BASE/volumes") or return;
    for my $j (sort grep { !/^\./ } readdir $dh) {
        opendir(my $vh, "$BASE/volumes/$j") or next;
        for my $v (sort grep { !/^\./ } readdir $vh) {
            my $path = "$BASE/volumes/$j/$v";
            my ($size) = split /\s+/, qx_('du', '-sh', $path);
            my $state = 'orphan';
            if (-f jdir($j) . '/jail.conf') {
                my $c = load_conf($j);
                $state = (grep { (split /:/, $_, 2)[0] eq $v } @{ $c->{volumes} }) ? 'attached' : 'unused';
            }
            printf "%-14s %-14s %-9s %-8s %s\n", $j, $v, $state, $size // '?', $path;
        }
    }
}

sub cmd_volume {
    my ($sub, $n, $v) = @_;
    ($sub // '') eq 'rm' && defined $v or usage();
    valid_name($n);
    $v =~ /^[A-Za-z0-9][A-Za-z0-9_.-]{0,40}$/ or die_("bad volume name");
    -f jdir($n) . '/jail.conf' && pid_of($n) and die_("stop $n first");
    my $p = vdir($n) . "/$v";
    -d $p or die_("no such volume: $n/$v");
    remove_tree($p);
    print "removed volume $n/$v\n";
}

sub cmd_firewall {
    my $sub = shift // 'sync';
    if ($sub eq 'show') {
        system('iptables', '-w', '-S', $FW_FWD);
        system('iptables', '-w', '-S', $FW_IN);
        return;
    }
    $sub eq 'sync' or usage();
    setup_bridge();
    firewall_sync();
    print "firewall synced\n";
}

sub drift {
    my $c = shift;
    return 'none' unless length $c->{template};
    my $t = slurp($c->{template});
    return 'template file missing' unless defined $t;
    return sha256_hex($t) eq $c->{template_hash} ? 'in sync' : 'template changed since build (run: rebuild)';
}

sub cmd_info {
    my $n = shift; defined $n or usage();
    my $c = load_conf($n);
    for my $k (qw(ip mem pids cpu forward autostart links lan readonly seccomp user uid
                  restart restart_max health health_interval health_retries health_start cmd workdir)) {
        print "$k = $c->{$k}\n";
    }
    print "env = $_\n" for @{ $c->{env} };
    for (@{ $c->{volumes} }) { my ($v, $p) = split /:/, $_, 2; print "volume = $p  <-  ", vdir($n), "/$v\n" }
    print "tmpfs = $_\n" for @{ $c->{tmpfs} };
    print "template = ", ($c->{template} || '-'), "\n";
    print "template state = ", drift($c), "\n";
    print "pid = ", (pid_of($n) // 'not running'), "\n";
}

sub cmd_diff {
    my $n = shift; defined $n or usage();
    my $c = load_conf($n);
    length $c->{template} or die_("$n was not created from a template");
    my ($t) = load_template($c->{template});
    my $any = 0;
    for my $k (qw(mem pids cpu forward autostart links lan readonly seccomp user uid
                  restart restart_max health health_interval health_retries health_start cmd workdir)) {
        next if $c->{$k} eq $t->{$k};
        print "$k:\n  jail:     $c->{$k}\n  template: $t->{$k}\n"; $any = 1;
    }
    for my $k (qw(env volumes tmpfs)) {
        my ($j, $tt) = (join(' ', @{ $c->{$k} }), join(' ', @{ $t->{$k} }));
        next if $j eq $tt;
        print "$k differs\n  jail:     $j\n  template: $tt\n"; $any = 1;
    }
    print "jail settings match the template\n" unless $any;
    print "template state: ", drift($c), "\n";
}

sub cmd_list {
    printf "%-14s %-6s %-16s %-14s %-8s %-8s %-4s %-3s %-8s %-5s %-4s %s\n",
        qw(NAME STATE HEALTH IP USER MEM LAN RO SECCOMP BOOT VOL FORWARD);
    for my $n (jails()) {
        my $c = load_conf($n);
        my ($h) = split /\n/, (slurp(jdir($n) . '/health') // '');
        $h = '-' unless defined $h && length $h;
        printf "%-14s %-6s %-16s %-14s %-8s %-8s %-4s %-3s %-8s %-5s %-4d %s\n", $n,
            (pid_of($n) ? 'up' : 'down'), $h, $c->{ip}, $c->{user}, $c->{mem}, $c->{lan},
            $c->{readonly}, $c->{seccomp}, ($c->{autostart} ? 'yes' : 'no'),
            scalar(@{ $c->{volumes} }), $c->{forward};
    }
}

sub cmd_logs {
    my $n = shift; defined $n or usage();
    load_conf($n);
    my @l = split /^/, (slurp(jdir($n) . '/jail.log') // '');
    print @l[ ($#l > 49 ? $#l - 49 : 0) .. $#l ] if @l;
}

# ---------- supervisor / health ----------
my (%LAST, %FAILS, %SEEN);

sub check_health {
    my ($n, $c) = @_;
    my ($type, $arg) = split /:/, $c->{health}, 2;
    if ($type eq 'tcp') {
        require IO::Socket::INET;
        my $s = IO::Socket::INET->new(PeerAddr => $c->{ip}, PeerPort => $arg,
                                      Proto => 'tcp', Timeout => 3) or return 0;
        close $s;
        return 1;
    }
    my @ns = eval { nsenter_cmd($n) } or return 0;
    return system('timeout', '5', @ns, 'sh', '-c', $arg) == 0;
}

sub restart_jail {
    my ($n, $c, $why) = @_;
    my ($d, $now) = (jdir($n), time);
    my $f = "$d/restarts";
    my @t = grep { /^\d+$/ && $now - $_ < 600 }
            map  { s/\s+$//r } split /^/, (slurp($f) // '');
    if (@t >= $c->{restart_max}) {
        warn "$NAME: $n: restart limit reached ($c->{restart_max} in 10 min), giving up\n";
        unlink "$d/want";
        spew("$d/health", "gave up\n");
        return;
    }
    spew($f, join('', map {"$_\n"} @t, $now));
    warn "$NAME: restarting $n ($why)\n";
    eval { cmd_stop($n, 1); cmd_start($n, 1); 1 } or warn "$NAME: restart of $n failed: $@";
}

sub supervise_once {
    for my $n (jails()) {
        my $c = eval { load_conf($n) } or next;
        my $d = jdir($n);
        next unless -e "$d/want";
        my $pid = pid_of($n);
        if (!$pid) {
            restart_jail($n, $c, 'not running') if $c->{restart} eq 'yes';
            next;
        }
        next unless length $c->{health};
        if (($SEEN{$n} // 0) != $pid) {
            $SEEN{$n}  = $pid;
            $FAILS{$n} = 0;
            $LAST{$n}  = time + $c->{health_start} - $c->{health_interval};
        }
        next if $LAST{$n} + $c->{health_interval} > time;
        $LAST{$n} = time;
        if (check_health($n, $c)) {
            $FAILS{$n} = 0;
            spew("$d/health", "healthy\n");
        } else {
            $FAILS{$n}++;
            spew("$d/health", "unhealthy ($FAILS{$n}/$c->{health_retries})\n");
            restart_jail($n, $c, 'health check failed')
                if $FAILS{$n} >= $c->{health_retries} && $c->{restart} eq 'yes';
        }
    }
}

sub cmd_supervise {
    $SIG{TERM} = $SIG{INT} = sub { exit 0 };
    print "supervising jails\n";
    while (1) {
        eval { supervise_once(); 1 } or warn $@;
        sleep 2;
    }
}

sub cmd_health {
    my $n = shift;
    defined $n or usage();
    my $c = load_conf($n);
    pid_of($n) or die_("$n is not running");
    length $c->{health} or die_("$n has no health check configured");
    my $ok = check_health($n, $c);
    print $ok ? "healthy\n" : "unhealthy\n";
    exit($ok ? 0 : 1);
}

sub cmd_boot     { for my $n (jails()) { next unless load_conf($n)->{autostart}; pid_of($n) or eval { cmd_start($n) } } }
sub cmd_shutdown { for my $n (jails()) { pid_of($n) and cmd_stop($n) } }

sub cmd_install {
    my $self = abs_path($0);
    run_ok('install', '-m', '0755', $self, "/usr/local/bin/$NAME");
    if (-d '/run/systemd/system') {
        spew("/etc/systemd/system/$NAME.service", <<"EOS");
[Unit]
Description=$NAME jails
After=network-online.target

[Service]
Type=simple
ExecStartPre=/usr/local/bin/$NAME boot
ExecStart=/usr/local/bin/$NAME supervise
ExecStop=/usr/local/bin/$NAME shutdown

[Install]
WantedBy=multi-user.target
EOS
        run_ok('systemctl', 'daemon-reload');
        run_ok('systemctl', 'enable', "$NAME.service");
    } else {
        spew("/etc/init.d/$NAME", <<"EOS");
#!/sbin/openrc-run
description="$NAME jails"
command=/usr/local/bin/$NAME
command_args="supervise"
command_background=true
pidfile=/run/$NAME.pid
depend() { need net; }
start_pre() { /usr/local/bin/$NAME boot; }
stop_post() { /usr/local/bin/$NAME shutdown; }
EOS
        chmod 0755, "/etc/init.d/$NAME";
        run_ok('rc-update', 'add', $NAME, 'default');
    }
    print "installed /usr/local/bin/$NAME and boot service\n";
}

sub cmd_doctor {
    my $bad = 0;
    for my $b (qw(ip iptables iptables-restore unshare nsenter setpriv tar pgrep chown cp du timeout)) {
        my $ok = which($b); $bad++ unless $ok;
        printf "%-14s %s\n", $b, $ok ? 'ok' : 'MISSING';
    }
    printf "%-14s %s\n", 'curl/wget', (which('curl') || which('wget')) ? 'ok' : 'MISSING';
    my ($v) = qx_('unshare', '--version') =~ /(\d+\.\d+)/;
    printf "%-14s %s\n", 'util-linux', defined $v ? ($v >= 2.38 ? "$v ok" : "$v TOO OLD (need 2.38+)") : 'unknown';
    printf "%-14s %s\n", 'cgroup v2', -f "$CG/cgroup.controllers" ? 'ok' : 'MISSING';
    my $arch = qx_('uname', '-m'); chomp $arch;
    printf "%-14s %s\n", 'seccomp', (setpriv_has_seccomp() && $SC{$arch})
        ? "ok ($arch)" : "unavailable (needs setpriv --seccomp-filter and x86_64/aarch64); use seccomp = off";
    silent('modprobe', 'br_netfilter');
    my $bn = -e '/proc/sys/net/bridge/bridge-nf-call-iptables';
    $bad++ unless $bn;
    printf "%-14s %s\n", 'br_netfilter', $bn ? 'ok' : 'MISSING (jail-to-jail rules not enforceable)';
    exit($bad ? 1 : 0);
}

sub usage {
    print STDERR <<"EOS";
usage: $NAME COMMAND [args]
  create NAME [--template FILE] [--ip IP] [--mem 512M] [--pids N] [--cpu "Q P"]
              [--cmd CMD] [--workdir DIR] [--env K=V]... [--forward 8080:80,...]
              [--links a,b] [--lan yes|no] [--mount NAME:/path]... [--tmpfs /path[:size]]...
              [--user NAME|root] [--uid N] [--readonly] [--seccomp off|default|strict]
              [--autostart] [--restart yes|no] [--health tcp:PORT|cmd:COMMAND]
  template check FILE  validate a template file
  rebuild NAME [--reset]  recreate the jail's filesystem from its template, keep volumes
  clone SRC NEW        copy a jail (new IP, empty volumes)
  start|stop|restart NAME
  destroy NAME [--purge]  remove a jail (volumes are kept unless --purge)
  exec NAME [CMD...]   run a command in a jail as root (not seccomp-filtered)
  console NAME [USER]  shell inside a jail (default root; give the service user to test as it)
  set NAME key=value.. keys: ip mem pids cpu forward autostart links lan readonly seccomp cmd workdir
                        env user uid mount unmount tmpfs untmpfs restart restart_max
                        health health_interval health_retries health_start
  edit NAME            edit jail.conf in \$EDITOR (validated)
  info NAME            resolved config and template state
  diff NAME            jail config vs its template
  push NAME SRC DEST   copy a file or directory into the jail
  volumes              list all volumes (attached / unused / orphan)
  volume rm JAIL NAME  delete one volume's data
  health NAME          run the jail's health check once
  supervise            watch jails: restart dead ones, run health checks
  firewall [sync|show] rebuild or show the firewall chains
  list | logs NAME
  boot | shutdown      start autostart jails / stop all
  install              install to /usr/local/bin and enable boot service (runs boot + supervise)
  doctor               check required tools

Services run as the non-root user 'app' (uid 1000) by default; use user = root to opt out.
readonly = yes mounts the root filesystem read-only (volumes, /tmp, /run, /var/tmp stay writable).
seccomp = default blocks dangerous syscalls (kexec, modules, bpf, keyring, perf, ...);
          strict also blocks creating new namespaces. Default is off.
Volumes live in $BASE/volumes/JAIL/NAME and survive rebuild and destroy.
Network: a jail reaches the internet and its DNS only; links = a,b adds jails, lan = yes adds private networks.
Per-jail files in $BASE/jails/NAME/config/ are copied into the jail at every start.
restart = yes makes 'supervise' restart a jail that died or failed its health check.
EOS
    exit 1;
}

# ---------- inherited file descriptors ----------
sub close_stray_fds {
    opendir(my $dh, '/proc/self/fd') or return;
    my @fds = grep { /^\d+$/ && $_ > 2 } readdir $dh;
    closedir $dh;
    my $n = 0;
    for my $fd (@fds) { $n++ if POSIX::close($fd) }
    warn "$NAME: closed $n inherited file descriptor(s)\n" if $n;
}

# ---------- main ----------
$| = 1;
$< == 0 or do { print STDERR "$NAME: run as root\n"; exit 1 };
close_stray_fds();
my ($cmd, @args) = @ARGV;
defined $cmd or usage();
my %dispatch = (
    create => \&cmd_create, rebuild => \&cmd_rebuild, clone => \&cmd_clone, start => \&cmd_start,
    stop => \&cmd_stop, restart => \&cmd_restart, destroy => \&cmd_destroy,
    exec => \&cmd_exec, console => \&cmd_console, set => \&cmd_set, edit => \&cmd_edit,
    push => \&cmd_push, volumes => \&cmd_volumes, volume => \&cmd_volume,
    firewall => \&cmd_firewall, list => \&cmd_list, info => \&cmd_info, diff => \&cmd_diff,
    logs => \&cmd_logs, template => \&cmd_template, boot => \&cmd_boot,
    shutdown => \&cmd_shutdown, install => \&cmd_install, doctor => \&cmd_doctor,
    supervise => \&cmd_supervise, health => \&cmd_health,
);
my $fn = $dispatch{$cmd} or usage();
eval { $fn->(@args); 1 } or do { print STDERR $@; exit 1 };
