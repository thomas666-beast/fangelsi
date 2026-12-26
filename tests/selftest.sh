#!/bin/sh
# Smoke test for fangelsi. Run as root: sudo sh tests/selftest.sh ./fangelsi
# Failing commands print their own output, and negative tests only count
# when the jail they probe is really running.
F=${1:-./fangelsi}
fail=0
ok()   { printf 'ok    %s\n' "$1"; }
bad()  { printf 'FAIL  %s\n' "$1"; fail=1; }

check() {
    desc=$1; shift
    out=$("$@" 2>&1); rc=$?
    if [ $rc -eq 0 ]; then ok "$desc"; else
        bad "$desc"
        printf '%s\n' "$out" | tail -n 10 | sed 's/^/        | /'
    fi
}
not() {
    desc=$1; shift
    if "$@" >/dev/null 2>&1; then bad "$desc"; else ok "$desc"; fi
}
up() { $F exec "$1" true >/dev/null 2>&1; }
neg() {
    jail=$1; desc=$2; shift 2
    if up "$jail"; then not "$desc" "$@"; else bad "$desc (jail $jail is not running, so this test is meaningless)"; fi
}
stop_here() {
    echo "Stopping early: later tests depend on this one."
    echo "Jails ta/tb were left in place. Inspect with:"
    echo "  sudo $F start ta ; sudo $F logs ta ; sudo $F list"
    exit 1
}

check "doctor"                         $F doctor
$F destroy ta --purge >/dev/null 2>&1; $F destroy tb --purge >/dev/null 2>&1

check "create a"                       $F create ta --cmd 'sleep 3600'
check "create b (links a)"             $F create tb --cmd 'sleep 3600' --links ta
check "start a"                        $F start ta
check "start b"                        $F start tb
[ $fail -eq 0 ] || stop_here

IPA=$($F info ta | sed -n 's/^ip = //p')
IPB=$($F info tb | sed -n 's/^ip = //p')

check "linked jail reaches target"     $F exec tb ping -c1 -W2 "$IPA"
neg   ta "unlinked direction is blocked"  $F exec ta ping -c1 -W2 "$IPB"
check "internet reachable"             $F exec ta ping -c1 -W3 1.1.1.1
neg   ta "private LAN blocked (lan=no)"   $F exec ta ping -c1 -W2 192.168.1.1

service_user_ok() {
    pid=$(cat /var/fangelsi/jails/ta/pid) || return 1
    uid=$(awk '/^Uid:/ {print $2}' /proc/$pid/status)
    echo "jail init host uid: $uid (expect 101000)"
    $F exec ta ps -o user,args
    [ "$uid" = 101000 ]
}
check "service runs as app (non-root)" service_user_ok

check "set readonly"                   $F set ta readonly=yes
check "restart ta"                     $F restart ta
neg   ta "read-only root rejects writes"  $F exec ta touch /etc/x
check "tmp is writable"                $F exec ta touch /tmp/x

check "set seccomp strict"             $F set ta seccomp=strict
check "restart ta (seccomp)"           $F restart ta
PID=$(cat /var/fangelsi/jails/ta/pid 2>/dev/null)
check "seccomp active"                 sh -c "grep -q '^Seccomp:[[:space:]]*2' /proc/$PID/status"
check "no_new_privs set"               sh -c "grep -q '^NoNewPrivs:[[:space:]]*1' /proc/$PID/status"

check "volume mount config"            $F set ta mount=data:/var/lib/app
check "restart ta (volume)"            $F restart ta
check "volume listed"                  sh -c "$F volumes | grep -q ' data '"

check "destroy keeps volume"           $F destroy ta
check "volume now orphan"              sh -c "$F volumes | grep -q orphan"
check "volume rm"                      $F volume rm ta data
check "cleanup b"                      $F destroy tb --purge

[ $fail -eq 0 ] && echo "ALL PASSED" || { echo "SOME TESTS FAILED"; exit 1; }
