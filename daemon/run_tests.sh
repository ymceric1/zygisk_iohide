#!/bin/sh
# End-to-end tests for iohide_daemon + dtest_target.
# Usage: ./run_tests.sh
set -u

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
V3=$(CDPATH= cd -- "$HERE/.." && pwd)
DAEMON="$V3/build/iohide_daemon"
BPFOBJ="$V3/build/iohide.bpf.o"
TARGET="$HERE/dtest_target"
RUN="$HERE/test_run"

PASS=0
FAIL=0
DPID=""
DPID2=""
STRACE_PID=""

pass() { PASS=$((PASS + 1)); printf 'PASS: %s\n' "$*"; }
fail() { FAIL=$((FAIL + 1)); printf 'FAIL: %s\n' "$*" >&2; }

check_eq() {
    # check_eq <name> <got> <want>
    if [ "$2" = "$3" ]; then
        pass "$1 = $2"
    else
        fail "$1: got '$2', want '$3'"
    fi
}

cleanup() {
    if [ -n "$DPID" ]; then kill -TERM "$DPID" 2>/dev/null || true; fi
    if [ -n "$DPID2" ]; then kill -TERM "$DPID2" 2>/dev/null || true; fi
    if [ -n "$STRACE_PID" ]; then kill -TERM "$STRACE_PID" 2>/dev/null || true; fi
}
trap cleanup EXIT INT TERM

get_io_val() {
    # get_io_val <file> <block prefix> <key with colon>
    awk -v blk="$2" -v key="$3" '
        $0 ~ ("^== " blk) { inb = 1; next }
        /^== / { inb = 0 }
        inb && $1 == key { print $2; exit }
    ' "$1"
}

get_status_val() {
    # get_status_val <file> <block prefix> <key with colon>
    get_io_val "$1" "$2" "$3"
}

get_block_n() {
    awk -v blk="$2" '
        $0 ~ ("^== " blk) {
            for (i = 1; i <= NF; i++)
                if ($i ~ /^read_n=/) { sub(/^read_n=/, "", $i); print $i; exit }
        }
    ' "$1"
}

get_real_n() {
    awk '/^real_read / {
        for (i = 1; i <= NF; i++)
            if ($i ~ /^n=/) { sub(/^n=/, "", $i); print $i; exit }
    }' "$1"
}

get_prctl_seccomp() {
    awk '/^pid=/ {
        for (i = 1; i <= NF; i++)
            if ($i ~ /^prctl_seccomp=/) { sub(/^prctl_seccomp=/, "", $i); print $i; exit }
    }' "$1"
}

write_dynamic_cfg() {
    cat > "$1" <<'EOF'
# iohide v3 daemon test config (dynamic)
enabled=1
targets=dtest_target
match_isolated=1
match_exact=1
match_child=1
io_mode=dynamic
base_rchar=4096
base_syscr=8
hide_status=1
hide_fdmeta=1
hide_sigquery=1
log=1
EOF
}

write_fixed_cfg() {
    cat > "$1" <<'EOF'
# iohide v3 daemon test config (fixed)
enabled=1
targets=dtest_target
match_isolated=1
match_exact=1
match_child=1
io_mode=fixed
base_rchar=123456
base_syscr=77
hide_status=1
hide_fdmeta=1
hide_sigquery=1
log=1
EOF
}

rm -rf "$RUN"
mkdir -p "$RUN"
CFG="$RUN/config.conf"
LOG="$RUN/iohide.log"
PIDF="$RUN/iohide.pid"
TRACE="$RUN/strace.log"

echo "=== 0. Host baseline ==="
BASE_STATUS="/proc/$$/status"
BASE_SECCOMP=$(awk '$1 == "Seccomp:" { print $2 }' "$BASE_STATUS")
BASE_FILTERS=$(awk '$1 == "Seccomp_filters:" { print $2 }' "$BASE_STATUS")
BASE_NNP=$(awk '$1 == "NoNewPrivs:" { print $2 }' "$BASE_STATUS")
BASE_SIGCGT=$(awk '$1 == "SigCgt:" { print $2 }' "$BASE_STATUS")
echo "host status: Seccomp=$BASE_SECCOMP Seccomp_filters=$BASE_FILTERS NoNewPrivs=$BASE_NNP SigCgt=$BASE_SIGCGT"

sh -c 'exec cat /proc/self/io' > "$RUN/nontarget_cat_before.out" 2>&1

write_dynamic_cfg "$CFG"

echo "=== 1. Start foreground daemon under strace (bpf,perf_event_open) ==="
strace -f -e trace=bpf,perf_event_open -s 80 -o "$TRACE" \
    "$DAEMON" -f -c "$CFG" -b "$BPFOBJ" -l "$LOG" -p "$PIDF" \
    > "$RUN/daemon.stdout" 2> "$RUN/daemon.stderr" &
STRACE_PID=$!

ready=0
i=0
while [ "$i" -lt 80 ]; do
    if [ -f "$PIDF" ] && grep -q "all 2 program(s) attached" "$LOG" 2>/dev/null; then
        ready=1
        break
    fi
    if ! kill -0 "$STRACE_PID" 2>/dev/null; then
        break
    fi
    sleep 0.15
    i=$((i + 1))
done
if [ "$ready" != 1 ]; then
    fail "daemon did not become ready under strace"
    echo "--- daemon log ---"
    cat "$LOG" 2>/dev/null
    echo "--- daemon stderr ---"
    cat "$RUN/daemon.stderr" 2>/dev/null
    exit 1
fi
DPID=$(cat "$PIDF")
pass "daemon ready under strace (pid=$DPID)"

echo "=== 2. Dynamic mode: target dtest_target ==="
"$TARGET" /etc/hostname > "$RUN/target_dynamic.out" 2>&1
check_eq "target dynamic exit code" "$?" "0"

for key in wchar: syscw: read_bytes: write_bytes: cancelled_write_bytes:; do
    val=$(get_io_val "$RUN/target_dynamic.out" "io-first" "$key")
    check_eq "dynamic first $key" "$val" "0"
done
first_rchar=$(get_io_val "$RUN/target_dynamic.out" "io-first" "rchar:")
check_eq "dynamic first rchar:" "$first_rchar" "4096"
first_syscr=$(get_io_val "$RUN/target_dynamic.out" "io-first" "syscr:")
check_eq "dynamic first syscr:" "$first_syscr" "8"

second_rchar=$(get_io_val "$RUN/target_dynamic.out" "io-second" "rchar:")
second_syscr=$(get_io_val "$RUN/target_dynamic.out" "io-second" "syscr:")
second_wchar=$(get_io_val "$RUN/target_dynamic.out" "io-second" "wchar:")
second_syscw=$(get_io_val "$RUN/target_dynamic.out" "io-second" "syscw:")
first_n=$(get_block_n "$RUN/target_dynamic.out" "io-first")
real_n=$(get_real_n "$RUN/target_dynamic.out")
expected_rchar=$((4096 + first_n + real_n))
echo "dynamic detail: first_read_n=$first_n real_read_n=$real_n; second rchar=$second_rchar (expect $expected_rchar), syscr=$second_syscr, wchar=$second_wchar, syscw=$second_syscw"
check_eq "dynamic second rchar:" "$second_rchar" "$expected_rchar"
check_eq "dynamic second syscr:" "$second_syscr" "10"
if [ "$second_rchar" -gt 4096 ] && [ "$second_syscr" -gt 8 ]; then
    pass "dynamic counters increased after real read (rchar $first_rchar -> $second_rchar, syscr $first_syscr -> $second_syscr)"
else
    fail "dynamic counters did not increase"
fi
if [ "$second_wchar" -gt 0 ] && [ "$second_syscw" -gt 0 ]; then
    pass "dynamic wchar/syscw also reflect real output writes (wchar=$second_wchar syscw=$second_syscw)"
else
    fail "dynamic wchar/syscw did not increase"
fi

echo "=== 3. Non-target process (cat /proc/self/io) reads real values ==="
sh -c 'exec cat /proc/self/io' > "$RUN/nontarget_cat.out" 2>&1
nt_rchar=$(awk '$1 == "rchar:" { print $2; exit }' "$RUN/nontarget_cat.out")
nt_syscr=$(awk '$1 == "syscr:" { print $2; exit }' "$RUN/nontarget_cat.out")
nt_before_rchar=$(awk '$1 == "rchar:" { print $2; exit }' "$RUN/nontarget_cat_before.out")
nt_before_syscr=$(awk '$1 == "syscr:" { print $2; exit }' "$RUN/nontarget_cat_before.out")
echo "non-target cat: before daemon rchar=$nt_before_rchar syscr=$nt_before_syscr; with daemon rchar=$nt_rchar syscr=$nt_syscr"
if [ "$nt_rchar" = "4096" ] && [ "$nt_syscr" = "8" ]; then
    fail "non-target cat unexpectedly got fake values 4096/8"
else
    pass "non-target cat got real values (rchar=$nt_rchar syscr=$nt_syscr, not fake 4096/8)"
fi
if [ "$nt_rchar" = "$nt_before_rchar" ] && [ "$nt_syscr" = "$nt_before_syscr" ]; then
    pass "non-target cat output matches its pre-daemon real baseline ($nt_before_rchar/$nt_before_syscr)"
else
    echo "NOTE: non-target cat values differ slightly from pre-daemon run (normal for dynamic counters)"
fi

echo "=== 4. Seccomp/status baseline unchanged in target ==="
t_sec=$(get_status_val "$RUN/target_dynamic.out" "status-before" "Seccomp:")
t_filters=$(get_status_val "$RUN/target_dynamic.out" "status-before" "Seccomp_filters:")
t_nnp=$(get_status_val "$RUN/target_dynamic.out" "status-before" "NoNewPrivs:")
t_sigcgt=$(get_status_val "$RUN/target_dynamic.out" "status-before" "SigCgt:")
t_sec2=$(get_status_val "$RUN/target_dynamic.out" "status-after" "Seccomp:")
t_prctl=$(get_prctl_seccomp "$RUN/target_dynamic.out")
echo "target status: Seccomp=$t_sec Seccomp_filters=$t_filters NoNewPrivs=$t_nnp SigCgt=$t_sigcgt prctl_seccomp=$t_prctl"
check_eq "target Seccomp matches host baseline" "$t_sec" "$BASE_SECCOMP"
check_eq "target Seccomp_filters matches host baseline" "$t_filters" "$BASE_FILTERS"
check_eq "target NoNewPrivs matches host baseline" "$t_nnp" "$BASE_NNP"
check_eq "target prctl(PR_GET_SECCOMP) matches Seccomp" "$t_prctl" "$t_sec"
check_eq "target status-after Seccomp matches baseline" "$t_sec2" "$BASE_SECCOMP"
if [ $((0x$t_sigcgt & 0x40000000)) -eq 0 ]; then
    pass "target SigCgt has no SIGSYS handler bit (SigCgt=$t_sigcgt)"
else
    fail "target SigCgt has SIGSYS handler bit set (SigCgt=$t_sigcgt)"
fi

echo "=== 5. Config reload to fixed mode (epoch 2) ==="
write_fixed_cfg "$CFG"
reload_ok=0
i=0
while [ "$i" -lt 50 ]; do
    if grep -q "config reloaded: epoch=2" "$LOG" 2>/dev/null; then
        reload_ok=1
        break
    fi
    sleep 0.1
    i=$((i + 1))
done
check_eq "config reload epoch=2 detected" "$reload_ok" "1"
reload_line=$(grep "config reloaded: epoch=2" "$LOG" 2>/dev/null | tail -1)
echo "reload log: $reload_line"
case "$reload_line" in
    *"io_mode=fixed"*"base_rchar=123456"*"base_syscr=77"*)
        pass "reload log reflects fixed mode and new base values" ;;
    *)
        fail "reload log missing fixed values" ;;
esac

"$TARGET" /etc/hostname > "$RUN/target_fixed.out" 2>&1
check_eq "target fixed exit code" "$?" "0"
for blk in io-first io-second; do
    for key in wchar: syscw: read_bytes: write_bytes: cancelled_write_bytes:; do
        val=$(get_io_val "$RUN/target_fixed.out" "$blk" "$key")
        check_eq "fixed $blk $key" "$val" "0"
    done
    fr=$(get_io_val "$RUN/target_fixed.out" "$blk" "rchar:")
    fs=$(get_io_val "$RUN/target_fixed.out" "$blk" "syscr:")
    check_eq "fixed $blk rchar:" "$fr" "123456"
    check_eq "fixed $blk syscr:" "$fs" "77"
done

echo "=== 6. Stop foreground daemon and inspect strace ==="
kill -TERM "$DPID"
i=0
while [ "$i" -lt 50 ]; do
    if ! kill -0 "$STRACE_PID" 2>/dev/null; then break; fi
    sleep 0.1
    i=$((i + 1))
done
wait "$STRACE_PID" 2>/dev/null
strace_rc=$?
STRACE_PID=""
DPID=""
check_eq "daemon exited cleanly under strace" "$strace_rc" "0"
check_eq "pidfile removed after stop" "$([ -e "$PIDF" ] && echo yes || echo no)" "no"

if [ -s "$TRACE" ]; then
    pass "strace log present ($(wc -l < "$TRACE") lines): $TRACE"
else
    fail "strace log missing/empty"
fi
for pat in BPF_MAP_CREATE BPF_MAP_FREEZE BPF_MAP_UPDATE_ELEM BPF_PROG_LOAD BPF_LINK_CREATE perf_event_open; do
    cnt=$(grep -c "$pat" "$TRACE" 2>/dev/null || true)
    echo "strace count $pat: $cnt"
    if [ "$cnt" -gt 0 ]; then
        pass "strace contains $pat ($cnt)"
    else
        fail "strace missing $pat"
    fi
done
check_eq "strace BPF_PROG_LOAD count" "$(grep -c 'BPF_PROG_LOAD' "$TRACE")" "2"
check_eq "strace perf_event_open count" "$(grep -c 'perf_event_open' "$TRACE")" "2"
check_eq "strace BPF_LINK_CREATE count" "$(grep -c 'BPF_LINK_CREATE' "$TRACE")" "2"
check_eq "strace BPF_MAP_CREATE count" "$(grep -c 'BPF_MAP_CREATE' "$TRACE")" "6"
check_eq "strace BPF_MAP_FREEZE count" "$(grep -c 'BPF_MAP_FREEZE' "$TRACE")" "1"
if grep -Eiq 'seccomp|memfd|ptrace' "$TRACE"; then
    fail "unexpected seccomp/memfd/ptrace in strace"
else
    pass "strace has no seccomp/memfd/ptrace syscalls"
fi

echo "=== 7. Daemonize (-d), reload failure retention, and recovery ==="
CFG2="$RUN/config_daemon.conf"
LOG2="$RUN/daemonize.log"
PIDF2="$RUN/daemonize.pid"
write_dynamic_cfg "$CFG2"
"$DAEMON" -d -c "$CFG2" -b "$BPFOBJ" -l "$LOG2" -p "$PIDF2" \
    > "$RUN/daemonize.parent.out" 2> "$RUN/daemonize.parent.err"
check_eq "daemonize parent exit code" "$?" "0"
ready2=0
i=0
while [ "$i" -lt 60 ]; do
    if [ -f "$PIDF2" ] && grep -q "daemonized:" "$LOG2" 2>/dev/null; then
        ready2=1
        break
    fi
    sleep 0.1
    i=$((i + 1))
done
if [ "$ready2" = 1 ]; then
    pass "daemonized child started and wrote pidfile"
else
    fail "daemonized child did not start"
fi
DPID2=$(cat "$PIDF2" 2>/dev/null || echo "")
if [ -n "$DPID2" ] && kill -0 "$DPID2" 2>/dev/null; then
    pass "daemonized process alive (pid=$DPID2)"
else
    fail "daemonized process not alive"
fi
if grep -q "daemonized: pid=$DPID2" "$LOG2" 2>/dev/null; then
    pass "daemonize log contains pid=$DPID2"
else
    fail "daemonize log missing pid=$DPID2"
fi

"$TARGET" /etc/hostname > "$RUN/target_daemonized.out" 2>&1
check_eq "daemonized target exit code" "$?" "0"
check_eq "daemonized dynamic first rchar:" "$(get_io_val "$RUN/target_daemonized.out" "io-first" "rchar:")" "4096"
check_eq "daemonized dynamic first syscr:" "$(get_io_val "$RUN/target_daemonized.out" "io-first" "syscr:")" "8"

# Write invalid/partial config: daemon must log failure and keep old epoch=1.
cat > "$CFG2" <<'EOF'
enabled=maybe
this line has no equals sign
targets=dtest_target
EOF
bad_ok=0
i=0
while [ "$i" -lt 40 ]; do
    if grep -q "config reload failed after retry" "$LOG2" 2>/dev/null; then
        bad_ok=1
        break
    fi
    sleep 0.1
    i=$((i + 1))
done
check_eq "invalid config reload logged as failure" "$bad_ok" "1"
if grep -q "keeping epoch=1" "$LOG2" 2>/dev/null; then
    pass "invalid config reload kept old epoch=1"
else
    fail "invalid config reload did not log keeping epoch=1"
fi
"$TARGET" /etc/hostname > "$RUN/target_after_bad_reload.out" 2>&1
check_eq "old dynamic config still active: first rchar:" "$(get_io_val "$RUN/target_after_bad_reload.out" "io-first" "rchar:")" "4096"
check_eq "old dynamic config still active: first syscr:" "$(get_io_val "$RUN/target_after_bad_reload.out" "io-first" "syscr:")" "8"

# Recover with valid fixed config: should reload epoch=2.
write_fixed_cfg "$CFG2"
recover_ok=0
i=0
while [ "$i" -lt 50 ]; do
    if grep -q "config reloaded: epoch=2" "$LOG2" 2>/dev/null; then
        recover_ok=1
        break
    fi
    sleep 0.1
    i=$((i + 1))
done
check_eq "daemon reloaded fixed config after failure (epoch=2)" "$recover_ok" "1"
"$TARGET" /etc/hostname > "$RUN/target_after_recover.out" 2>&1
check_eq "recovered fixed config first rchar:" "$(get_io_val "$RUN/target_after_recover.out" "io-first" "rchar:")" "123456"
check_eq "recovered fixed config first syscr:" "$(get_io_val "$RUN/target_after_recover.out" "io-first" "syscr:")" "77"

kill -TERM "$DPID2" 2>/dev/null || true
i=0
while [ "$i" -lt 50 ]; do
    if [ ! -f "$PIDF2" ]; then break; fi
    sleep 0.1
    i=$((i + 1))
done
check_eq "daemonized pidfile removed after SIGTERM" "$([ -e "$PIDF2" ] && echo yes || echo no)" "no"
if grep -q "iohide_daemon stopped" "$LOG2" 2>/dev/null; then
    pass "daemonized process logged clean shutdown"
else
    fail "daemonized process missing clean shutdown log"
fi
DPID2=""

echo "=== 8. After shutdown, target reads real (unpatched) /proc/self/io ==="
"$TARGET" /etc/hostname > "$RUN/target_after_stop.out" 2>&1
check_eq "target after shutdown exit code" "$?" "0"
after_rchar=$(get_io_val "$RUN/target_after_stop.out" "io-first" "rchar:")
echo "io-first rchar after daemon shutdown: $after_rchar (expected real value, not 4096/123456)"
if [ "$after_rchar" != "4096" ] && [ "$after_rchar" != "123456" ]; then
    pass "kprobe detached after shutdown; target sees real io (rchar=$after_rchar)"
else
    fail "target still sees fake values after shutdown (rchar=$after_rchar)"
fi

echo "=== Summary ==="
echo "checks passed: $PASS, failed: $FAIL"
echo "artifacts under: $RUN"
echo "logs: $LOG $LOG2"
echo "trace: $TRACE"
if [ "$FAIL" -eq 0 ]; then
    echo "ALL TESTS PASSED"
    exit 0
else
    echo "TESTS FAILED"
    exit 1
fi
