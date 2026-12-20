#!/system/bin/sh
# zygisk_iohide v3.2.0 - start the mountless/no-BTF eBPF kprobe daemon (POSIX sh)
# Magisk / KernelSU / APatch late_start service script

MODDIR=${MODDIR:-${0%/*}}
DAEMON="$MODDIR/bin/iohide_daemon"
BPF="$MODDIR/etc/iohide.bpf.o"
CFG="$MODDIR/config.conf"
LOG="$MODDIR/iohide.log"
PID="$MODDIR/iohide.pid"

log() {
  printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" "$*" >> "$LOG" 2>/dev/null
}

# 等待系统基本就绪（可选；最多约 20 秒，无 getprop 时跳过，不死等）
if command -v getprop >/dev/null 2>&1; then
  i=0
  while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ] && [ "$i" -lt 20 ]; do
    sleep 1
    i=$((i + 1))
  done
fi

# 避免重复启动：先停掉旧实例
if command -v pkill >/dev/null 2>&1; then
  pkill -f "$DAEMON" 2>/dev/null
else
  for p in $(pidof iohide_daemon 2>/dev/null); do
    kill "$p" 2>/dev/null
  done
fi
sleep 1

if [ ! -x "$DAEMON" ]; then
  log "ERROR: daemon not found or not executable: $DAEMON"
  exit 0
fi

if [ ! -f "$BPF" ]; then
  log "ERROR: eBPF object not found: $BPF"
  exit 0
fi

if [ ! -f "$CFG" ]; then
  log "WARN: config not found ($CFG), daemon will use defaults"
fi

log "service.sh: starting $DAEMON"

"$DAEMON" -c "$CFG" -b "$BPF" -l "$LOG" -p "$PID" -d >/dev/null 2>&1
rc=$?

if [ "$rc" -ne 0 ]; then
  log "ERROR: iohide_daemon failed to start (rc=$rc)"
else
  log "service.sh: daemon started (pid=$(pidof iohide_daemon 2>/dev/null))"
fi
exit 0
