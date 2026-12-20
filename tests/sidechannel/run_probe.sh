#!/usr/bin/env bash
# Build and run the iohide v3 side-channel / consistency probe.
#
# Usage:
#   ./run_probe.sh              build and run scprobe with its own libbpf loader
#                               -> last_run.log
#   ./run_probe.sh --no-load    do not load BPF; expect an external daemon to
#                               already have attached target scprobe
#                               -> last_run_noload.log
#   ./run_probe.sh --daemon     start build/iohide_daemon with daemon_scprobe.conf,
#                               run scprobe --no-load, stop daemon
#                               -> last_run_noload.log
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
V3DIR="$(cd "$DIR/../.." && pwd)"
SRC="$V3DIR/src"
OBJ="$V3DIR/build/iohide.bpf.o"
DAEMON="$V3DIR/build/iohide_daemon"
export IOHIDE_BPF_OBJ="$OBJ"
CC="${CC:-gcc}"
CFLAGS=(-O2 -g -Wall -Wextra -I"$SRC")

if [[ ! -f "$OBJ" ]]; then
    echo "missing BPF object: $OBJ" >&2
    exit 2
fi

echo "[build] scprobe" >&2
"$CC" "${CFLAGS[@]}" -o "$DIR/scprobe" "$DIR/scprobe.c" -lbpf -lpthread
echo "[build] scchild" >&2
"$CC" "${CFLAGS[@]}" -o "$DIR/scchild" "$DIR/scchild.c"

MODE="load"
case "${1:-}" in
    "")
        MODE="load"
        ;;
    --no-load)
        MODE="noload"
        shift
        ;;
    --daemon)
        MODE="daemon"
        shift
        ;;
    --help|-h)
        sed -n '2,15p' "$0"
        exit 0
        ;;
    *)
        echo "usage: $0 [--no-load|--daemon]" >&2
        exit 2
        ;;
esac

run_and_log() {
    local log="$1"; shift
    set +e
    timeout 120 "$@" 2>&1 | tee "$log"
    local rc=${PIPESTATUS[0]}
    return "$rc"
}

case "$MODE" in
    load)
        LOG="$DIR/last_run.log"
        set +e
        run_and_log "$LOG" "$DIR/scprobe" "$@"
        rc=$?
        set -e
        exit "$rc"
        ;;
    noload)
        LOG="$DIR/last_run_noload.log"
        set +e
        run_and_log "$LOG" "$DIR/scprobe" --no-load "$@"
        rc=$?
        set -e
        exit "$rc"
        ;;
    daemon)
        if [[ ! -x "$DAEMON" ]]; then
            echo "missing daemon executable: $DAEMON" >&2
            exit 2
        fi
        LOG="$DIR/last_run_noload.log"
        CONF="$DIR/daemon_scprobe.conf"
        DLOG="$DIR/daemon_scprobe.log"
        DOUT="$DIR/daemon_scprobe.stdout"
        rm -f "$DLOG" "$DOUT"
        "$DAEMON" -b "$OBJ" -c "$CONF" -l "$DLOG" -f >"$DOUT" 2>&1 &
        DPID=$!
        cleanup_daemon() {
            kill "$DPID" 2>/dev/null || true
            wait "$DPID" 2>/dev/null || true
        }
        trap cleanup_daemon EXIT
        ready=0
        for _ in $(seq 1 60); do
            if grep -q 'all [0-9][0-9]* program(s) attached' "$DLOG" 2>/dev/null; then
                ready=1
                break
            fi
            if ! kill -0 "$DPID" 2>/dev/null; then
                echo "daemon exited before attach:" >&2
                cat "$DOUT" >&2 || true
                exit 1
            fi
            sleep 0.1
        done
        if [[ "$ready" != 1 ]]; then
            echo "daemon did not report attached programs within 6s" >&2
            cat "$DOUT" >&2 || true
            exit 1
        fi
        set +e
        run_and_log "$LOG" "$DIR/scprobe" --no-load "$@"
        rc=$?
        set -e
        cleanup_daemon
        trap - EXIT
        exit "$rc"
        ;;
esac
