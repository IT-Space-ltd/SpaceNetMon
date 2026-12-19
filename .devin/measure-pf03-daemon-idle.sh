#!/usr/bin/env bash
# Measure steady-state idle scheduler wake-ups and CPU for one spacenetmond
# binary with protection features at their persisted defaults. The daemon uses
# throwaway IPC/state locations and is shut down through its normal IPC path.
set -euo pipefail
export LC_ALL=C

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [ "${SNM_RUN_CAPPED_ACTIVE:-0}" != 1 ]; then
    exec "$ROOT/.devin/run-capped.sh" "$0" "$@"
fi

BIN=${1:-$ROOT/target/release/spacenetmond}
DURATION=${2:-10}
if [ ! -x "$BIN" ]; then
    echo "pf03-measure: daemon binary is not executable: $BIN" >&2
    exit 64
fi
case "$DURATION" in
    ''|*[!0-9]*) echo "pf03-measure: duration must be whole seconds" >&2; exit 64 ;;
esac
if [ "$DURATION" -lt 2 ]; then
    echo "pf03-measure: duration must be at least 2 seconds" >&2
    exit 64
fi

tmp=$(mktemp -d)
pid=""
cleanup() {
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        env SNM_DAEMON_STATE_DIR="$tmp/state" SNM_IPC_DIR="$tmp/ipc" \
            SNM_IPC_NAMESPACE="pf03measure-$$" \
            timeout 5 "$BIN" shutdown >/dev/null 2>&1 || true
        for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
        if kill -0 "$pid" 2>/dev/null; then
            kill -TERM "$pid" 2>/dev/null || true
            sleep 0.2
        fi
        if kill -0 "$pid" 2>/dev/null; then
            kill -KILL "$pid" 2>/dev/null || true
        fi
        wait "$pid" 2>/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT

mkdir -p "$tmp/state" "$tmp/ipc"
env SNM_DAEMON_STATE_DIR="$tmp/state" SNM_IPC_DIR="$tmp/ipc" \
    SNM_IPC_NAMESPACE="pf03measure-$$" \
    "$BIN" run >"$tmp/daemon.log" 2>&1 &
pid=$!

ready=0
for _ in $(seq 1 100); do
    if ! kill -0 "$pid" 2>/dev/null; then
        echo "pf03-measure: daemon exited before becoming ready" >&2
        cat "$tmp/daemon.log" >&2 || true
        exit 1
    fi
    if env SNM_DAEMON_STATE_DIR="$tmp/state" SNM_IPC_DIR="$tmp/ipc" \
        SNM_IPC_NAMESPACE="pf03measure-$$" \
        "$BIN" hello >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 0.05
done
if [ "$ready" -ne 1 ]; then
    echo "pf03-measure: daemon did not become ready" >&2
    cat "$tmp/daemon.log" >&2 || true
    exit 1
fi

snapshot_tasks() {
    local proc_dir=$1 out_dir=$2 total_sched=0 total_ticks=0 task tid sched ticks comm
    mkdir -p "$out_dir"
    for task in "$proc_dir"/task/*; do
        [ -r "$task/schedstat" ] || continue
        tid=${task##*/}
        sched=$(awk '{print $3 + 0}' "$task/schedstat" 2>/dev/null || echo 0)
        ticks=$(awk '{print $14 + $15}' "$task/stat" 2>/dev/null || echo 0)
        comm=$(cat "$task/comm" 2>/dev/null || echo unknown)
        printf '%s %s %s\n' "$sched" "$ticks" "$comm" >"$out_dir/$tid"
        total_sched=$((total_sched + sched))
        total_ticks=$((total_ticks + ticks))
    done
    printf '%s %s\n' "$total_sched" "$total_ticks"
}

# Let initial startup/database/firewall-probe work finish before measuring a
# steady idle window. The sample interval itself starts after this delay.
sleep 2
if [ ! -r "/proc/$pid/task/$pid/schedstat" ]; then
    echo "pf03-measure: Linux per-task schedstat accounting is unavailable for pid $pid" >&2
    exit 96
fi
read -r start_sched start_ticks < <(snapshot_tasks "/proc/$pid" "$tmp/start-tasks")
start_files=("$tmp/start-tasks"/*)
if [ ! -e "${start_files[0]}" ]; then
    echo "pf03-measure: no daemon task accounting could be captured at measurement start" >&2
    exit 96
fi
start_ns=$(date +%s%N)
sleep "$DURATION"
end_ns=$(date +%s%N)
read -r end_sched end_ticks < <(snapshot_tasks "/proc/$pid" "$tmp/end-tasks")
end_files=("$tmp/end-tasks"/*)
if [ ! -e "${end_files[0]}" ]; then
    echo "pf03-measure: daemon exited or task accounting disappeared before measurement end" >&2
    cat "$tmp/daemon.log" >&2 || true
    exit 1
fi

elapsed_ns=$((end_ns - start_ns))
sched_delta=$((end_sched - start_sched))
ticks_delta=$((end_ticks - start_ticks))
clk_tck=$(getconf CLK_TCK)
sched_per_s=$(awk -v delta="$sched_delta" -v ns="$elapsed_ns" 'BEGIN {printf "%.3f", delta * 1000000000 / ns}')
cpu_percent=$(awk -v ticks="$ticks_delta" -v clk="$clk_tck" -v ns="$elapsed_ns" 'BEGIN {printf "%.3f", ticks * 100 * 1000000000 / (clk * ns)}')

printf 'pf03-daemon-idle: binary=%s duration=%ss sched_delta=%s sched_per_s=%s cpu_ticks_delta=%s cpu_percent=%s\n' \
    "$BIN" "$DURATION" "$sched_delta" "$sched_per_s" "$ticks_delta" "$cpu_percent"
for start_file in "$tmp/start-tasks"/*; do
    [ -f "$start_file" ] || continue
    tid=${start_file##*/}
    end_file="$tmp/end-tasks/$tid"
    [ -f "$end_file" ] || continue
    read -r task_start_sched task_start_ticks comm <"$start_file"
    read -r task_end_sched task_end_ticks _ <"$end_file"
    task_sched_delta=$((task_end_sched - task_start_sched))
    task_ticks_delta=$((task_end_ticks - task_start_ticks))
    [ "$task_sched_delta" -ne 0 ] || [ "$task_ticks_delta" -ne 0 ] || continue
    task_sched_per_s=$(awk -v delta="$task_sched_delta" -v ns="$elapsed_ns" 'BEGIN {printf "%.3f", delta * 1000000000 / ns}')
    task_cpu_percent=$(awk -v ticks="$task_ticks_delta" -v clk="$clk_tck" -v ns="$elapsed_ns" 'BEGIN {printf "%.3f", ticks * 100 * 1000000000 / (clk * ns)}')
    printf 'pf03-daemon-idle-task: tid=%s comm=%s sched_delta=%s sched_per_s=%s cpu_ticks_delta=%s cpu_percent=%s\n' \
        "$tid" "$comm" "$task_sched_delta" "$task_sched_per_s" "$task_ticks_delta" "$task_cpu_percent"
done
printf 'pf03-daemon-idle-env: kernel=%s machine=%s cpu=%s memory_kib=%s\n' \
    "$(uname -sr)" "$(uname -m)" \
    "$(sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo | head -1)" \
    "$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
if [ -s "$tmp/daemon.log" ]; then
    echo 'pf03-daemon-idle-log:'
    sed 's/^/  /' "$tmp/daemon.log"
fi

# Use the normal IPC shutdown path for the measured exit as well; cleanup is
# only a fallback if this hangs or fails.
if ! env SNM_DAEMON_STATE_DIR="$tmp/state" SNM_IPC_DIR="$tmp/ipc" \
    SNM_IPC_NAMESPACE="pf03measure-$$" \
    timeout 5 "$BIN" shutdown >/dev/null 2>&1; then
    echo "pf03-measure: normal IPC shutdown command failed" >&2
    exit 1
fi
for _ in $(seq 1 100); do
    if ! kill -0 "$pid" 2>/dev/null; then
        wait "$pid" 2>/dev/null || true
        pid=""
        exit 0
    fi
    sleep 0.05
done
echo "pf03-measure: daemon did not exit within 5 seconds after IPC shutdown" >&2
exit 1
