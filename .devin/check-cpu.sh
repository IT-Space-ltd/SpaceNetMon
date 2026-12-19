#!/usr/bin/env bash
# Sequential idle CPU/resource regression check for the release GUI. The app
# is run in Xvfb with isolated application data so the user's desktop/session
# database is not touched.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
REPORT="$ROOT/.devin/CPU.md"
LOG="$ROOT/.devin/cpu-samples.csv"
cd "$ROOT" || exit 1

seconds=${SNM_CPU_SECONDS:-30}
max_avg=${SNM_CPU_MAX_PERCENT:-8}
max_growth=${SNM_CPU_MAX_GROWTH_PERCENT:-3}
max_rss_growth=${SNM_RSS_MAX_GROWTH_PERCENT:-10}
# Linux scheduler-event accounting is required for the wake-up regression
# budget. The 48/s default comes from repeated pre-fix Xvfb steady-state
# baselines of 31.27/s and 38.53/s with about 25% host-variance headroom,
# but do not loosen it merely to make a regression pass.
max_wakeups=${SNM_WAKEUP_MAX_PER_SECOND:-48}
if ! awk -v value="$max_wakeups" 'BEGIN {exit !(value+0 > 0)}'; then
    echo "cpu: wake-up budget must be a positive number; measurement-only operation would hide regressions" >&2
    exit 64
fi

if [ ! -x "$ROOT/target/release/spacenetmon" ]; then
    echo "cpu: target/release/spacenetmon missing; build release first" >&2
    exit 66
fi
if ! command -v xvfb-run >/dev/null 2>&1; then
    echo "cpu: xvfb-run is required" >&2
    exit 97
fi

tmp=$(mktemp -d /tmp/snm-cpu.XXXXXX)
cleanup() {
    if [ -n "${app_pid:-}" ]; then kill "$app_pid" 2>/dev/null || true; fi
    # Give xvfb-run a moment to observe the GUI exit and run its own cleanup
    # trap. Killing the wrapper first can strand its Xvfb child inside this
    # cgroup because a signal-terminated shell does not reliably run EXIT traps.
    if [ -n "${wrapper_pid:-}" ]; then
        for _ in $(seq 1 50); do
            kill -0 "$wrapper_pid" 2>/dev/null || break
            state=$(awk '{print $3}' "/proc/$wrapper_pid/stat" 2>/dev/null || echo Z)
            [ "$state" != Z ] || break
            sleep 0.1
        done
        if kill -0 "$wrapper_pid" 2>/dev/null; then
            state=$(awk '{print $3}' "/proc/$wrapper_pid/stat" 2>/dev/null || echo Z)
            if [ "$state" != Z ]; then kill "$wrapper_pid" 2>/dev/null || true; fi
        fi
        wait "$wrapper_pid" 2>/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT
cp "$ROOT/target/release/spacenetmon" "$tmp/spacenetmon-cpu"
mkdir -p "$tmp/data"

"$ROOT/.devin/run-capped.sh" xvfb-run -a env SPACENETMON_DATA_DIR="$tmp/data" "$tmp/spacenetmon-cpu" \
    >"$tmp/gui.log" 2>&1 &
wrapper_pid=$!
sleep 3
# pgrep -f also matches the xvfb-run/env wrapper command lines because they
# contain the binary path; select the PID whose executable really is the GUI.
app_pid=""
for pid in $(pgrep -f "$tmp/spacenetmon-cpu" || true); do
    if [ "$(readlink "/proc/$pid/exe" 2>/dev/null || true)" = "$tmp/spacenetmon-cpu" ]; then
        app_pid=$pid
        break
    fi
done
if [ -z "$app_pid" ]; then
    echo "cpu: release GUI did not start; log follows" >&2
    cat "$tmp/gui.log" >&2
    exit 1
fi

clock=$(getconf CLK_TCK)
read_cpu() {
    awk '{print $14+$15}' "/proc/$1/stat" 2>/dev/null || echo 0
}
read_rss() {
    awk '/VmRSS:/ {print $2}' "/proc/$1/status" 2>/dev/null || echo 0
}

snapshot_tasks() {
    local proc_dir=$1 out_dir=$2 task tid sched ticks comm
    mkdir -p "$out_dir"
    for task in "$proc_dir"/task/*; do
        [ -r "$task/schedstat" ] || continue
        tid=${task##*/}
        sched=$(awk '{print $3 + 0}' "$task/schedstat" 2>/dev/null || echo 0)
        ticks=$(awk '{print $14 + $15}' "$task/stat" 2>/dev/null || echo 0)
        comm=$(cat "$task/comm" 2>/dev/null || echo unknown)
        printf '%s %s %s\n' "$sched" "$ticks" "$comm" >"$out_dir/$tid"
    done
}

if [ ! -r "/proc/self/task/$$/schedstat" ] || [ ! -r "/proc/$app_pid/task/$app_pid/schedstat" ]; then
    echo "cpu: Linux per-task schedstat accounting is unavailable for the GUI; wake-up regression data cannot be measured honestly" >&2
    exit 96
fi

echo "second,cpu_ticks,rss_kb,sched_events" >"$LOG"
start_ticks=$(read_cpu "$app_pid")
# Snapshot every task once per second instead of subtracting process-wide
# cumulative totals. Thread exit makes such totals decrease and would otherwise
# produce impossible negative rates; the Python analyzer sums positive per-TID
# deltas. Events in a thread's final partial second after the last live sample
# are inherently unobservable and documented as a small undercount.
snapshot_tasks "/proc/$app_pid" "$tmp/sched-0"
if ! compgen -G "$tmp/sched-0/*" >/dev/null; then
    echo "cpu: no GUI task accounting could be captured at measurement start" >&2
    exit 96
fi
last_ticks=$start_ticks
samples=()
for ((i=1; i<=seconds; i++)); do
    sleep 1
    now_ticks=$(read_cpu "$app_pid")
    rss=$(read_rss "$app_pid")
    delta=$((now_ticks-last_ticks))
    samples+=("$delta")
    echo "$i,$delta,$rss,0" >>"$LOG"
    last_ticks=$now_ticks
    snapshot_tasks "/proc/$app_pid" "$tmp/sched-$i"
    if ! compgen -G "$tmp/sched-$i/*" >/dev/null; then
        echo "cpu: GUI task accounting disappeared during measurement" >&2
        exit 96
    fi
    if ! kill -0 "$app_pid" 2>/dev/null; then
        echo "cpu: GUI exited during measurement" >&2
        exit 1
    fi
done
end_ticks=$last_ticks

python3 - "$clock" "$seconds" "$max_avg" "$max_growth" "$max_rss_growth" "$max_wakeups" "$LOG" "$REPORT" "$tmp" "${samples[@]}" <<'PY'
import sys
import os
clock=int(sys.argv[1]); seconds=int(sys.argv[2]); max_avg=float(sys.argv[3]); max_growth=float(sys.argv[4])
max_rss_growth=float(sys.argv[5])
wake_budget_text=sys.argv[6]
log,report,tmpdir=sys.argv[7:10]
samples=[int(x) for x in sys.argv[10:]]
rows=[]
for line in open(log,encoding='utf-8').read().splitlines()[1:]:
    try:
        _second,ticks,rss,sched=line.split(',')
        rows.append((int(ticks),int(rss),int(sched)))
    except Exception:
        pass

def read_snapshot(index):
    result={}
    directory=os.path.join(tmpdir,f'sched-{index}')
    try:
        names=os.listdir(directory)
    except OSError:
        return result
    for tid in names:
        try:
            parts=open(os.path.join(directory,tid),encoding='utf-8').read().split()
            result[tid]=(int(parts[0]),int(parts[1]),parts[2])
        except Exception:
            pass
    return result

snapshots=[read_snapshot(index) for index in range(len(rows)+1)]
steady_half_count=max(1,len(rows)//2)
sched_values=[]
attribution={}
for index in range(1,len(snapshots)):
    previous=snapshots[index-1]
    current=snapshots[index]
    total=0
    for tid,(sched,ticks,comm) in current.items():
        if tid in previous:
            delta=sched-previous[tid][0]
            # TID reuse is rare inside one thirty-second sample. Treat a
            # decreasing counter as a new thread rather than subtracting work.
            if delta < 0:
                delta=sched
        else:
            # A thread created during this second has no prior sample; its
            # counter is exactly the work since creation.
            delta=sched
        if delta > 0:
            total += delta
            # The gate applies to the second half, so report attribution for
            # that same steady-state window rather than letting startup work
            # dominate every per-thread rate.
            if index > len(rows) - steady_half_count:
                old=attribution.get(comm,(0,0))
                tick_delta=max(0,ticks-previous[tid][1]) if tid in previous else 0
                attribution[comm]=(old[0]+delta,old[1]+tick_delta)
    sched_values.append(total)
# Rewrite the CSV with the honest per-second positive deltas.
with open(log,'w',encoding='utf-8') as rewritten:
    rewritten.write('second,cpu_ticks,rss_kb,sched_events\n')
    for index,(ticks,rss,_old_sched) in enumerate(rows,1):
        rewritten.write(f'{index},{ticks},{rss},{sched_values[index-1] if index-1 < len(sched_values) else 0}\n')
cpu=[x*100.0/clock for x in samples]
avg=sum(cpu)/len(cpu) if cpu else 999.0
half=max(1,len(cpu)//2)
first=sum(cpu[:half])/half
second=sum(cpu[-half:])/half
growth=second-first
rss_values=[row[1] for row in rows]
peak_rss=max(rss_values or [0])
rhalf=max(1,len(rss_values)//2)
rss_first=sum(rss_values[:rhalf])/rhalf if rss_values else 0.0
rss_second=sum(rss_values[-rhalf:])/rhalf if rss_values else 0.0
rss_growth_pct=(rss_second-rss_first)/rss_first*100.0 if rss_first>0 else 0.0
wake_first=sum(sched_values[:half])/half if sched_values else 999.0
wake_second=sum(sched_values[-half:])/half if sched_values else 999.0
wake_avg=sum(sched_values)/len(sched_values) if sched_values else 999.0
wake_peak=max(sched_values or [0])
# Attribution uses the same positive per-TID transitions as the total, but
# only in the steady-state second half. It is exact for threads alive at
# adjacent samples. A thread's final partial second after its last live sample
# is inherently unobservable after exit, so both totals and attribution can
# undercount short-lived thread tails slightly.
by_comm=attribution
wake_budget=None
if wake_budget_text:
    try: wake_budget=float(wake_budget_text)
    except ValueError: wake_budget=None
wake_ok=True if wake_budget is None else wake_second <= wake_budget
ok = avg <= max_avg and growth <= max_growth and rss_growth_pct <= max_rss_growth and wake_ok
with open(report,'w',encoding='utf-8') as out:
    out.write('# CPU/resource gate\n\n')
    out.write('Average CPU uses one-hardware-thread percent units over the measurement window; growth compares the second half with the first half to catch runaway/idle CPU leaks. RSS growth compares average resident memory the same way to catch steady-state memory leaks.\n\n')
    out.write("Scheduler events are Linux `/proc/<pid>/task/*/schedstat` timeslice/schedule-count deltas for the GUI process. This is a conservative regression signal, not a perfect intentional-timer counter: scheduler preemption during legitimate rendering work is included. The budget is applied to the second half as a steady-state idle window, so legitimate startup bursts remain visible in the whole-window and peak values without making the gate flaky. Per-thread attribution covers adjacent one-second snapshots in that steady-state window; a short-lived thread's final partial second after its last live sample is inherently unobservable.\n\n")
    out.write(f'- seconds: {seconds}\n')
    out.write(f'- average cpu: {avg:.2f}% (limit {max_avg:.2f}%)\n')
    out.write(f'- first-half average: {first:.2f}%\n')
    out.write(f'- second-half average: {second:.2f}%\n')
    out.write(f'- growth: {growth:.2f} percentage points (limit {max_growth:.2f})\n')
    out.write(f'- peak RSS: {peak_rss} KiB\n')
    out.write(f'- first-half RSS average: {rss_first:.0f} KiB\n')
    out.write(f'- second-half RSS average: {rss_second:.0f} KiB\n')
    out.write(f'- RSS growth: {rss_growth_pct:.2f}% (limit {max_rss_growth:.2f}%)\n')
    out.write(f'- scheduler events: {sum(sched_values)} in {len(sched_values)} s ({wake_avg:.2f}/s whole window)\n')
    out.write(f'- first-half scheduler events: {wake_first:.2f}/s\n')
    out.write(f'- steady-state scheduler events: {wake_second:.2f}/s')
    if wake_budget is None:
        out.write(' (measurement only; no budget configured)\n')
    else:
        out.write(f' (limit {wake_budget:.2f}/s)\n')
    out.write(f'- peak one-second scheduler events: {wake_peak}\n')
    out.write(f'- result: {"PASS" if ok else "FAIL"}\n\n')
    out.write('Top steady-state scheduler-event contributors (aggregate by thread name; rates use the steady-state window):\n\n')
    if by_comm:
        for comm,(ds,dt) in sorted(by_comm.items(), key=lambda item: item[1][0], reverse=True)[:12]:
            out.write(f'- {comm}: {ds} events ({ds/steady_half_count:.2f}/s), {dt} CPU ticks\n')
    else:
        out.write('- no attributable thread deltas captured\n')
    out.write('\n```text\n')
    try: out.write(open(os.path.join(tmpdir,'gui.log'),encoding='utf-8',errors='replace').read()[-4000:])
    except Exception: pass
    out.write('\n```\n')
print(open(report,encoding='utf-8').read())
sys.exit(0 if ok else 1)

PY
