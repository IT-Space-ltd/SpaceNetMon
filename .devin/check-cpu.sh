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
# This is an idle steady-state gate, so bounded first-run/startup work must
# finish before the timed window. Do not use a fixed sleep for that boundary:
# host scheduling decides whether the same 1-2 CPU seconds of feed-seed/index
# work finishes before or after the sleep, which makes the gate flaky. Require
# several quiet seconds instead and fail closed if the process never settles.
startup_settle_timeout=${SNM_CPU_STARTUP_SETTLE_TIMEOUT_SECONDS:-60}
startup_quiet_ticks=${SNM_CPU_STARTUP_QUIET_TICKS_PER_SECOND:-12}
startup_quiet_seconds=${SNM_CPU_STARTUP_QUIET_SECONDS:-3}
for value_name in startup_settle_timeout startup_quiet_ticks startup_quiet_seconds; do
    value=${!value_name}
    case "$value" in
        ''|*[!0-9]*)
            echo "cpu: $value_name must be a positive integer, got '$value'" >&2
            exit 64
            ;;
    esac
    if [ "$value" -le 0 ]; then
        echo "cpu: $value_name must be a positive integer, got '$value'" >&2
        exit 64
    fi
done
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
# Keep the idle measurement deterministic and offline. A completely empty
# database would start the one-time DB-IP GeoIP download in a background
# thread; network waiting is low-CPU, so even a quiescent process can later
# decompress/write that download in the middle of the timed window. Mark the
# throwaway database as already auto-downloaded before the application applies
# its normal schema. This is harness-only isolation, not a product setting or
# a claim that GeoIP-enriched steady state is invalid.
if ! python3 - "$tmp/data/spacenetmon.db" <<'PY'
import sqlite3
import sys
conn = sqlite3.connect(sys.argv[1])
conn.execute('CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)')
conn.execute("INSERT OR REPLACE INTO settings VALUES ('geo_auto_downloaded', '1')")
conn.commit()
conn.close()
PY
then
    echo "cpu: could not prepare isolated settings database" >&2
    exit 1
fi

"$ROOT/.devin/run-capped.sh" xvfb-run -a env SPACENETMON_DATA_DIR="$tmp/data" "$tmp/spacenetmon-cpu" \
    >"$tmp/gui.log" 2>&1 &
wrapper_pid=$!
# pgrep -f also matches the xvfb-run/env wrapper command lines because they
# contain the binary path; select the PID whose executable really is the GUI.
# Poll instead of sleeping a fixed startup interval: the process can appear
# quickly on an idle host or later when Xvfb/ld.so startup is contended.
app_pid=""
for _ in $(seq 1 100); do
    for pid in $(pgrep -f "$tmp/spacenetmon-cpu" || true); do
        if [ "$(readlink "/proc/$pid/exe" 2>/dev/null || true)" = "$tmp/spacenetmon-cpu" ]; then
            app_pid=$pid
            break
        fi
    done
    [ -n "$app_pid" ] && break
    kill -0 "$wrapper_pid" 2>/dev/null || break
    sleep 0.1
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

seed_complete() {
    python3 - "$tmp/data/spacenetmon.db" >/dev/null 2>&1 <<'PY'
import sqlite3
import sys
try:
    # Read-write open of the throwaway database: a SELECT never writes, and
    # this avoids read-only WAL recovery edge cases while the GUI holds the
    # database open. A missing/inaccessible database is simply "not ready".
    db = sqlite3.connect(sys.argv[1], timeout=0.05)
    row = db.execute("SELECT value FROM settings WHERE key='seeded_default_feeds_version'").fetchone()
    db.close()
except sqlite3.Error:
    raise SystemExit(1)
raise SystemExit(0 if row and row[0] != '0' else 1)
PY
}

# Let bounded startup work finish before measuring idle steady state. In an
# isolated first-run data directory this includes phishing-feed seed insertion
# and the initial blacklist/catalog/index workers; in every installation it
# includes renderer and worker initialization. Those are startup workloads
# owned by the PF07 startup measurements, not idle CPU. Host load only changes
# when they finish in wall time, so a fixed sleep can nondeterministically
# move their fixed CPU cost into this gate. Require proof that one-time feed
# seeding completed (database I/O can be low-CPU) plus consecutive low-CPU
# seconds for the following index/renderer workers. Startup work remains
# visible below as excluded settle cost, and failure to settle within the
# bounded timeout fails the gate.
startup_start_second=$SECONDS
startup_begin_ticks=$(read_cpu "$app_pid")
startup_last_ticks=$startup_begin_ticks
startup_quiet_count=0
startup_seed_ready=0
startup_deltas=()
while [ "$startup_quiet_count" -lt "$startup_quiet_seconds" ]; do
    sleep 1
    if ! kill -0 "$app_pid" 2>/dev/null; then
        echo "cpu: GUI exited before startup settled" >&2
        cat "$tmp/gui.log" >&2
        exit 1
    fi
    if [ "$startup_seed_ready" = 0 ] && seed_complete; then
        startup_seed_ready=1
    fi
    startup_now_ticks=$(read_cpu "$app_pid")
    startup_delta=$((startup_now_ticks-startup_last_ticks))
    startup_last_ticks=$startup_now_ticks
    startup_deltas+=("$startup_delta")
    if [ "$startup_seed_ready" = 1 ] && [ "$startup_delta" -le "$startup_quiet_ticks" ]; then
        startup_quiet_count=$((startup_quiet_count+1))
    else
        startup_quiet_count=0
    fi
    startup_wait_seconds=$((SECONDS-startup_start_second))
    if [ "$startup_quiet_count" -lt "$startup_quiet_seconds" ] \
        && [ "$startup_wait_seconds" -ge "$startup_settle_timeout" ]; then
        echo "cpu: GUI did not complete bundled-feed seeding plus $startup_quiet_seconds consecutive quiet seconds within ${startup_settle_timeout}s" >&2
        echo "cpu: startup seed_complete=$startup_seed_ready; per-second CPU-tick deltas: ${startup_deltas[*]} (quiet threshold <=$startup_quiet_ticks ticks/s)" >&2
        exit 1
    fi
done
startup_end_ticks=$startup_last_ticks
startup_wait_seconds=$((SECONDS-startup_start_second))
startup_cpu_ticks=$((startup_end_ticks-startup_begin_ticks))
startup_delta_text=$(IFS=,; echo "${startup_deltas[*]}")
echo "cpu: startup settled in ${startup_wait_seconds}s; excluded startup cost ${startup_cpu_ticks} CPU ticks; deltas ${startup_delta_text}"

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

SNM_CPU_STARTUP_WAIT_SECONDS="$startup_wait_seconds" \
SNM_CPU_STARTUP_CPU_TICKS="$startup_cpu_ticks" \
SNM_CPU_STARTUP_QUIET_TICKS="$startup_quiet_ticks" \
SNM_CPU_STARTUP_QUIET_SECONDS="$startup_quiet_seconds" \
SNM_CPU_STARTUP_SETTLE_TIMEOUT="$startup_settle_timeout" \
SNM_CPU_STARTUP_DELTAS="$startup_delta_text" \
SNM_CPU_STARTUP_SEED_READY="$startup_seed_ready" \
python3 - "$clock" "$seconds" "$max_avg" "$max_growth" "$max_rss_growth" "$max_wakeups" "$LOG" "$REPORT" "$tmp" "${samples[@]}" <<'PY'
import sys
import os
clock=int(sys.argv[1]); seconds=int(sys.argv[2]); max_avg=float(sys.argv[3]); max_growth=float(sys.argv[4])
max_rss_growth=float(sys.argv[5])
wake_budget_text=sys.argv[6]
log,report,tmpdir=sys.argv[7:10]
samples=[int(x) for x in sys.argv[10:]]
startup_wait_seconds=int(os.environ.get('SNM_CPU_STARTUP_WAIT_SECONDS', '0'))
startup_cpu_ticks=int(os.environ.get('SNM_CPU_STARTUP_CPU_TICKS', '0'))
startup_quiet_ticks=int(os.environ.get('SNM_CPU_STARTUP_QUIET_TICKS', '0'))
startup_quiet_seconds=int(os.environ.get('SNM_CPU_STARTUP_QUIET_SECONDS', '0'))
startup_settle_timeout=int(os.environ.get('SNM_CPU_STARTUP_SETTLE_TIMEOUT', '0'))
startup_deltas=os.environ.get('SNM_CPU_STARTUP_DELTAS', '')
startup_seed_ready=int(os.environ.get('SNM_CPU_STARTUP_SEED_READY', '0'))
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
    out.write('Average CPU uses one-hardware-thread percent units over the steady-state measurement window; growth compares the second half with the first half to catch runaway/idle CPU leaks. RSS growth compares average resident memory the same way to catch steady-state memory leaks. Before that window starts, the harness waits for bounded first-run/startup work (feed seed insertion, catalog validation, renderer setup, and initial indexes) to reach consecutive quiet seconds. This startup work is reported separately below rather than being hidden or counted as idle CPU; failure to settle within the timeout fails the gate before measurement.\n\n')
    out.write("Scheduler events are Linux `/proc/<pid>/task/*/schedstat` timeslice/schedule-count deltas for the GUI process. This is a conservative regression signal, not a perfect intentional-timer counter: scheduler preemption during legitimate rendering work is included. The budget is applied to the second half as a steady-state idle window, while transient legitimate monitoring/rendering bursts remain visible in whole-window and peak values. Per-thread attribution covers adjacent one-second snapshots in that steady-state window; a short-lived thread's final partial second after its last live sample is inherently unobservable.\n\n")
    out.write(f'- startup settle: {startup_wait_seconds} s before measurement; excluded startup/quiet cost {startup_cpu_ticks} CPU ticks\n')
    out.write(f'- startup settle proof: bundled-feed seed complete={startup_seed_ready}; {startup_quiet_seconds} consecutive seconds at <= {startup_quiet_ticks} CPU ticks/s after seed completion (timeout {startup_settle_timeout} s); per-second deltas: {startup_deltas}\n')
    out.write('- isolation: throwaway database marks the one-time GeoIP auto-download complete so this offline idle gate has no network-dependent download burst\n')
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
