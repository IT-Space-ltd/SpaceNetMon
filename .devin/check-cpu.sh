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

echo "second,cpu_ticks,rss_kb" >"$LOG"
start_ticks=$(read_cpu "$app_pid")
last_ticks=$start_ticks
samples=()
for ((i=1; i<=seconds; i++)); do
    sleep 1
    now_ticks=$(read_cpu "$app_pid")
    rss=$(read_rss "$app_pid")
    delta=$((now_ticks-last_ticks))
    samples+=("$delta")
    echo "$i,$delta,$rss" >>"$LOG"
    last_ticks=$now_ticks
    if ! kill -0 "$app_pid" 2>/dev/null; then
        echo "cpu: GUI exited during measurement" >&2
        exit 1
    fi
done
end_ticks=$last_ticks

python3 - "$clock" "$seconds" "$max_avg" "$max_growth" "$max_rss_growth" "$LOG" "$REPORT" "$tmp/gui.log" "${samples[@]}" <<'PY'
import sys
clock=int(sys.argv[1]); seconds=int(sys.argv[2]); max_avg=float(sys.argv[3]); max_growth=float(sys.argv[4])
max_rss_growth=float(sys.argv[5])
log,report,gui_log=sys.argv[6:9]
samples=[int(x) for x in sys.argv[9:]]
cpu=[x*100.0/clock for x in samples]
avg=sum(cpu)/len(cpu) if cpu else 999.0
half=max(1,len(cpu)//2)
first=sum(cpu[:half])/half
second=sum(cpu[-half:])/half
growth=second-first
rss_values=[]
for line in open(log,encoding='utf-8').read().splitlines()[1:]:
    try: rss_values.append(int(line.split(',')[2]))
    except Exception: pass
peak_rss=max(rss_values or [0])
rhalf=max(1,len(rss_values)//2)
rss_first=sum(rss_values[:rhalf])/rhalf if rss_values else 0.0
rss_second=sum(rss_values[-rhalf:])/rhalf if rss_values else 0.0
rss_growth_pct=(rss_second-rss_first)/rss_first*100.0 if rss_first>0 else 0.0
ok = avg <= max_avg and growth <= max_growth and rss_growth_pct <= max_rss_growth
with open(report,'w',encoding='utf-8') as out:
    out.write('# CPU/resource gate\n\n')
    out.write('Average CPU uses one-hardware-thread percent units over the measurement window; growth compares the second half with the first half to catch runaway/idle CPU leaks. RSS growth compares average resident memory the same way to catch steady-state memory leaks.\n\n')
    out.write(f'- seconds: {seconds}\n')
    out.write(f'- average cpu: {avg:.2f}% (limit {max_avg:.2f}%)\n')
    out.write(f'- first-half average: {first:.2f}%\n')
    out.write(f'- second-half average: {second:.2f}%\n')
    out.write(f'- growth: {growth:.2f} percentage points (limit {max_growth:.2f})\n')
    out.write(f'- peak RSS: {peak_rss} KiB\n')
    out.write(f'- first-half RSS average: {rss_first:.0f} KiB\n')
    out.write(f'- second-half RSS average: {rss_second:.0f} KiB\n')
    out.write(f'- RSS growth: {rss_growth_pct:.2f}% (limit {max_rss_growth:.2f}%)\n')
    out.write(f'- result: {"PASS" if ok else "FAIL"}\n\n')
    out.write('```text\n')
    try: out.write(open(gui_log,encoding='utf-8',errors='replace').read()[-4000:])
    except Exception: pass
    out.write('\n```\n')
print(open(report,encoding='utf-8').read())
sys.exit(0 if ok else 1)
PY
