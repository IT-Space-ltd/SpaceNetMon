#!/usr/bin/env bash
# PF08 measurement harness: profile one release GUI in Xvfb with explicitly
# opt-in phase instrumentation, separately in visible and hidden-to-tray idle
# windows. The harness uses an isolated throwaway data directory and writes a
# committed Markdown report plus verification artifacts. It intentionally does
# not optimize or alter application behavior.
set -euo pipefail
export LC_ALL=C

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [ "${SNM_RUN_CAPPED_ACTIVE:-0}" != 1 ]; then
    exec "$ROOT/.devin/run-capped.sh" "$0" "$@"
fi

DURATION=${1:-${SNM_PF08_SECONDS:-30}}
REPORT=${2:-$ROOT/.devin/PF08-IDLE-CPU-PROFILE.md}
OUTDIR=${3:-$ROOT/.devin/verification/pf08-profile}
COMMAND_TEXT="env SNM_IDLE_PROFILE_MODE=${SNM_IDLE_PROFILE_MODE:-PF08} $0 $*"
case "$DURATION" in
    ''|*[!0-9]*) echo "pf08-profile: duration must be whole seconds" >&2; exit 64 ;;
esac
if [ "$DURATION" -lt 20 ]; then
    echo "pf08-profile: duration must be at least 20 seconds so hidden 10-second collector ticks are represented" >&2
    exit 64
fi
if [ ! -x "$ROOT/target/release/spacenetmon" ]; then
    echo "pf08-profile: target/release/spacenetmon missing; build release first" >&2
    exit 66
fi
missing=0
for tool in xvfb-run python3 pgrep awk date getconf sha256sum; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "pf08-profile: missing required tool: $tool" >&2
        missing=1
    fi
done
if [ "$missing" -ne 0 ]; then
    exit 97
fi
if ! python3 - <<'PY' >/dev/null 2>&1
import Xlib
from Xlib.ext import xtest
PY
then
    echo "pf08-profile: python3 Xlib/XTEST modules are required for the hidden-window transition" >&2
    exit 97
fi

mkdir -p "$OUTDIR" "$(dirname -- "$REPORT")"
tmp=$(mktemp -d /tmp/snm-pf08-profile.XXXXXX)
app_pid=""
wrapper_pid=""
cleanup() {
    if [ -n "$app_pid" ] && kill -0 "$app_pid" 2>/dev/null; then
        kill "$app_pid" 2>/dev/null || true
        for _ in $(seq 1 20); do
            kill -0 "$app_pid" 2>/dev/null || break
            sleep 0.1
        done
    fi
    if [ -n "$wrapper_pid" ]; then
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

cp "$ROOT/target/release/spacenetmon" "$tmp/spacenetmon"
mkdir -p "$tmp/data"
# Keep the idle measurement deterministic/offline. The throwaway settings row
# marks the one-time GeoIP auto-download complete, exactly as in the existing
# CPU gate; it does not change product behavior or claim GeoIP-enriched state
# is invalid.
python3 - "$tmp/data/spacenetmon.db" <<'PY'
import sqlite3
import sys
conn = sqlite3.connect(sys.argv[1])
conn.execute('CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)')
conn.execute("INSERT OR REPLACE INTO settings VALUES ('geo_auto_downloaded', '1')")
conn.commit()
conn.close()
PY

cat >"$tmp/launch.sh" <<LAUNCHER
#!/usr/bin/env bash
printf '%s' "\$DISPLAY" >"$tmp/display"
printf '%s' "\${XAUTHORITY:-}" >"$tmp/xauthority"
exec env -u WAYLAND_DISPLAY SPACENETMON_DATA_DIR="$tmp/data" SPACENETMON_PHASE_PROFILE=1 "$tmp/spacenetmon" >"$tmp/gui.log" 2>&1
LAUNCHER
chmod +x "$tmp/launch.sh"

xvfb-run -a -s '-screen 0 1280x760x24' "$tmp/launch.sh" >"$tmp/xvfb.stdout" 2>"$tmp/xvfb.stderr" &
wrapper_pid=$!

display_ready=0
for _ in $(seq 1 100); do
    if [ -s "$tmp/display" ]; then
        display_ready=1
        break
    fi
    kill -0 "$wrapper_pid" 2>/dev/null || break
    sleep 0.1
done
if [ "$display_ready" -ne 1 ]; then
    echo "pf08-profile: Xvfb launcher did not create a display" >&2
    cat "$tmp/xvfb.stderr" >&2 2>/dev/null || true
    exit 1
fi
export DISPLAY=$(cat "$tmp/display")
if [ -s "$tmp/xauthority" ]; then
    export XAUTHORITY=$(cat "$tmp/xauthority")
fi

for _ in $(seq 1 150); do
    for pid in $(pgrep -f "$tmp/spacenetmon" 2>/dev/null || true); do
        if [ "$(readlink "/proc/$pid/exe" 2>/dev/null || true)" = "$tmp/spacenetmon" ]; then
            app_pid=$pid
            break
        fi
    done
    [ -n "$app_pid" ] && break
    kill -0 "$wrapper_pid" 2>/dev/null || break
    sleep 0.1
done
if [ -z "$app_pid" ]; then
    echo "pf08-profile: release GUI did not start; log follows" >&2
    cat "$tmp/gui.log" >&2 2>/dev/null || true
    exit 1
fi
printf '%s\n' "$app_pid" >"$tmp/app.pid"

seed_complete() {
    python3 - "$tmp/data/spacenetmon.db" >/dev/null 2>&1 <<'PY'
import sqlite3
import sys
try:
    db = sqlite3.connect(sys.argv[1], timeout=0.05)
    row = db.execute("SELECT value FROM settings WHERE key='seeded_default_feeds_version'").fetchone()
    db.close()
except sqlite3.Error:
    raise SystemExit(1)
raise SystemExit(0 if row and row[0] != '0' else 1)
PY
}

read_cpu() {
    awk '{print $14+$15}' "/proc/$1/stat" 2>/dev/null || echo 0
}

# Exclude bounded first-run/startup work using the same proof shape as the
# existing CPU gate: feed seeding must be complete and the process must then
# remain below 12 CPU ticks/s for three consecutive seconds.
startup_start_second=$SECONDS
startup_last_ticks=$(read_cpu "$app_pid")
startup_quiet_count=0
startup_seed_ready=0
startup_deltas=()
while [ "$startup_quiet_count" -lt 3 ]; do
    sleep 1
    if ! kill -0 "$app_pid" 2>/dev/null; then
        echo "pf08-profile: GUI exited before startup settled" >&2
        cat "$tmp/gui.log" >&2 2>/dev/null || true
        exit 1
    fi
    if [ "$startup_seed_ready" = 0 ] && seed_complete; then
        startup_seed_ready=1
    fi
    startup_now_ticks=$(read_cpu "$app_pid")
    startup_delta=$((startup_now_ticks-startup_last_ticks))
    startup_last_ticks=$startup_now_ticks
    startup_deltas+=("$startup_delta")
    if [ "$startup_seed_ready" = 1 ] && [ "$startup_delta" -le 12 ]; then
        startup_quiet_count=$((startup_quiet_count+1))
    else
        startup_quiet_count=0
    fi
    if [ "$startup_quiet_count" -lt 3 ] && [ $((SECONDS-startup_start_second)) -ge 60 ]; then
        echo "pf08-profile: GUI did not settle within 60s; seed_complete=$startup_seed_ready deltas=${startup_deltas[*]}" >&2
        exit 1
    fi
done
printf 'startup_wait_seconds=%s\nstartup_seed_ready=%s\nstartup_deltas=%s\n' \
    "$((SECONDS-startup_start_second))" "$startup_seed_ready" "$(IFS=,; echo "${startup_deltas[*]}")" \
    >"$tmp/startup.env"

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

if [ ! -r "/proc/$app_pid/task/$app_pid/schedstat" ]; then
    echo "pf08-profile: Linux per-task schedstat accounting is unavailable" >&2
    exit 96
fi

: >"$tmp/phases.csv"
measure_phase() {
    local phase=$1 start_ms end_ms start_ns end_ns second
    mkdir -p "$tmp/$phase"
    start_ms=$(date +%s%3N)
    start_ns=$(date +%s%N)
    snapshot_tasks "/proc/$app_pid" "$tmp/$phase/sched-0"
    if ! compgen -G "$tmp/$phase/sched-0/*" >/dev/null; then
        echo "pf08-profile: no task accounting captured for $phase" >&2
        exit 96
    fi
    for second in $(seq 1 "$DURATION"); do
        sleep 1
        snapshot_tasks "/proc/$app_pid" "$tmp/$phase/sched-$second"
        if ! kill -0 "$app_pid" 2>/dev/null; then
            echo "pf08-profile: GUI exited during $phase measurement" >&2
            exit 1
        fi
    done
    end_ms=$(date +%s%3N)
    end_ns=$(date +%s%N)
    printf '%s,%s,%s,%s,%s\n' "$phase" "$start_ms" "$end_ms" "$start_ns" "$end_ns" >>"$tmp/phases.csv"
}

measure_phase visible

# Click the Tray toolbar button through real XTEST input. The coordinate is
# the center of the static 1280x720 toolbar layout; map-state proof is written
# so a missed click fails instead of silently producing a second visible sample.
tray_x=${SNM_PF08_TRAY_X:-646}
tray_y=${SNM_PF08_TRAY_Y:-27}
python3 - "$tmp" "$tray_x" "$tray_y" <<'PY'
import sys
import time
from pathlib import Path
from Xlib import X, display
from Xlib.ext import xtest

tmp = Path(sys.argv[1])
rel_x = int(sys.argv[2])
rel_y = int(sys.argv[3])
disp = display.Display()
root = disp.screen().root

def window_name(win):
    try:
        return win.get_wm_name() or ""
    except Exception:
        return ""

win = None
deadline = time.time() + 10
while time.time() < deadline:
    try:
        children = root.query_tree().children
    except Exception:
        children = []
    for candidate in children:
        if window_name(candidate) == "Space Net Monitor":
            win = candidate
            break
    if win is not None:
        break
    time.sleep(0.2)
if win is None:
    raise SystemExit("pf08-profile: could not find Space Net Monitor window for hidden transition")
geom = win.get_geometry()
abs_x = geom.x + rel_x
abs_y = geom.y + rel_y
try:
    disp.set_input_focus(win, X.RevertToParent, X.CurrentTime)
    disp.sync()
except Exception:
    pass
xtest.fake_input(disp, X.MotionNotify, x=abs_x, y=abs_y)
disp.sync()
time.sleep(0.15)
xtest.fake_input(disp, X.ButtonPress, detail=1)
disp.sync()
time.sleep(0.10)
xtest.fake_input(disp, X.ButtonRelease, detail=1)
disp.sync()
click_ms = int(time.time() * 1000)
map_state = None
hidden = False
for _ in range(60):
    time.sleep(0.1)
    try:
        map_state = win.get_attributes().map_state
    except Exception:
        map_state = "window-gone"
        hidden = True
        break
    if map_state != X.IsViewable:
        hidden = True
        break
with open(tmp / "hidden-proof", "w", encoding="utf-8") as proof:
    proof.write(f"click_unix_ms={click_ms}\n")
    proof.write(f"click_window_relative={rel_x},{rel_y}\n")
    proof.write(f"click_root={abs_x},{abs_y}\n")
    proof.write(f"final_map_state={map_state}\n")
    proof.write(f"hidden={str(hidden).lower()}\n")
if not hidden:
    raise SystemExit(
        f"pf08-profile: Tray click at window-relative {rel_x},{rel_y} did not hide the window "
        f"(final X11 map_state={map_state})"
    )
PY

# Allow the already sleeping visible-interval collector tick to finish before
# the clean hidden sample. This boundary is disclosed in the report.
sleep 2
measure_phase hidden

# Stop the application before analysis so the copied GUI log and task samples
# are stable. Normal desktop shutdown is not part of the measurement.
kill "$app_pid" 2>/dev/null || true
for _ in $(seq 1 30); do
    kill -0 "$app_pid" 2>/dev/null || break
    sleep 0.1
done

# PF08's GUI harness cannot attribute daemon/proxy threads inside the GUI
# process. When the already-built daemon binary and namespace tools are
# available, supplement it with the repository's existing sequential daemon
# idle measurements. Environment unavailability is recorded as an evidence
# skip rather than hidden or treated as a GUI failure.
mkdir -p "$tmp/daemon"
printf 'not-run\n' >"$tmp/daemon/pf03.status"
printf 'not-run\n' >"$tmp/daemon/pf05.status"
if [ -x "$ROOT/target/release/spacenetmond" ]; then
    set +e
    timeout 45 "$ROOT/.devin/measure-pf03-daemon-idle.sh" "$ROOT/target/release/spacenetmond" 10 \
        >"$tmp/daemon/pf03.txt" 2>&1
    pf03_rc=$?
    set -e
    printf 'rc=%s\n' "$pf03_rc" >"$tmp/daemon/pf03.status"
    case "$pf03_rc" in
        0|96|97) ;;
        *)
            echo "pf08-profile: PF03 daemon measurement failed unexpectedly with rc=$pf03_rc" >&2
            cat "$tmp/daemon/pf03.txt" >&2 2>/dev/null || true
            exit 1
            ;;
    esac
    if command -v unshare >/dev/null 2>&1 && command -v ip >/dev/null 2>&1 \
        && command -v socat >/dev/null 2>&1 && command -v nft >/dev/null 2>&1 \
        && unshare -Urn true >/dev/null 2>&1; then
        set +e
        timeout 75 "$ROOT/.devin/measure-pf05-protection-idle.sh" "$ROOT/target/release/spacenetmond" 10 "" \
            >"$tmp/daemon/pf05.txt" 2>&1
        pf05_rc=$?
        set -e
        printf 'rc=%s\n' "$pf05_rc" >"$tmp/daemon/pf05.status"
        case "$pf05_rc" in
            0|96|97) ;;
            *)
                echo "pf08-profile: PF05 protection measurement failed unexpectedly with rc=$pf05_rc" >&2
                cat "$tmp/daemon/pf05.txt" >&2 2>/dev/null || true
                exit 1
                ;;
        esac
    else
        printf 'skipped: user/network namespace, unshare, ip, socat, or nft unavailable\n' >"$tmp/daemon/pf05.status"
        : >"$tmp/daemon/pf05.txt"
    fi
else
    printf 'skipped: target/release/spacenetmond missing\n' >"$tmp/daemon/pf03.status"
    printf 'skipped: target/release/spacenetmond missing\n' >"$tmp/daemon/pf05.status"
    : >"$tmp/daemon/pf03.txt"
    : >"$tmp/daemon/pf05.txt"
fi
cp "$tmp/daemon/pf03.txt" "$OUTDIR/pf08-pf03-daemon.txt" 2>/dev/null || true
cp "$tmp/daemon/pf05.txt" "$OUTDIR/pf08-pf05-protection.txt" 2>/dev/null || true
cp "$tmp/daemon/pf03.status" "$OUTDIR/pf08-pf03-daemon.status" 2>/dev/null || true
cp "$tmp/daemon/pf05.status" "$OUTDIR/pf08-pf05-protection.status" 2>/dev/null || true

cp "$tmp/gui.log" "$OUTDIR/pf08-gui.log" 2>/dev/null || true
cp "$tmp/hidden-proof" "$OUTDIR/pf08-hidden-proof.txt" 2>/dev/null || true
cp "$tmp/phases.csv" "$OUTDIR/pf08-phases.csv"

binary_sha=$(sha256sum "$ROOT/target/release/spacenetmon" | awk '{print $1}')
git_head=$(git rev-parse HEAD 2>/dev/null || echo unknown)
git_dirty_count=$(git status --porcelain 2>/dev/null | wc -l | awk '{print $1}')
kernel=$(uname -sr)
machine=$(uname -m)
cpu_model=$(sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo | head -1)
memory_kib=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
clock=$(getconf CLK_TCK)

SNM_PF08_COMMAND="$COMMAND_TEXT" \
SNM_PF08_BINARY_SHA="$binary_sha" \
SNM_PF08_GIT_HEAD="$git_head" \
SNM_PF08_GIT_DIRTY_COUNT="$git_dirty_count" \
SNM_PF08_KERNEL="$kernel" \
SNM_PF08_MACHINE="$machine" \
SNM_PF08_CPU_MODEL="$cpu_model" \
SNM_PF08_MEMORY_KIB="$memory_kib" \
SNM_IDLE_PROFILE_MODE="${SNM_IDLE_PROFILE_MODE:-PF08}" \
python3 - "$tmp" "$OUTDIR" "$REPORT" "$DURATION" "$clock" "$app_pid" <<'PY'
import os
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

tmp = Path(sys.argv[1])
outdir = Path(sys.argv[2])
report_path = Path(sys.argv[3])
duration = int(sys.argv[4])
clock = int(sys.argv[5])
app_pid = sys.argv[6]
profile_mode = os.environ.get("SNM_IDLE_PROFILE_MODE", "PF08")
pf09_mode = profile_mode == "PF09"

phases = {}
for line in (tmp / "phases.csv").read_text(encoding="utf-8").splitlines():
    phase, start_ms, end_ms, start_ns, end_ns = line.split(",")
    phases[phase] = {
        "start_ms": int(start_ms),
        "end_ms": int(end_ms),
        "start_ns": int(start_ns),
        "end_ns": int(end_ns),
    }
if set(phases) != {"visible", "hidden"}:
    raise SystemExit("pf08-profile: missing visible or hidden measurement metadata")


def read_snapshot(phase, index):
    result = {}
    directory = tmp / phase / f"sched-{index}"
    try:
        names = os.listdir(directory)
    except OSError:
        return result
    for tid in names:
        try:
            parts = (directory / tid).read_text(encoding="utf-8").split()
            result[tid] = (int(parts[0]), int(parts[1]), parts[2])
        except Exception:
            pass
    return result


def thread_stats(phase):
    snapshots = [read_snapshot(phase, index) for index in range(duration + 1)]
    elapsed_ns = phases[phase]["end_ns"] - phases[phase]["start_ns"]
    totals = defaultdict(lambda: [0, 0])
    total_sched = 0
    total_ticks = 0
    for index in range(1, len(snapshots)):
        previous = snapshots[index - 1]
        current = snapshots[index]
        for tid, (sched, ticks, comm) in current.items():
            if tid in previous:
                ds = sched - previous[tid][0]
                dt = ticks - previous[tid][1]
                if ds < 0:
                    ds = sched
                if dt < 0:
                    dt = ticks
            else:
                ds = sched
                dt = ticks
            ds = max(0, ds)
            dt = max(0, dt)
            if not ds and not dt:
                continue
            label = "main-ui" if tid == app_pid else comm
            totals[label][0] += ds
            totals[label][1] += dt
            total_sched += ds
            total_ticks += dt
    seconds = elapsed_ns / 1_000_000_000
    rows = []
    for label, (sched, ticks) in totals.items():
        rows.append({
            "thread": label,
            "sched": sched,
            "sched_per_s": sched / seconds,
            "ticks": ticks,
            "cpu_percent": ticks * 100 / (clock * seconds),
            "ticks_per_30s": ticks * 30 / seconds,
        })
    rows.sort(key=lambda row: (row["ticks"], row["sched"]), reverse=True)
    return {
        "elapsed_s": seconds,
        "total_sched": total_sched,
        "sched_per_s": total_sched / seconds,
        "total_ticks": total_ticks,
        "cpu_percent": total_ticks * 100 / (clock * seconds),
        "rows": rows,
    }


def parse_profile_lines():
    parsed = []
    try:
        lines = (tmp / "gui.log").read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return parsed
    for line in lines:
        if not line.startswith("profile "):
            continue
        fields = {}
        for token in line.split()[1:]:
            if "=" not in token:
                continue
            key, value = token.split("=", 1)
            fields[key] = value
        try:
            fields["ts_unix_ms_int"] = int(fields["ts_unix_ms"])
        except Exception:
            continue
        parsed.append(fields)
    return parsed


def numeric(value):
    try:
        return int(value)
    except Exception:
        return None


def profile_stats(phase):
    start = phases[phase]["start_ms"]
    end = phases[phase]["end_ms"]
    grouped = defaultdict(list)
    for fields in parse_profile_lines():
        ts = fields["ts_unix_ms_int"]
        if start <= ts <= end:
            grouped[fields.get("subject", "unknown")].append(fields)
    result = {}
    for subject, rows in grouped.items():
        keys = sorted({key for row in rows for key in row if key.endswith("_us")})
        key_stats = {}
        for key in keys:
            values = [numeric(row.get(key, "")) for row in rows]
            values = [value for value in values if value is not None]
            if values:
                key_stats[key] = {
                    "sum": sum(values),
                    "mean": sum(values) / len(values),
                    "max": max(values),
                }
        result[subject] = {
            "count": len(rows),
            "keys": key_stats,
            "frames": sum(numeric(row.get("frames", "")) or 0 for row in rows),
            "raw": rows,
        }
    return result


stats = {phase: thread_stats(phase) for phase in ("visible", "hidden")}
profiles = {phase: profile_stats(phase) for phase in ("visible", "hidden")}

startup = {}
try:
    for line in (tmp / "startup.env").read_text(encoding="utf-8").splitlines():
        key, value = line.split("=", 1)
        startup[key] = value
except OSError:
    pass
hidden_proof = {}
try:
    for line in (tmp / "hidden-proof").read_text(encoding="utf-8").splitlines():
        key, value = line.split("=", 1)
        hidden_proof[key] = value
except OSError:
    pass


def read_daemon_measurement(name):
    daemon_dir = tmp / "daemon"
    try:
        status = (daemon_dir / f"{name}.status").read_text(encoding="utf-8").strip()
    except OSError:
        status = "not-run"
    try:
        lines = (daemon_dir / f"{name}.txt").read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = []
    prefix = "pf03-daemon-idle" if name == "pf03" else "pf05-protection-idle"
    measurement_lines = [
        line for line in lines
        if line.startswith(f"{prefix}:") or line.startswith(f"{prefix}-task:") or line.startswith(f"{prefix}-env:")
    ]
    if len(measurement_lines) > 32:
        measurement_lines = measurement_lines[:32] + ["... truncated in report; full output is in the verification artifact ..."]
    if not measurement_lines and lines:
        measurement_lines = lines[-8:]
    return status, measurement_lines


daemon_measurements = {
    "pf03": read_daemon_measurement("pf03"),
    "pf05": read_daemon_measurement("pf05"),
}

# Write compact machine-readable summaries next to the copied GUI log. They are
# verification artifacts; the Markdown report is the committed evidence.
with open(outdir / "pf08-thread-attribution.tsv", "w", encoding="utf-8") as handle:
    handle.write("phase\tthread\tcpu_ticks\tcpu_percent\tticks_per_30s\tsched_events\tsched_per_s\n")
    for phase in ("visible", "hidden"):
        for row in stats[phase]["rows"]:
            handle.write(
                f"{phase}\t{row['thread']}\t{row['ticks']}\t{row['cpu_percent']:.3f}\t"
                f"{row['ticks_per_30s']:.2f}\t{row['sched']}\t{row['sched_per_s']:.3f}\n"
            )
with open(outdir / "pf08-phase-summary.tsv", "w", encoding="utf-8") as handle:
    handle.write("phase\tsubject\tcount\tkey\tsum_us\tmean_us\tmax_us\n")
    for phase in ("visible", "hidden"):
        for subject, subject_stats in sorted(profiles[phase].items()):
            if not subject_stats["keys"]:
                handle.write(f"{phase}\t{subject}\t{subject_stats['count']}\t-\t0\t0\t0\n")
            for key, values in sorted(subject_stats["keys"].items()):
                handle.write(
                    f"{phase}\t{subject}\t{subject_stats['count']}\t{key}\t"
                    f"{values['sum']}\t{values['mean']:.1f}\t{values['max']}\n"
                )


def fmt(value, digits=2):
    return f"{value:.{digits}f}"


def key_mean(phase, subject, key):
    return profiles[phase].get(subject, {}).get("keys", {}).get(key, {}).get("mean", 0.0)


def key_max(phase, subject, key):
    return profiles[phase].get(subject, {}).get("keys", {}).get(key, {}).get("max", 0)


def subject_count(phase, subject):
    return profiles[phase].get(subject, {}).get("count", 0)


def thread_row(phase, name):
    for row in stats[phase]["rows"]:
        if row["thread"] == name:
            return row
    return {"ticks": 0, "ticks_per_30s": 0.0, "sched": 0, "sched_per_s": 0.0, "cpu_percent": 0.0}


def assessment(measured, baseline):
    if measured <= 0:
        return "not comparable (zero measured in this short isolated sample)"
    ratio = measured / baseline if baseline else 0.0
    if 0.5 <= ratio <= 1.5:
        return "consistent within a coarse ±50% short-sample uncertainty band"
    return f"differs from baseline (measured/baseline ratio {ratio:.2f})"


def thread_table(phase):
    lines = [
        "| thread label | CPU ticks | CPU % | ticks/30s | sched events | events/s |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for row in stats[phase]["rows"]:
        lines.append(
            f"| `{row['thread']}` | {row['ticks']} | {row['cpu_percent']:.3f} | "
            f"{row['ticks_per_30s']:.2f} | {row['sched']} | {row['sched_per_s']:.2f} |"
        )
    if len(lines) == 2:
        lines.append("| none | 0 | 0.000 | 0.00 | 0 | 0.00 |")
    return "\n".join(lines)


def collector_table(phase):
    count = subject_count(phase, "collector")
    keys = [
        ("total", "total_us"),
        ("process config reload", "process_config_us"),
        ("socket enumeration", "socket_enum_us"),
        ("owner inode scan (nested)", "owner_scan_us"),
        ("process enumeration", "process_enum_us"),
        ("row loop total", "row_loop_us"),
        ("socket/process resolution", "process_resolution_us"),
        ("DNS host/cache path", "dns_host_us"),
        ("service lookup", "service_lookup_us"),
        ("row residual/other", "row_other_us"),
        ("network interfaces", "network_interfaces_us"),
        ("LAN refresh", "lan_refresh_us"),
        ("snapshot build/clone", "snapshot_build_us"),
    ]
    lines = [
        "| collector phase | mean µs/tick | max µs |",
        "|---|---:|---:|",
    ]
    for label, key in keys:
        lines.append(f"| {label} | {key_mean(phase, 'collector', key):.1f} | {key_max(phase, 'collector', key)} |")
    rows = profiles[phase].get("collector", {}).get("raw", [])
    full = sum(1 for row in rows if row.get("process_refresh_mode") == "full")
    lan = sum(1 for row in rows if row.get("lan_refreshed") == "true")
    emitted = [numeric(row.get("emitted_rows", "")) or 0 for row in rows]
    inputs = [numeric(row.get("input_sockets", "")) or 0 for row in rows]
    mean_rows = sum(emitted) / len(emitted) if emitted else 0.0
    mean_inputs = sum(inputs) / len(inputs) if inputs else 0.0
    return "\n".join(lines), count, full, lan, mean_inputs, mean_rows


def sync_table(phase, subject, label):
    count = subject_count(phase, subject)
    return (
        f"| {label} | {count} | {key_mean(phase, subject, 'total_us'):.1f} | "
        f"{key_max(phase, subject, 'total_us')} | {key_mean(phase, subject, 'db_poll_us'):.1f} | "
        f"{key_mean(phase, subject, 'sync_us'):.1f} |"
    )

visible = stats["visible"]
hidden = stats["hidden"]
visible_collector = thread_row("visible", "snm-collector")
hidden_collector = thread_row("hidden", "snm-collector")
collector_ticks_30 = visible_collector["ticks_per_30s"]
cpu_baseline_assessment = assessment(visible["cpu_percent"], 2.9)
sched_baseline_assessment = assessment(visible["sched_per_s"], 33.0)
collector_baseline_assessment = assessment(collector_ticks_30, 25.0)

vc_table, vc_count, vc_full, vc_lan, vc_inputs, vc_rows = collector_table("visible")
hc_table, hc_count, hc_full, hc_lan, hc_inputs, hc_rows = collector_table("hidden")
tracked_idle_workers = ("snm-dns-reverse", "snm-identity", "snm-scorecard", "snm-graph")
observed_threads = {
    row["thread"]
    for phase_stats in stats.values()
    for row in phase_stats["rows"]
}
quiescent_tracked_workers = [
    name for name in tracked_idle_workers if name not in observed_threads
]
if quiescent_tracked_workers:
    quiescent_worker_text = (
        "No positive-delta row was attributed to "
        + ", ".join(f"`{name}`" for name in quiescent_tracked_workers)
        + " in either visibility sample; those workers were quiescent or blocked during this measurement rather than proven absent."
    )
else:
    quiescent_worker_text = (
        "Every tracked reverse-DNS, identity, Scorecard, and graph worker had at least one "
        "positive-delta row in this measurement."
    )

now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
report = []
if pf09_mode:
    report.append("# PF09 post-implementation idle CPU thread/phase profile\n")
    report.append(f"Generated: {now} by `.devin/measure-pf08-idle-cpu-profile.sh` in PF09 mode. This is measurement evidence for the implemented PF09 collector/signaling/backoff slice; the separate comparison document interprets it against the frozen PF08 baseline.\n")
else:
    report.append("# PF08 idle CPU thread/phase profile\n")
    report.append(f"Generated: {now} by `.devin/measure-pf08-idle-cpu-profile.sh`. This is measurement/report evidence only; no PF09-PF15 optimization behavior is implemented by PF08.\n")
report.append("## Exact command and environment\n")
report.append(f"- command: `{os.environ.get('SNM_PF08_COMMAND', '.devin/measure-pf08-idle-cpu-profile.sh')}`\n")
report.append(f"- sampling schedule: {duration} one-second sampling iterations for visible idle plus {duration} for hidden idle after startup settle; exact wall-clock elapsed including per-second task-snapshot overhead is reported below ({visible['elapsed_s']:.2f} s visible, {hidden['elapsed_s']:.2f} s hidden)\n")
report.append(f"- host/kernel: `{os.environ.get('SNM_PF08_KERNEL', 'unknown')}` `{os.environ.get('SNM_PF08_MACHINE', '')}`; CPU: {os.environ.get('SNM_PF08_CPU_MODEL', 'unknown')}; memory: {os.environ.get('SNM_PF08_MEMORY_KIB', 'unknown')} KiB\n")
report.append(f"- git HEAD: `{os.environ.get('SNM_PF08_GIT_HEAD', 'unknown')}` with {os.environ.get('SNM_PF08_GIT_DIRTY_COUNT', 'unknown')} dirty/untracked worktree entries at measurement time; release binary sha256: `{os.environ.get('SNM_PF08_BINARY_SHA', 'unknown')}`\n")
report.append("- harness: real Slint GUI release binary under Xvfb (`1280x760x24`, application window expected 1280x720), isolated `SPACENETMON_DATA_DIR`, one-time GeoIP download marked complete, `SPACENETMON_PHASE_PROFILE=1`.\n")
report.append(f"- startup settle before sampling: {startup.get('startup_wait_seconds', 'unknown')} s; feed seed complete={startup.get('startup_seed_ready', 'unknown')}; per-second CPU-tick deltas: {startup.get('startup_deltas', 'unknown')}\n")
report.append(f"- hidden transition proof: XTEST click at window-relative {hidden_proof.get('click_window_relative', 'unknown')} (root {hidden_proof.get('click_root', 'unknown')}), final X11 map state `{hidden_proof.get('final_map_state', 'unknown')}`, hidden={hidden_proof.get('hidden', 'unknown')}; a 2 s boundary settle was excluded before hidden sampling.\n")
report.append("- daemon/proxy boundary: GUI `/proc` sampling covers only the GUI process tree. After the GUI sample, the harness sequentially attempts the existing isolated PF03 default-daemon and PF05 protection-enabled namespace measurements with the same release daemon binary; their status is reported separately below. GUI firewall worker rows measure the real unavailable-daemon/default-off GUI path because no host daemon is required by the Xvfb sample.\n\n")

report.append("## Whole-process idle summary\n")
report.append("| visibility | elapsed s | CPU ticks | CPU % | scheduler events | events/s |\n")
report.append("|---|---:|---:|---:|---:|---:|\n")
for phase, values in (("visible", visible), ("hidden", hidden)):
    report.append(
        f"| {phase} | {values['elapsed_s']:.2f} | {values['total_ticks']} | {values['cpu_percent']:.3f} | "
        f"{values['total_sched']} | {values['sched_per_s']:.2f} |\n"
    )
report.append("\nLinux scheduler-event accounting uses positive per-TID `/proc/<pid>/task/*/schedstat` deltas at one-second boundaries. CPU ticks use per-thread `utime+stime` deltas. These are measured facts for this instrumented Xvfb run, not allocator-exact or cross-platform evidence. Threads that exit between samples lose their final partial-second tail, and scheduler preemption is included in event counts.\n\n")

report.append("## Visible-window thread attribution\n")
report.append(thread_table("visible") + "\n\n")
report.append("## Hidden-window thread attribution\n")
report.append(thread_table("hidden") + "\n\n")
report.append("Thread labels are Linux `comm` values. `main-ui` is the process leader/UI thread; other `spacenetmon` entries are unnamed runtime threads aggregated by the inherited process name. Named application workers include `snm-collector`, `snm-fw-status`, `snm-threat-sync`, `snm-dns-bypass`, reverse-DNS, identity, Scorecard, Assistant, graph, and UI forwarding workers. Linux truncates `comm` to 15 bytes. Rows are emitted only when a thread has a positive CPU-tick or scheduler-event delta. " + quiescent_worker_text + "\n\n")

report.append("## Daemon/proxy thread evidence\n")
report.append("These rows are separate sequential measurements of `spacenetmond`, not threads inside the GUI process. PF03 covers the persisted-default daemon; PF05 covers the protection-enabled Linux namespace configuration including proxy/NFQUEUE worker families when the host sandbox permits it. A nonzero rc or skip is evidence about harness availability, not proof that the daemon is expensive or inexpensive.\n\n")
for key, title in (("pf03", "Default daemon idle"), ("pf05", "Protection-enabled daemon/proxy idle")):
    status, measurement_lines = daemon_measurements[key]
    report.append(f"### {title}\n\nstatus: `{status}`\n\n")
    if measurement_lines:
        report.append("```text\n")
        for line in measurement_lines:
            report.append(line + "\n")
        report.append("```\n\n")
    else:
        report.append("No daemon measurement output was captured.\n\n")

report.append("## Collector phase attribution\n")
report.append(f"Visible collector lines: {vc_count}; full process refreshes: {vc_full}; LAN refreshes: {vc_lan}; mean input sockets {vc_inputs:.1f}; mean emitted rows {vc_rows:.1f}.\n\n")
report.append(vc_table + "\n\n")
report.append(f"Hidden collector lines: {hc_count}; full process refreshes: {hc_full}; LAN refreshes: {hc_lan}; mean input sockets {hc_inputs:.1f}; mean emitted rows {hc_rows:.1f}.\n\n")
report.append(hc_table + "\n\n")
report.append("The collector phase timers wrap existing phases only. `row_other` is a saturating residual for key construction/filtering/connection insertion work inside the row loop; subphase overlap or skipped rows can make it zero rather than negative. The `hidden`/`visible` tag is the collector control state for that tick.\n\n")

report.append("## Firewall/status worker phase attribution\n")
report.append("| worker | iterations | mean total µs | max total µs | mean DB poll µs | mean sync µs |\n")
report.append("|---|---:|---:|---:|---:|---:|\n")
report.append(sync_table("visible", "threat-sync", "visible threat-sync") + "\n")
report.append(sync_table("hidden", "threat-sync", "hidden threat-sync") + "\n")
report.append(sync_table("visible", "dns-bypass", "visible dns-bypass") + "\n")
report.append(sync_table("hidden", "dns-bypass", "hidden dns-bypass") + "\n\n")
report.append(f"Firewall status iterations: visible {subject_count('visible', 'fw-status')}, hidden {subject_count('hidden', 'fw-status')}.\n\n")
report.append("| firewall status iteration scope | visible mean µs | visible max µs | hidden mean µs | hidden max µs |\n")
report.append("|---|---:|---:|---:|---:|\n")
for key, label in (("total_us", "total"), ("status_us", "firewall status IPC"), ("tls_status_us", "TLS status IPC"), ("prompts_us", "prompt IPC"), ("listen_scan_us", "listen-socket scan")):
    report.append(
        f"| {label} | {key_mean('visible', 'fw-status', key):.1f} | {key_max('visible', 'fw-status', key)} | "
        f"{key_mean('hidden', 'fw-status', key):.1f} | {key_max('hidden', 'fw-status', key)} |\n"
    )
if pf09_mode:
    report.append("\nIn this post-PF09 build the two sync workers wait on the process-local firewall-state revision and use only slow honest integrity fallbacks when quiescent (30 s visible, 120 s hidden); explicit failed-sync retry deadlines remain 15 s. `db_poll_us` therefore measures the wake-up configuration reread, not fixed two-second polling. The status worker still performs three daemon IPC attempts because no asynchronous daemon status signal or approved merged IPC exists; it uses a two-second visible cadence and a ten-second hidden cadence outside enabled Ask mode, with visibility transitions waking it immediately. Ask mode remains two-second even hidden because prompts can expire in as little as five seconds.\n\n")
else:
    report.append("\nThe two sync workers currently wake every 2 s even when no synchronization is needed. The `sync_us` phase is zero for quiescent no-daemon-round-trip iterations; `db_poll_us` is the per-wake settings/revision read. The status worker performs three daemon IPC attempts every 2 s and a listen scan every fifth tick in both visibility states in this pre-PF09 build.\n\n")

report.append("## UI event/render work\n")
report.append("| visibility | event drains | mean event-drain µs | max event-drain µs | housekeeping drains | model rebuilds | mean model µs | max model µs | render frames counted |\n")
report.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|\n")
for phase in ("visible", "hidden"):
    rows = profiles[phase].get("ui-drain", {}).get("raw", [])
    event_rows = [row for row in rows if row.get("trigger") == "event"]
    housekeeping_rows = [row for row in rows if row.get("trigger") == "housekeeping"]
    event_values = [numeric(row.get("total_us", "")) or 0 for row in event_rows]
    mean_event = sum(event_values) / len(event_values) if event_values else 0.0
    max_event = max(event_values or [0])
    model_count = subject_count(phase, "ui-model")
    frames = profiles[phase].get("ui-drain", {}).get("frames", 0)
    report.append(
        f"| {phase} | {len(event_rows)} | {mean_event:.1f} | {max_event} | {len(housekeeping_rows)} | "
        f"{model_count} | {key_mean(phase, 'ui-model', 'total_us'):.1f} | {key_max(phase, 'ui-model', 'total_us')} | {frames} |\n"
    )
report.append("\nUI enrichment subphases inside `ui-model` (cache hits included; icon lookup is inclusive of any nested process-catalog lookup):\n\n")
report.append("| visibility | mean GeoIP µs | max GeoIP µs | mean catalog µs | max catalog µs | mean icon µs | max icon µs |\n")
report.append("|---|---:|---:|---:|---:|---:|---:|\n")
for phase in ("visible", "hidden"):
    report.append(
        f"| {phase} | {key_mean(phase, 'ui-model', 'geo_lookup_us'):.1f} | {key_max(phase, 'ui-model', 'geo_lookup_us')} | "
        f"{key_mean(phase, 'ui-model', 'catalog_lookup_us'):.1f} | {key_max(phase, 'ui-model', 'catalog_lookup_us')} | "
        f"{key_mean(phase, 'ui-model', 'icon_lookup_us'):.1f} | {key_max(phase, 'ui-model', 'icon_lookup_us')} |\n"
    )
report.append("\nUI event timing measures the event-drain closure. `ui-model` measures the Rust render/model-construction function. Its disclosed GeoIP/catalog/icon subphase counters cover the lookup helpers used during that render; catalog combines domain, process, and port catalog cache/lookup work, while service strings primarily come from the collector's separately measured service lookup phase. Neither measurement includes the following raster/compositor time. Render frame counts are low-overhead `AfterRendering` atomic-counter deltas piggybacked on existing UI-drain profile lines rather than one log line per frame; their CPU is included in the `main-ui` thread attribution but cannot be split from event-drain/model CPU by this harness. Existing `SPACENETMON_BENCHMARK_TIMINGS=1` Scorecard/graph timings remain complementary evidence for larger UI operations.\n\n")

report.append("## Baseline claims validation\n")
report.append("| baseline claim | current visible measurement | assessment |\n")
report.append("|---|---:|---|\n")
report.append(f"| idle GUI about 2.9% CPU | {visible['cpu_percent']:.3f}% | {cpu_baseline_assessment} |\n")
report.append(f"| steady-state scheduler events about 33/s | {visible['sched_per_s']:.2f}/s | {sched_baseline_assessment} |\n")
report.append(f"| collector about 25 CPU ticks in 30 s | {collector_ticks_30:.2f} ticks/30s | {collector_baseline_assessment} |\n")
report.append("\nThese comparisons are descriptive, not pass/fail gates. The old baseline came from a pre-PF08 build and this run uses explicitly enabled phase instrumentation, so instrumentation/logging overhead is part of the measurement uncertainty.\n\n")

if pf09_mode:
    report.append("## PF09 implementation measurement notes\n")
    report.append("This section intentionally does not repeat PF08's forward-looking optimization ranking. The meaningful post-implementation checks are direct worker/thread deltas, nested owner-scan time, sync-worker wake counts, hidden firewall-status cadence, and whole-process CPU/scheduler movement under the same harness; `.devin/compare-pf09-performance.py` evaluates those against the frozen PF08 report. Visible whole-process cost remains dominated in this Xvfb harness by UI/raster work, so it is supporting evidence rather than a clean collector-only measurement.\n\n")
else:
    report.append("## Ranked optimization opportunities mapped to PF09-PF15\n")
    report.append("Ranking is by measured idle relevance in this Linux GUI sample. It is not approval to implement behavior changes in PF08.\n\n")
    report.append(f"1. **PF09 — collector refresh and polling slowdown:** largest direct match. Collector thread usage was {visible_collector['ticks_per_30s']:.2f} visible ticks/30s and {hidden_collector['ticks_per_30s']:.2f} hidden ticks/30s; firewall status/sync workers still use fixed 2 s wakeups. Candidate phases are visible in the collector and worker tables.\n")
    service_mean = key_mean('visible', 'collector', 'service_lookup_us')
    process_mean = key_mean('visible', 'collector', 'process_resolution_us')
    report.append(f"2. **PF13 — SQLite cache/optimize measurement:** collector service lookup mean {service_mean:.1f} µs/tick and sync-worker DB polls are measurable but small in this sample; PF13 should measure cache/page behavior rather than assume a SQLite problem.\n")
    report.append(f"3. **PF11 — package optimization levels:** process resolution mean {process_mean:.1f} µs/tick and collector enumeration are the relevant CPU-sensitive paths, but this short idle sample does not by itself justify a size/performance trade-off.\n")
    report.append("4. **PF12 — Scorecard cold-open warmup/chunking:** idle Scorecard/Assistant threads are mostly blocked in this sample; PF12 remains a cold-open latency row, not an idle CPU row, and needs its own populated scale measurement.\n")
    report.append("5. **PF10 — memory breakdown:** this CPU harness deliberately does not provide heap evidence; PF10 must begin with its own heap/RSS profile before optimization.\n")
    report.append("6. **PF14 — split main.rs:** no direct idle-win is proven here. It remains architecture/maintainability work that can unblock module-level measurement or optimization boundaries.\n")
    report.append("7. **PF15 — macOS energy/CPU:** this Linux Xvfb evidence says nothing about macOS energy behavior; PF15 needs native macOS measurement.\n\n")

report.append("## Measurement uncertainty and facts/inference boundary\n")
report.append("- Measured facts: the thread, scheduler, phase-count, and phase-timing tables above for this exact instrumented Linux/Xvfb run.\n")
report.append("- Inference: the optimization ranking; it maps measured costs to later rows but does not prove implementation benefit.\n")
report.append("- Instrumentation is opt-in (`SPACENETMON_PHASE_PROFILE=1`) and disabled in normal production use. Timing `Instant` calls are compiled in but produce no clock reads/log lines unless enabled; stderr profile lines occur only in this mode.\n")
report.append("- The run is a synthetic isolated first-run GUI, not the user's real database, desktop compositor, network inventory, or protection-enabled daemon session. The hidden sample starts after a disclosed 2 s transition boundary.\n")
report.append("- One-second thread snapshots bound attribution precision; short-lived thread tails and scheduler preemption can under/overrepresent intentional wakeups. CPU tick granularity is controlled by `CLK_TCK`.\n")
if pf09_mode:
    report.append("- PF09 changed collector caching/refresh, visibility-aware waits, no-op UI publication elision, and worker priority as documented in HANDOVER; it did not change daemon IPC shape, network access, scoring, user-visible rendering content, firewall enforcement, or firewall decision semantics. The measurement isolates runtime effects but cannot separate normal machine noise from implementation effects without the frozen before/after comparison.\n\n")
else:
    report.append("- No optimization behavior, polling interval, daemon IPC shape, network access, scoring, rendering, or firewall semantics were changed for this measurement row.\n\n")
report.append("## Raw summarized artifacts\n")
report.append(f"- `{outdir / 'pf08-thread-attribution.tsv'}`\n")
report.append(f"- `{outdir / 'pf08-phase-summary.tsv'}`\n")
report.append(f"- `{outdir / 'pf08-phases.csv'}`\n")
report.append(f"- `{outdir / 'pf08-hidden-proof.txt'}`\n")
report.append(f"- `{outdir / 'pf08-pf03-daemon.txt'}` and `{outdir / 'pf08-pf03-daemon.status'}`\n")
report.append(f"- `{outdir / 'pf08-pf05-protection.txt'}` and `{outdir / 'pf08-pf05-protection.status'}`\n")
report.append(f"- `{outdir / 'pf08-gui.log'}` (verbose only because profiling was explicitly enabled)\n")

report_path.write_text("".join(report), encoding="utf-8")
print(f"pf08-profile: wrote {report_path}")
print(f"pf08-profile: visible cpu={visible['cpu_percent']:.3f}% sched={visible['sched_per_s']:.2f}/s; hidden cpu={hidden['cpu_percent']:.3f}% sched={hidden['sched_per_s']:.2f}/s")
print(f"pf08-profile: collector visible {collector_ticks_30:.2f} ticks/30s; artifacts in {outdir}")
PY
