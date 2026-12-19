#!/usr/bin/env bash
# Measure startup, tab-switch, hidden-window, CPU, scheduler-event, RSS, and
# /proc/smaps memory attribution for the already-built GUI in isolated Xvfb.
# The app always uses an isolated SPACENETMON_DATA_DIR; the user's desktop data
# is never touched. Renderer selection is controlled only through Slint's
# documented SLINT_BACKEND environment variable.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BINARY=${1:-$ROOT/target/release/spacenetmon}
OUT=${2:-$ROOT/.devin/pf06/default}
BACKEND=${3:-default}
SCALE=${4:-1.0}
HEAP_PROFILE=${5:-0}
cd "$ROOT"

if [ ! -x "$BINARY" ]; then
    echo "pf06-memory: binary is missing or not executable: $BINARY" >&2
    exit 66
fi
for tool in xvfb-run python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "pf06-memory: missing required tool: $tool" >&2
        exit 97
    fi
done
if ! python3 - <<'PY' >/dev/null 2>&1
import Xlib
import PIL
PY
then
    echo "pf06-memory: python3 Xlib and PIL modules are required" >&2
    exit 97
fi

if [ "$HEAP_PROFILE" = 1 ] && ! command -v valgrind >/dev/null 2>&1; then
    echo "pf06-memory: heap mode requires valgrind" >&2
    exit 97
fi

mkdir -p "$OUT"
tmp=$(mktemp -d /tmp/snm-pf06-memory.XXXXXX)
app_pid=""
wrapper_pid=""
cleanup() {
    if [ -n "$app_pid" ] && kill -0 "$app_pid" 2>/dev/null; then
        kill "$app_pid" 2>/dev/null || true
        for _ in $(seq 1 50); do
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

cp "$BINARY" "$tmp/spacenetmon-pf06"
mkdir -p "$tmp/data"
binary_size=$(stat -c %s "$BINARY")
cat >"$tmp/launch.sh" <<LAUNCHER
#!/usr/bin/env bash
printf '%s' "\$DISPLAY" >"$tmp/display"
printf '%s' "\${XAUTHORITY:-}" >"$tmp/xauthority"
backend_args=()
if [ "$BACKEND" != default ]; then
    backend_args=(SLINT_BACKEND=$BACKEND)
fi
run_env=(env -u WAYLAND_DISPLAY SPACENETMON_DATA_DIR="$tmp/data" "\${backend_args[@]}")

# Warm the isolated database once before measuring. Otherwise the offline
# threat-feed seed thread runs concurrently with tab clicks and its allocation
# growth is falsely attributed to whichever tab happens to be active. The
# preparation instance is killed only after the schema/version marker proves
# seeding finished, or after a bounded diagnostic timeout.
"\${run_env[@]}" "$tmp/spacenetmon-pf06" >"$tmp/warmup.log" 2>&1 &
warm_pid=\$!
warm_done=0
for _ in \$(seq 1 180); do
    if python3 - "$tmp/data/spacenetmon.db" <<'PYWARM' >/dev/null 2>&1
import sqlite3, sys
try:
    db = sqlite3.connect(sys.argv[1], timeout=0.05)
    row = db.execute("select value from settings where key='seeded_default_feeds_version'").fetchone()
    db.close()
    raise SystemExit(0 if row and row[0] != '0' else 1)
except sqlite3.Error:
    raise SystemExit(1)
PYWARM
    then
        warm_done=1
        break
    fi
    if ! kill -0 "\$warm_pid" 2>/dev/null; then break; fi
    sleep 1
done
if kill -0 "\$warm_pid" 2>/dev/null; then
    kill "\$warm_pid" 2>/dev/null || true
    wait "\$warm_pid" 2>/dev/null || true
fi
if [ "\$warm_done" != 1 ]; then
    echo "pf06-memory: warm-up feed seeding did not complete" >&2
    exit 1
fi

# Insert a deterministic 1000-row connection-activity fixture. Scorecard
# grouping reduces these inputs to fewer visible item rows, so this exercises
# the release/rebuild path without claiming worst-case full-cap row coverage.
# These synthetic local rows are fixture input only; no live connection data
# leaves the isolated temporary data directory.
python3 - "$tmp/data/spacenetmon.db" <<'PYFIXTURE'
import sqlite3, sys, time
now = int(time.time())
db = sqlite3.connect(sys.argv[1])
rows = []
for index in range(1000):
    host = f"fixture-{index % 100}.example"
    ip = f"198.51.100.{index % 250 + 1}"
    key = f"pf06-fixture-{index}"
    app = f"fixture-app-{index % 20}"
    rows.append((key, now - 86400 + index, now - index, app, f"/opt/{app}", 4000 + index,
                 "tcp", "10.20.30.40", 50000 + index, ip, 443 if index % 2 else 80,
                 host, "ESTABLISHED", 0, "https" if index % 2 else "http", "web"))
db.executemany(
    "insert or replace into connection_activity (key,first_seen,last_seen,app,exe,pid,proto,local_ip,local_port,remote_ip,remote_port,remote_host,state,is_local,service,service_category) values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    rows,
)
db.commit()
db.close()
PYFIXTURE

printf measured >"$tmp/measured-instance"
if [ "$HEAP_PROFILE" = 1 ]; then
    exec "\${run_env[@]}" valgrind --tool=massif --stacks=no --time-unit=B --detailed-freq=10 --max-snapshots=300 --massif-out-file="$tmp/massif.out" "$tmp/spacenetmon-pf06" >"$tmp/gui.log" 2>&1
fi
exec "\${run_env[@]}" "$tmp/spacenetmon-pf06" >"$tmp/gui.log" 2>&1
LAUNCHER
chmod +x "$tmp/launch.sh"

xvfb-run -a -s '-screen 0 1280x760x24' "$tmp/launch.sh" >"$OUT/xvfb.stdout" 2>"$OUT/xvfb.stderr" &
wrapper_pid=$!

display_ready=0
for _ in $(seq 1 150); do
    if [ -s "$tmp/display" ]; then
        display_ready=1
        break
    fi
    if ! kill -0 "$wrapper_pid" 2>/dev/null; then break; fi
    sleep 0.1
done
if [ "$display_ready" -ne 1 ]; then
    echo "pf06-memory: Xvfb launcher did not create a display" >&2
    cat "$OUT/xvfb.stderr" >&2 2>/dev/null || true
    exit 1
fi
export DISPLAY=$(cat "$tmp/display")
if [ -s "$tmp/xauthority" ]; then export XAUTHORITY=$(cat "$tmp/xauthority"); fi

measured_ready=0
for _ in $(seq 1 240); do
    if [ -s "$tmp/measured-instance" ]; then
        measured_ready=1
        break
    fi
    if ! kill -0 "$wrapper_pid" 2>/dev/null; then break; fi
    sleep 0.5
done
if [ "$measured_ready" -ne 1 ]; then
    echo "pf06-memory: warm-up/measured launcher did not reach the measured instance" >&2
    cat "$OUT/xvfb.stderr" >&2 2>/dev/null || true
    exit 1
fi

for _ in $(seq 1 150); do
    for pid in $(pgrep -f "$tmp/spacenetmon-pf06" 2>/dev/null || true); do
        if [ "$HEAP_PROFILE" = 1 ]; then
            if tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null | grep -Fq "$tmp/spacenetmon-pf06"; then
                app_pid=$pid
                break
            fi
        elif [ "$(readlink "/proc/$pid/exe" 2>/dev/null || true)" = "$tmp/spacenetmon-pf06" ]; then
            app_pid=$pid
            break
        fi
    done
    [ -n "$app_pid" ] && break
    sleep 0.1
done
if [ -z "$app_pid" ]; then
    echo "pf06-memory: GUI process did not start" >&2
    cat "$tmp/gui.log" >&2 2>/dev/null || true
    exit 1
fi

export PF06_BINARY_SIZE="$binary_size"
if [ "$BACKEND" != default ]; then
    export SLINT_BACKEND="$BACKEND"
fi
if [ "$HEAP_PROFILE" = 1 ]; then
    export PF06_WINDOW_TIMEOUT_SECONDS=180
fi
set +e
python3 "$ROOT/.devin/pf06_gui_memory.py" "$tmp" "$OUT" "$app_pid" "$SCALE" >"$OUT/driver.stdout" 2>"$OUT/driver.stderr"
driver_rc=$?
set -e
cp "$tmp/gui.log" "$OUT/gui.log" 2>/dev/null || true
cat "$OUT/driver.stdout"
if [ "$driver_rc" -ne 0 ]; then
    echo "pf06-memory: driver failed with exit $driver_rc" >&2
    cat "$OUT/driver.stderr" >&2 2>/dev/null || true
    cat "$OUT/gui.log" >&2 2>/dev/null || true
    exit "$driver_rc"
fi
if [ "$HEAP_PROFILE" = 1 ]; then
    if kill -0 "$app_pid" 2>/dev/null; then
        kill "$app_pid" 2>/dev/null || true
    fi
    heap_written=0
    for _ in $(seq 1 240); do
        if [ -s "$tmp/massif.out" ] && ! kill -0 "$app_pid" 2>/dev/null; then
            heap_written=1
            break
        fi
        sleep 0.5
    done
    cp "$tmp/massif.out" "$OUT/massif.out" 2>/dev/null || true
    cp "$tmp/gui.log" "$OUT/gui.log" 2>/dev/null || true
    if [ ! -s "$OUT/massif.out" ]; then
        echo "pf06-memory: valgrind did not write a massif output file" >&2
        cat "$OUT/gui.log" >&2 2>/dev/null || true
        exit 1
    fi
fi
if grep -Eiq 'thread .*panicked|panic!|fatal error' "$OUT/gui.log" 2>/dev/null; then
    echo "pf06-memory: GUI log contains panic/fatal text" >&2
    cat "$OUT/gui.log" >&2
    exit 1
fi
printf 'binary_size_bytes=%s\nbackend=%s\noutput=%s\n' "$binary_size" "$BACKEND" "$OUT" | tee "$OUT/run-metadata.txt"
echo "pf06-memory: PASS"
