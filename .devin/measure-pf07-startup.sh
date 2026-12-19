#!/usr/bin/env bash
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BINARY=${1:-$ROOT/target/release/spacenetmon}
OUT=${2:-$ROOT/.devin/pf07/startup-default}
SECONDS_TO_MEASURE=${3:-10}
MODE=${4:-fresh}
cd "$ROOT"

if [ ! -x "$BINARY" ]; then
    echo "pf07-startup: binary is missing or not executable: $BINARY" >&2
    exit 66
fi
for tool in xvfb-run python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "pf07-startup: missing required tool: $tool" >&2
        exit 97
    fi
done
if ! python3 - <<'PY' >/dev/null 2>&1
import Xlib
import PIL
PY
then
    echo "pf07-startup: python3 Xlib and PIL modules are required" >&2
    exit 97
fi

mkdir -p "$OUT"
tmp=$(mktemp -d /tmp/snm-pf07-startup.XXXXXX)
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
        wait "$wrapper_pid" 2>/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT

cp "$BINARY" "$tmp/spacenetmon-pf07"
mkdir -p "$tmp/data"
cat >"$tmp/launch.sh" <<LAUNCHER
#!/usr/bin/env bash
run_env=(env -u WAYLAND_DISPLAY SPACENETMON_DATA_DIR="$tmp/data" PF07_STARTUP_SECONDS="$SECONDS_TO_MEASURE")
if [ "$MODE" = warm ]; then
    "\${run_env[@]}" "$tmp/spacenetmon-pf07" >"$tmp/warmup.log" 2>&1 &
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
        sleep 0.2
    done
    if kill -0 "\$warm_pid" 2>/dev/null; then
        kill "\$warm_pid" 2>/dev/null || true
        wait "\$warm_pid" 2>/dev/null || true
    fi
    if [ "\$warm_done" != 1 ]; then
        echo "pf07-startup: warm-up feed seeding did not complete" >&2
        exit 1
    fi
fi
date +%s%N >"$tmp/process-start-ns"
printf '%s' "\$DISPLAY" >"$tmp/display"
printf '%s' "\${XAUTHORITY:-}" >"$tmp/xauthority"
exec "\${run_env[@]}" "$tmp/spacenetmon-pf07" >"$tmp/gui.log" 2>&1
LAUNCHER
chmod +x "$tmp/launch.sh"
xvfb-run -a -s '-screen 0 1280x760x24' "$tmp/launch.sh" >"$OUT/xvfb.stdout" 2>"$OUT/xvfb.stderr" &
wrapper_pid=$!

for _ in $(seq 1 150); do
    [ -s "$tmp/display" ] && break
    if ! kill -0 "$wrapper_pid" 2>/dev/null; then break; fi
    sleep 0.1
done
if [ ! -s "$tmp/display" ]; then
    echo "pf07-startup: Xvfb launcher did not create a display" >&2
    cat "$OUT/xvfb.stderr" >&2 2>/dev/null || true
    exit 1
fi
export DISPLAY=$(cat "$tmp/display")
if [ -s "$tmp/xauthority" ]; then export XAUTHORITY=$(cat "$tmp/xauthority"); fi

for _ in $(seq 1 150); do
    for pid in $(pgrep -f "$tmp/spacenetmon-pf07" 2>/dev/null || true); do
        if [ "$(readlink "/proc/$pid/exe" 2>/dev/null || true)" = "$tmp/spacenetmon-pf07" ]; then
            app_pid=$pid
            break
        fi
    done
    [ -n "$app_pid" ] && break
    sleep 0.05
done
if [ -z "$app_pid" ]; then
    echo "pf07-startup: GUI process did not start" >&2
    cat "$tmp/gui.log" >&2 2>/dev/null || true
    exit 1
fi

set +e
PF07_STARTUP_SECONDS="$SECONDS_TO_MEASURE" python3 "$ROOT/.devin/pf07_startup_probe.py" "$tmp" "$OUT" "$app_pid" >"$OUT/driver.stdout" 2>"$OUT/driver.stderr"
driver_rc=$?
set -e
cp "$tmp/gui.log" "$OUT/gui.log" 2>/dev/null || true
cat "$OUT/driver.stdout"
if [ "$driver_rc" -ne 0 ]; then
    echo "pf07-startup: driver failed with exit $driver_rc" >&2
    cat "$OUT/driver.stderr" >&2 2>/dev/null || true
    cat "$OUT/gui.log" >&2 2>/dev/null || true
    exit "$driver_rc"
fi
echo "pf07-startup: PASS output=$OUT"
