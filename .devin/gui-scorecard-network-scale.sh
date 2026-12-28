#!/usr/bin/env bash
# QL08 populated scale harness. The script starts the already-built release
# binary in isolated Xvfb sessions, seeds only the throwaway data directory,
# measures opt-in Scorecard/Network graph instrumentation, captures real PNGs,
# and reports SQLite growth. It never touches the user's real data directory.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT=${1:-$ROOT/.devin/verification/ql08-scale}
mkdir -p "$OUT"
cd "$ROOT"

BINARY=${SNM_SCALE_BINARY:-$ROOT/target/release/spacenetmon}
if [ ! -x "$BINARY" ]; then
    echo "gui-scorecard-network-scale: release GUI binary missing or not executable: $BINARY" >&2
    exit 66
fi
missing=0
for tool in xvfb-run python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "gui-scorecard-network-scale: missing required tool: $tool" >&2
        missing=1
    fi
done
if [ "$missing" -ne 0 ]; then
    exit 97
fi
if ! python3 - <<'PY' >/dev/null 2>&1
import Xlib
from Xlib.ext import xinput, xtest
import PIL
PY
then
    echo "gui-scorecard-network-scale: python3 Xlib/XInput2 and PIL modules are required" >&2
    exit 97
fi

tmp=$(mktemp -d /tmp/snm-scale-gui.XXXXXX)
app_pid=""
wrapper_pid=""
final_evidence_written=0
cleanup() {
    if [ "$final_evidence_written" != 1 ]; then
        cp "$tmp/evidence.txt" "$OUT/evidence.txt" 2>/dev/null || true
        cp "$tmp/scale-measurements.json" "$OUT/scale-measurements.json" 2>/dev/null || true
        cp "$tmp/database-final.json" "$OUT/database-final.json" 2>/dev/null || true
    fi
    cp "$tmp/gui.log" "$OUT/gui.log" 2>/dev/null || true
    cp "$tmp/warmup.log" "$OUT/warmup.log" 2>/dev/null || true
    if [ -n "$app_pid" ] && kill -0 "$app_pid" 2>/dev/null; then
        kill "$app_pid" 2>/dev/null || true
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            kill -0 "$app_pid" 2>/dev/null || break
            sleep 0.2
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
            if [ "$state" != Z ]; then
                kill "$wrapper_pid" 2>/dev/null || true
            fi
        fi
        wait "$wrapper_pid" 2>/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT

cp "$BINARY" "$tmp/spacenetmon-scale"
mkdir -p "$tmp/data"
python3 "$ROOT/.devin/scale_fixture.py" init "$tmp/data"
cat >"$tmp/launch.sh" <<LAUNCHER
#!/usr/bin/env bash
printf '%s' "\$DISPLAY" >"$tmp/display"
printf '%s' "\${XAUTHORITY:-}" >"$tmp/xauthority"
run_env=(env -u WAYLAND_DISPLAY SPACENETMON_DATA_DIR="$tmp/data")
"\${run_env[@]}" "$tmp/spacenetmon-scale" >"$tmp/warmup.log" 2>&1 &
warm_pid=\$!
ready=0
for _ in \$(seq 1 150); do
    if python3 "$ROOT/.devin/scale_fixture.py" schema-ready "$tmp/data" >/dev/null 2>&1; then
        ready=1
        break
    fi
    if ! kill -0 "\$warm_pid" 2>/dev/null; then
        break
    fi
    warm_state=\$(awk '{print \$3}' "/proc/\$warm_pid/stat" 2>/dev/null || echo Z)
    if [ "\$warm_state" = Z ]; then
        break
    fi
    sleep 0.1
done
if [ "\$ready" -ne 1 ]; then
    kill "\$warm_pid" 2>/dev/null || true
    wait "\$warm_pid" 2>/dev/null || true
    echo "scale launcher: warm-up instance did not initialize schema" >&2
    exit 1
fi
kill "\$warm_pid" 2>/dev/null || true
for _ in \$(seq 1 80); do
    if ! kill -0 "\$warm_pid" 2>/dev/null; then
        break
    fi
    warm_state=\$(awk '{print \$3}' "/proc/\$warm_pid/stat" 2>/dev/null || echo Z)
    if [ "\$warm_state" = Z ]; then
        break
    fi
    sleep 0.1
done
if kill -0 "\$warm_pid" 2>/dev/null; then
    warm_state=\$(awk '{print \$3}' "/proc/\$warm_pid/stat" 2>/dev/null || echo Z)
    if [ "\$warm_state" != Z ]; then
        kill -9 "\$warm_pid" 2>/dev/null || true
    fi
fi
wait "\$warm_pid" 2>/dev/null || true
python3 "$ROOT/.devin/scale_fixture.py" seed "$tmp/data" "$tmp/seed.json" >"$tmp/seed.stdout" 2>"$tmp/seed.stderr" || {
    cat "$tmp/seed.stderr" >&2
    exit 1
}
printf '%s' "\$\$" >"$tmp/measured.pid"
exec "\${run_env[@]}" SPACENETMON_BENCHMARK_TIMINGS=1 "$tmp/spacenetmon-scale" >"$tmp/gui.log" 2>&1
LAUNCHER
chmod +x "$tmp/launch.sh"

xvfb-run -a -s '-screen 0 1280x760x24' "$tmp/launch.sh" >"$tmp/xvfb.stdout" 2>"$tmp/xvfb.stderr" &
wrapper_pid=$!

display_ready=0
for _ in $(seq 1 300); do
    if [ -s "$tmp/display" ] && [ -s "$tmp/measured.pid" ]; then
        display_ready=1
        break
    fi
    if ! kill -0 "$wrapper_pid" 2>/dev/null; then
        break
    fi
    sleep 0.1
done
if [ "$display_ready" -ne 1 ]; then
    echo "gui-scorecard-network-scale: Xvfb measured launcher did not start" >&2
    cat "$tmp/xvfb.stderr" >&2 2>/dev/null || true
    cat "$tmp/warmup.log" >&2 2>/dev/null || true
    cat "$tmp/gui.log" >&2 2>/dev/null || true
    exit 1
fi
export DISPLAY=$(cat "$tmp/display")
if [ -s "$tmp/xauthority" ]; then
    export XAUTHORITY=$(cat "$tmp/xauthority")
fi
app_pid=$(cat "$tmp/measured.pid")
if [ ! -e "/proc/$app_pid" ]; then
    echo "gui-scorecard-network-scale: measured GUI process is not running" >&2
    cat "$tmp/gui.log" >&2 2>/dev/null || true
    exit 1
fi

copy_scale_artifacts() {
    cp "$tmp/evidence.txt" "$OUT/evidence.txt" 2>/dev/null || true
    cp "$tmp/scale-measurements.json" "$OUT/scale-measurements.json" 2>/dev/null || true
    cp "$tmp/database-final.json" "$OUT/database-final.json" 2>/dev/null || true
    cp "$tmp/seed.json" "$OUT/database-seed.json" 2>/dev/null || true
    cp "$tmp/gui.log" "$OUT/gui.log" 2>/dev/null || true
    cp "$tmp/warmup.log" "$OUT/warmup.log" 2>/dev/null || true
}

if ! python3 "$ROOT/.devin/gui-scorecard-network-scale.py" \
    --tmp "$tmp" \
    --out "$OUT" \
    --pid "$app_pid" \
    --data-dir "$tmp/data" \
    --seed-json "$tmp/seed.json"; then
    copy_scale_artifacts
    echo "gui-scorecard-network-scale: populated scale driver failed" >&2
    cat "$tmp/gui.log" >&2 2>/dev/null || true
    exit 1
fi
copy_scale_artifacts

if grep -Eiq 'thread .*panicked|panic!|fatal error' "$tmp/gui.log" 2>/dev/null; then
    echo "gui-scorecard-network-scale: release GUI log contains panic/fatal text" >&2
    cat "$tmp/gui.log" >&2
    exit 1
fi
python3 - "$OUT/scale-measurements.json" <<'PY'
import json
import sys
with open(sys.argv[1], encoding="utf-8") as handle:
    data = json.load(handle)
scorecard = data.get("scorecard", {})
graph = data.get("network_graph", {})
if scorecard.get("rows") != 1000:
    raise SystemExit("gui-scorecard-network-scale: measurement did not reach exactly 1000 Scorecard rows")
if graph.get("displayed_nodes") != 500:
    raise SystemExit("gui-scorecard-network-scale: measurement did not reach exactly 500 Network graph nodes")
if not data.get("database", {}).get("sizes", {}).get("final"):
    raise SystemExit("gui-scorecard-network-scale: final database size report is missing")
PY

{
    cat "$tmp/evidence.txt"
    echo "process: measured intentionally after populated captures; pid $app_pid terminated before final SQLite checkpoint"
    echo "fixture: 1000 synthetic connection-activity rows and 550 synthetic stored network-device rows in isolated data directory; the device seed intentionally exceeds the centralized 512-device runtime inventory cap so cap saturation is exercised, and first-run GeoIP download plus bundled threat-feed seeding are suppressed only there"
} > "$OUT/evidence.txt"
final_evidence_written=1
