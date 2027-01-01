#!/usr/bin/env bash
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
BIN=${1:-$ROOT/target/ux03-harness/debug/ux03-layout-harness}
OUT=${2:-$ROOT/.devin/ux03-layout-harness/evidence/latest}
mkdir -p "$OUT"

if [ ! -x "$BIN" ]; then
    echo "ux03 harness binary missing: $BIN" >&2
    exit 66
fi
for tool in xvfb-run python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "missing required tool: $tool" >&2
        exit 97
    fi
done

tmp=$(mktemp -d /tmp/snm-ux03-harness.XXXXXX)
wrapper_pid=""
cleanup() {
    if [ -n "$wrapper_pid" ]; then
        kill "$wrapper_pid" 2>/dev/null || true
        wait "$wrapper_pid" 2>/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT

cat >"$tmp/launch.sh" <<LAUNCHER
printf '%s' "\$DISPLAY" >"$tmp/display"
printf '%s' "\${XAUTHORITY:-}" >"$tmp/xauthority"
exec env -u WAYLAND_DISPLAY SLINT_SCALE_FACTOR=1 SLINT_BACKEND=winit-software "$BIN" >"$OUT/harness.stdout" 2>"$OUT/harness.stderr"
LAUNCHER
chmod +x "$tmp/launch.sh"

xvfb-run -a -s '-screen 0 1160x700x24' "$tmp/launch.sh" >"$OUT/xvfb.stdout" 2>"$OUT/xvfb.stderr" &
wrapper_pid=$!

for _ in $(seq 1 100); do
    [ -s "$tmp/display" ] && break
    kill -0 "$wrapper_pid" 2>/dev/null || break
    sleep 0.1
done
if [ ! -s "$tmp/display" ]; then
    echo "Xvfb launcher did not create a display" >&2
    cat "$OUT/xvfb.stderr" >&2 2>/dev/null || true
    cat "$OUT/harness.stderr" >&2 2>/dev/null || true
    exit 1
fi
export DISPLAY=$(cat "$tmp/display")
if [ -s "$tmp/xauthority" ]; then
    export XAUTHORITY=$(cat "$tmp/xauthority")
fi

python3 "$ROOT/.devin/ux03-layout-harness/capture.py" "$OUT" | tee "$OUT/capture.stdout"

kill "$wrapper_pid" 2>/dev/null || true
wait "$wrapper_pid" 2>/dev/null || true
wrapper_pid=""
