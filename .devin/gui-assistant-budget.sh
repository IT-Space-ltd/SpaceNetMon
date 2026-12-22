#!/usr/bin/env bash
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT=${1:-$ROOT/.devin/verification/ai16-budget}
mkdir -p "$OUT"
cd "$ROOT"
if [ ! -x "$ROOT/target/release/spacenetmon" ]; then
    echo "gui-assistant-budget: target/release/spacenetmon missing; build release first" >&2
    exit 66
fi
missing=0
for tool in xvfb-run python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "gui-assistant-budget: missing required tool: $tool" >&2
        missing=1
    fi
done
if [ "$missing" -ne 0 ]; then exit 97; fi
if ! python3 - <<'PY' >/dev/null 2>&1
import Xlib
import PIL
PY
then
    echo "gui-assistant-budget: python3 Xlib and PIL modules are required" >&2
    exit 97
fi
tmp=$(mktemp -d /tmp/snm-ai16-budget.XXXXXX)
cleanup() {
    rm -rf "$tmp"
}
trap cleanup EXIT
cp "$ROOT/target/release/spacenetmon" "$tmp/spacenetmon-ai16"
python3 -m py_compile "$ROOT/.devin/ai16-assistant-budget-driver.py"
xvfb-run -a -s '-screen 0 1280x760x24' \
    python3 "$ROOT/.devin/ai16-assistant-budget-driver.py" \
    --binary "$tmp/spacenetmon-ai16" --tmp "$tmp" --out "$OUT"
