#!/usr/bin/env bash
# One-off PF02 before/after loop measurement in isolated Linux network
# namespaces. This uses direct rustc compilation of the standalone harness and
# deliberately does not compile snm-app/snm-app-ui.
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
SRC="$ROOT/.devin/pf02-capture-loop-measure.rs"
BIN="$ROOT/target/pf02-capture-loop-measure"
mkdir -p "$ROOT/target"

if ! command -v unshare >/dev/null 2>&1 || ! command -v ip >/dev/null 2>&1; then
    echo "SKIP: unshare and ip are required for the capture loop measurement" >&2
    exit 0
fi
if ! unshare -Urn true >/dev/null 2>&1; then
    echo "SKIP: this sandbox does not permit user/network namespace creation" >&2
    exit 0
fi

"$ROOT/.devin/run-capped.sh" rustc --edition=2021 -O "$SRC" -o "$BIN"
for mode in before after; do
    unshare -Urn bash -euo pipefail -c '
        ip link set lo up
        export SNM_TEST_NETNS=1
        "$1" "$2"
    ' -- "$BIN" "$mode"
done
