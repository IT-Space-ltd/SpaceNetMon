#!/usr/bin/env bash
# Read-only deterministic Assistant closeout gate. Heavy cargo-metadata work is
# routed through run-capped; this script performs no compilation or tests.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT" || exit 1
rc=0
step() {
    echo "== $1 =="
    shift
    "$@"
    local step_rc=$?
    echo "rc=$step_rc"
    if [ "$step_rc" -ne 0 ]; then rc=1; fi
}
step "coverage report current and source-derived" python3 .devin/generate-assistant-coverage.py --check
step "dependency/license inventory current and target-aware" "$ROOT/.devin/run-capped.sh" .devin/generate-assistant-dependencies.sh --check
step "dependency/schema/packaging closeout scan" python3 .devin/check-assistant-closeout.py
if [ "$rc" -eq 0 ]; then
    echo "assistant-closeout: PASS"
else
    echo "assistant-closeout: FAIL"
fi
exit "$rc"
