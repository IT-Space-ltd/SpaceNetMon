#!/usr/bin/env bash
# Repeatable coverage quality gate. This is intentionally heavyweight: it
# performs the complete sequential cargo-llvm-cov measurement before enforcing
# the final report. Run it only in the external/capped verification phase.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
REPORT="$ROOT/.devin/COVERAGE.md"
LOG="$ROOT/.devin/coverage-gate.log"
cd "$ROOT" || exit 1

echo "coverage: measuring all scopes sequentially and enforcing the 85% function gate"
: >"$LOG"
measure_rc=0
gate_rc=0
if ! command -v cargo-llvm-cov >/dev/null 2>&1; then
    echo "coverage: cargo-llvm-cov is required" | tee -a "$LOG" >&2
    measure_rc=97
    gate_rc=97
else
    "$ROOT/.devin/run-capped.sh" python3 .devin/coverage-baseline.py --measure >>"$LOG" 2>&1 || measure_rc=$?
    if [ "$measure_rc" -eq 0 ]; then
        "$ROOT/.devin/run-capped.sh" python3 .devin/coverage-final.py --write-report >>"$LOG" 2>&1 || gate_rc=$?
    else
        gate_rc=98
    fi
fi
rc=$measure_rc
if [ "$rc" -eq 0 ]; then
    rc=$gate_rc
fi

{
    echo "# Coverage quality gate"
    echo
    echo "Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo
    echo "- command: \`.devin/run-capped.sh python3 .devin/coverage-baseline.py --measure && .devin/run-capped.sh python3 .devin/coverage-final.py --write-report\`"
    echo "- canonical entry point: \`.devin/check-coverage.sh\`"
    echo "- final report: \`docs/coverage-final-report.md\`"
    echo "- memory/parallelism: .devin/run-capped.sh, ${SNM_MEMORY_LIMIT:-4G}, CARGO_BUILD_JOBS=1, sequential measurement/test execution"
    echo "- heavyweight cost: seven sequential instrumented compile/test measurements, including the memory-heavy snm-app binary/generated-UI measurement; do not run inside an implementation agent"
    echo "- result: $([ "$rc" -eq 0 ] && echo PASS || echo FAIL)"
    echo
    echo '```text'
    tail -120 "$LOG"
    echo '```'
} >"$REPORT"

cat "$REPORT"
exit "$rc"
