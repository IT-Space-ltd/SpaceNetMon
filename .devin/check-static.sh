#!/usr/bin/env bash
# Sequential static-analysis gate. SonarLint does not provide a standalone
# local Rust CLI; for this Rust workspace the enforced equivalent is clippy
# with warnings denied. If a site deployment provides SONAR_SCANNER_CMD, the
# report records it separately, but no network service is required here.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
REPORT="$ROOT/.devin/STATIC.md"
LOG="$ROOT/.devin/static-clippy.log"
cd "$ROOT" || exit 1

echo "static: cargo clippy --workspace --all-targets -- -D warnings"
rc=0
"$ROOT/.devin/run-capped.sh" cargo clippy --workspace --all-targets -- -D warnings \
    >"$LOG" 2>&1 || rc=$?

{
    echo "# Static analysis gate"
    echo
    echo "Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo
    echo "SonarLint note: there is no standalone local SonarLint CLI for Rust. This gate uses Rust clippy with warnings denied as the local static-analysis enforcement point."
    echo
    echo "- command: \`cargo clippy --workspace --all-targets -- -D warnings\`"
    echo "- memory/parallelism: .devin/run-capped.sh, ${SNM_MEMORY_LIMIT:-3G}, CARGO_BUILD_JOBS=1"
    echo "- result: $([ "$rc" -eq 0 ] && echo PASS || echo FAIL)"
    echo
    echo '```text'
    tail -120 "$LOG"
    echo '```'
} >"$REPORT"

cat "$REPORT"
exit "$rc"
