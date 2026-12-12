#!/usr/bin/env bash
# Sequential valgrind memory-leak gate for the memory-safe Rust support
# libraries. The GUI binary is intentionally not included in the default gate:
# valgrind plus a GUI toolkit can exceed the 3 GiB budget. QL02 may expand the
# corpus if it can remain capped and sequential.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
REPORT="$ROOT/.devin/LEAKS.md"
LOGDIR="$ROOT/.devin/leaklogs"
mkdir -p "$LOGDIR"
cd "$ROOT" || exit 1

if ! command -v valgrind >/dev/null 2>&1; then
    echo "leaks: valgrind is required" >&2
    exit 97
fi

# Cargo splits the runner value on whitespace, which would lose valgrind's
# arguments. The tiny runner script preserves them exactly.
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="$ROOT/.devin/valgrind-runner.sh"
export CARGO_BUILD_JOBS=1
export RAYON_NUM_THREADS=1

packages=(snm-core snm-ipc snm-dns snm-fw)
rc=0
{
    echo "# Memory leak gate"
    echo
    echo "Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo
    echo "Valgrind Memcheck runs one package at a time through .devin/run-capped.sh. Definite and indirect leaks fail; still-reachable dependency/test-harness retention is reported but not automatically fatal. GUI coverage is excluded unless QL02 demonstrates it fits the memory cap."
    echo
} >"$REPORT"

for pkg in "${packages[@]}"; do
    log="$LOGDIR/$pkg.log"
    echo "leaks: cargo test -p $pkg --lib under valgrind"
    step_rc=0
    "$ROOT/.devin/run-capped.sh" cargo test -p "$pkg" --lib >"$log" 2>&1 || step_rc=$?
    [ "$step_rc" -eq 0 ] || rc=1
    {
        echo "## $pkg"
        echo
        echo "- result: $([ "$step_rc" -eq 0 ] && echo PASS || echo FAIL)"
        echo
        echo '```text'
        tail -100 "$log"
        echo '```'
        echo
    } >>"$REPORT"
done

cat "$REPORT"
exit "$rc"
