#!/usr/bin/env bash
# Cargo runner used by check-leaks.sh. Definite/indirect leaks fail the test
# binary; still-reachable allocations are reported but do not fail because
# several Rust test harness/dependency combinations retain them deliberately.
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
args=(
    --tool=memcheck
    --leak-check=full
    --show-leak-kinds=definite,indirect
    --errors-for-leak-kinds=definite,indirect
    --error-exitcode=99
    --num-callers=24
)
if [ -f "$ROOT/.devin/valgrind.supp" ]; then
    args+=(--suppressions="$ROOT/.devin/valgrind.supp")
fi
exec valgrind "${args[@]}" "$@"
