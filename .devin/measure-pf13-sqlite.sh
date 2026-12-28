#!/usr/bin/env bash
# Sequential PF13 SQLite measurement harness. It builds the small standalone
# benchmark, regenerates the local synthetic fixture and exact pre-analyzed
# variants, then repeats baseline and steady-state configurations in
# alternating order without network access.
set -euo pipefail
export LC_ALL=C

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [ "${SNM_RUN_CAPPED_ACTIVE:-0}" != 1 ]; then
    exec "$ROOT/.devin/run-capped.sh" "$0" "$@"
fi

OUT=${1:-$ROOT/.devin/verification/pf13-sqlite-probe}
REPS=${SNM_PF13_REPS:-5}
case "$REPS" in
    ''|*[!0-9]*) echo "pf13-measure: repetitions must be numeric" >&2; exit 64 ;;
esac
if [ "$REPS" -lt 3 ]; then
    echo "pf13-measure: at least three repetitions are required" >&2
    exit 64
fi
case "$OUT" in
    ""|"/"|"$ROOT")
        echo "pf13-measure: unsafe output directory: $OUT" >&2
        exit 64
        ;;
esac

mkdir -p "$OUT/repeated"
{
    echo "generated_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "hostname=$(hostname 2>/dev/null || echo unknown)"
    echo "uname=$(uname -srmo 2>/dev/null || uname -a)"
    echo "cpu_model=$(awk -F: '/^model name/ {sub(/^ /,"",$2); print $2; exit}' /proc/cpuinfo 2>/dev/null || echo unknown)"
    echo "logical_cpus=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo unknown)"
    echo "memory_kib=$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || echo unknown)"
    echo "rustc=$(rustc --version)"
    echo "cargo=$(cargo --version)"
    echo "git_head=$(git rev-parse HEAD 2>/dev/null || echo unknown)"
    echo "git_branch=$(git branch --show-current 2>/dev/null || echo unknown)"
    echo "repetitions_per_configuration=$REPS"
} >"$OUT/host-context.txt"

cargo build --manifest-path "$ROOT/.devin/pf13-sqlite-bench/Cargo.toml" --release --locked --offline
BIN="$ROOT/.devin/pf13-sqlite-bench/target/release/pf13-sqlite-bench"
"$BIN" populate "$OUT"
"$BIN" preanalyze "$OUT" 0x10002
"$BIN" preanalyze "$OUT" 0x10012
rm -f "$OUT"/repeated/scenario-*.json

rep=1
while [ "$rep" -le "$REPS" ]; do
    specs=(
        "512 baseline 0 nostat"
        "512 full 1 analyzed-0x10002"
        "512 limited 1 analyzed-0x10012"
        "4096 baseline 0 nostat"
        "4096 full 1 analyzed-0x10002"
    )
    if [ $((rep % 2)) -eq 0 ]; then
        specs=(
            "4096 full 1 analyzed-0x10002"
            "4096 baseline 0 nostat"
            "512 limited 1 analyzed-0x10012"
            "512 full 1 analyzed-0x10002"
            "512 baseline 0 nostat"
        )
    fi
    for spec in "${specs[@]}"; do
        read -r cache kind optimize variant <<<"$spec"
        "$BIN" scenario "$OUT" "$cache" "$optimize" "$OUT/repeated/scenario-$kind-$cache-r$rep.json" "$variant" >/dev/null
    done
    rep=$((rep + 1))
done

echo "pf13 measurement complete: $OUT/repeated"
