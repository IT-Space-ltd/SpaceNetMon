#!/usr/bin/env bash
# Sequential PF11 release-profile measurement harness. It copies the current
# working tree into isolated variant directories, builds baseline and candidate
# package-optimization profiles without mutating the root manifest, runs the
# focused release workloads plus the existing populated-GUI/phase harnesses,
# and leaves raw evidence for analyze-pf11-optimization.py.
set -euo pipefail
export LC_ALL=C

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [ "${SNM_RUN_CAPPED_ACTIVE:-0}" != 1 ]; then
    exec "$ROOT/.devin/run-capped.sh" "$0" "$@"
fi

OUT=${1:-$ROOT/.devin/verification/pf11-optimization}
BENCH_REPS=${SNM_PF11_BENCH_REPS:-3}
PF08_SECONDS=${SNM_PF11_PF08_SECONDS:-30}
VARIANTS=${SNM_PF11_VARIANTS:-"baseline opt-s opt-3"}

case "$OUT" in
    ""|"/"|"$ROOT")
        echo "pf11-measure: unsafe output directory: $OUT" >&2
        exit 64
        ;;
esac
case "$BENCH_REPS" in
    ''|*[!0-9]*) echo "pf11-measure: benchmark repetitions must be numeric" >&2; exit 64 ;;
esac
case "$PF08_SECONDS" in
    ''|*[!0-9]*) echo "pf11-measure: PF08 seconds must be numeric" >&2; exit 64 ;;
esac
if [ "$BENCH_REPS" -lt 1 ]; then
    echo "pf11-measure: at least one benchmark repetition is required" >&2
    exit 64
fi

missing=0
for tool in tar cargo rustc python3 stat date sha256sum xvfb-run; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "pf11-measure: missing required tool: $tool" >&2
        missing=1
    fi
done
if [ "$missing" -ne 0 ]; then
    exit 97
fi

mkdir -p "$OUT/work"
printf 'variant,spacenetmon_bytes,spacenetmond_bytes,combined_bytes\n' >"$OUT/binary-sizes.csv"
: >"$OUT/variants.txt"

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
    echo "cargo_build_jobs=${CARGO_BUILD_JOBS:-unset}"
    echo "cargo_net_offline=true"
    echo "rayon_num_threads=${RAYON_NUM_THREADS:-unset}"
    echo "bench_repetitions=$BENCH_REPS"
    echo "pf08_seconds=$PF08_SECONDS"
    echo "variants=$VARIANTS"
} >"$OUT/host-context.txt"

copy_source() {
    local dest=$1
    rm -rf "$dest"
    mkdir -p "$dest"
    local excludes=(
        --exclude=./target
        --exclude=./.git
        --exclude=./.devin/verification
    )
    case "$OUT" in
        "$ROOT"/*)
            local rel=${OUT#"$ROOT"/}
            excludes+=(--exclude="./$rel")
            ;;
    esac
    (cd "$ROOT" && tar "${excludes[@]}" -cf - .) | tar -xf - -C "$dest"
}

profile_opt_level() {
    case "$1" in
        baseline) printf '' ;;
        opt-s) printf '"s"' ;;
        opt-3) printf '3' ;;
        *) echo "pf11-measure: unknown variant '$1'" >&2; return 64 ;;
    esac
}

append_candidate_profile() {
    local manifest=$1 level=$2 snippet=$3
    [ -n "$level" ] || return 0
    {
        printf '\n[profile.release.package.snm-dns]\n'
        printf 'opt-level = %s\n' "$level"
        printf 'strip = true\n\n'
        printf '[profile.release.package.snm-fw]\n'
        printf 'opt-level = %s\n' "$level"
        printf 'strip = true\n\n'
        printf '[profile.release.package.snm-daemon]\n'
        printf 'opt-level = %s\n' "$level"
        printf 'strip = true\n'
    } | tee "$snippet" >>"$manifest"
}

run_timed_cargo_build() {
    local src=$1 target=$2 log=$3 seconds_file=$4
    local start_ns end_ns rc=0
    start_ns=$(date +%s%N)
    (
        cd "$src"
        env CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="$target" cargo build --release
    ) >"$log" 2>&1 || rc=$?
    end_ns=$(date +%s%N)
    awk -v start="$start_ns" -v end="$end_ns" 'BEGIN {printf "%.3f\n", (end-start)/1000000000}' >"$seconds_file"
    return "$rc"
}

run_release_benchmark() {
    local src=$1 target=$2 package=$3 filter=$4 label=$5 vdir=$6 rep
    if [ "$#" -lt 7 ]; then
        echo "pf11-measure: missing cargo target selector for $label" >&2
        return 64
    fi
    local -a target_selection=("${@:7}")
    for rep in $(seq 1 "$BENCH_REPS"); do
        (
            cd "$src"
            env CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="$target" cargo test --release -p "$package" "${target_selection[@]}" "$filter" -- --ignored --nocapture --test-threads=1
        ) >"$vdir/bench-$label-run$rep.log" 2>&1 || {
            echo "pf11-measure: $label release benchmark failed in $src (run $rep)" >&2
            return 1
        }
    done
}

run_variant() {
    local name=$1
    local level src vdir target
    level=$(profile_opt_level "$name")
    src="$OUT/work/src-$name"
    vdir="$OUT/variants/$name"
    target="$vdir/target"
    rm -rf "$vdir"
    mkdir -p "$vdir/bin"

    echo "pf11-measure: copying source for $name"
    copy_source "$src"
    append_candidate_profile "$src/Cargo.toml" "$level" "$vdir/profile-snippet.toml"
    cp "$src/Cargo.toml" "$vdir/Cargo.toml"

    echo "pf11-measure: clean release build for $name"
    if ! run_timed_cargo_build "$src" "$target" "$vdir/build-clean.log" "$vdir/build-clean.seconds"; then
        echo "pf11-measure: clean release build failed for $name; see $vdir/build-clean.log" >&2
        return 1
    fi

    touch "$src/crates/snm-dns/src/resolver.rs"
    echo "pf11-measure: incremental release rebuild for $name"
    if ! run_timed_cargo_build "$src" "$target" "$vdir/build-incremental.log" "$vdir/build-incremental.seconds"; then
        echo "pf11-measure: incremental release rebuild failed for $name; see $vdir/build-incremental.log" >&2
        return 1
    fi

    for binary in spacenetmon spacenetmond; do
        if [ ! -x "$target/release/$binary" ]; then
            echo "pf11-measure: missing release binary $target/release/$binary" >&2
            return 1
        fi
        cp "$target/release/$binary" "$vdir/bin/$binary"
    done
    local app_bytes daemon_bytes combined
    app_bytes=$(stat -c %s "$vdir/bin/spacenetmon")
    daemon_bytes=$(stat -c %s "$vdir/bin/spacenetmond")
    combined=$((app_bytes + daemon_bytes))
    printf '%s,%s,%s,%s\n' "$name" "$app_bytes" "$daemon_bytes" "$combined" >>"$OUT/binary-sizes.csv"

    echo "pf11-measure: focused release benchmarks for $name"
    run_release_benchmark "$src" "$target" snm-core compiled_index_release_performance_300k_domains adblock "$vdir" --lib
    run_release_benchmark "$src" "$target" snm-dns pf11_release_performance_dns_runtime_workload dns "$vdir" --lib
    run_release_benchmark "$src" "$target" snm-fw pf11_release_performance_firewall_render_workload firewall "$vdir" --lib
    run_release_benchmark "$src" "$target" snm-daemon pf11_release_performance_tls_metadata_workload tls "$vdir" --bin spacenetmond

    sha256sum "$vdir/bin/spacenetmon" "$vdir/bin/spacenetmond" >"$vdir/binary-sha256.txt"

    echo "pf11-measure: removing variant build artifacts for $name before GUI measurements"
    rm -rf "$target" "$src"

    echo "pf11-measure: collector phase harness for $name"
    env SNM_PF08_BINARY="$vdir/bin/spacenetmon" SNM_PF08_DAEMON_BINARY="$vdir/bin/spacenetmond" SNM_IDLE_PROFILE_MODE=PF09 \
        "$ROOT/.devin/measure-pf08-idle-cpu-profile.sh" "$PF08_SECONDS" \
        "$vdir/pf09-profile.md" "$vdir/pf08-artifacts" >"$vdir/pf08-run.log" 2>&1 || {
            echo "pf11-measure: collector phase harness failed for $name; see $vdir/pf08-run.log" >&2
            return 1
        }

    echo "pf11-measure: populated Scorecard/Network scale harness for $name"
    env SNM_SCALE_BINARY="$vdir/bin/spacenetmon" \
        "$ROOT/.devin/gui-scorecard-network-scale.sh" "$vdir/scale" >"$vdir/scale-run.log" 2>&1 || {
            echo "pf11-measure: populated scale harness failed for $name; see $vdir/scale-run.log" >&2
            return 1
        }

    printf '%s\n' "$name" >>"$OUT/variants.txt"
    echo "pf11-measure: completed $name"
}

for variant in $VARIANTS; do
    run_variant "$variant"
done

if ! grep -qx baseline "$OUT/variants.txt"; then
    echo "pf11-measure: baseline variant did not complete" >&2
    exit 1
fi

printf 'output=%s\n' "$OUT" >"$OUT/run-metadata.txt"
printf 'completed_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >>"$OUT/run-metadata.txt"
echo "pf11-measure: PASS"
