#!/usr/bin/env bash
# Sequential PF14 before/after build-architecture measurement. The before
# variant is the exact pre-PF14 HEAD source and the after variant is the
# uncommitted working tree, each copied into an isolated directory. No network
# access or parallel cargo execution is used.
set -euo pipefail
export LC_ALL=C

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [ "${SNM_RUN_CAPPED_ACTIVE:-0}" != 1 ]; then
    exec "$ROOT/.devin/run-capped.sh" "$0" "$@"
fi

OUT=${1:-$ROOT/.devin/verification/pf14-build}
case "$OUT" in
    ""|"/"|"$ROOT")
        echo "pf14-measure: unsafe output directory: $OUT" >&2
        exit 64
        ;;
esac

missing=0
for tool in tar cargo rustc python3 stat date git awk sha256sum /usr/bin/time; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "pf14-measure: missing required tool: $tool" >&2
        missing=1
    fi
done
if [ "$missing" -ne 0 ]; then
    exit 97
fi

mkdir -p "$OUT/work"
MEASUREMENTS="$OUT/measurements.csv"
SIZES="$OUT/binary-sizes.csv"
SOURCES="$OUT/source-metrics.csv"
printf 'variant,operation,seconds,max_rss_kib,cgroup_peak_bytes,peak_status\n' >"$MEASUREMENTS"
printf 'variant,spacenetmon_bytes,spacenetmon_sha256\n' >"$SIZES"
printf 'variant,main_lines,main_bytes,pf14_module_files,pf14_module_lines,pf14_module_bytes\n' >"$SOURCES"

cgroup_path=$(cut -d: -f3 /proc/self/cgroup 2>/dev/null || printf '')
PEAK_FILE="/sys/fs/cgroup$cgroup_path/memory.peak"
PEAK_MODE=unavailable
if [ -r "$PEAK_FILE" ] && [ -w "$PEAK_FILE" ]; then
    # Some kernels expose a writable memory.peak but silently ignore reset
    # writes. Prove reset behavior with a small bounded sequential allocation
    # before trusting per-command cgroup peaks.
    python3 -c 'x = bytearray(b"A" * (16 * 1024 * 1024)); x[0] = 66; x[-1] = 66' >/dev/null 2>&1 || true
    peak_before_reset=$(cat "$PEAK_FILE" 2>/dev/null || printf '0')
    printf '0\n' >"$PEAK_FILE" 2>/dev/null || true
    peak_after_reset=$(cat "$PEAK_FILE" 2>/dev/null || printf '0')
    if [ "$peak_after_reset" -lt "$peak_before_reset" ] 2>/dev/null; then
        PEAK_MODE=resettable
    else
        PEAK_MODE=cumulative-no-reset
    fi
fi

reset_peak() {
    if [ "$PEAK_MODE" = resettable ]; then
        if ! printf '0\n' >"$PEAK_FILE" 2>/dev/null; then
            PEAK_MODE=write-failed
        fi
    fi
}

read_peak() {
    if [ -r "$PEAK_FILE" ]; then
        cat "$PEAK_FILE"
    else
        printf '-1\n'
    fi
}

run_cargo_measurement() {
    local variant=$1 operation=$2 src=$3 target=$4 log=$5
    shift 5
    local start_ns end_ns rc=0 seconds peak max_rss
    reset_peak
    start_ns=$(date +%s%N)
    (
        cd "$src"
        /usr/bin/time -v env CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="$target" "$@"
    ) >"$log" 2>&1 || rc=$?
    end_ns=$(date +%s%N)
    seconds=$(awk -v start="$start_ns" -v end="$end_ns" 'BEGIN {printf "%.3f", (end-start)/1000000000}')
    peak=$(read_peak)
    max_rss=$(awk '/Maximum resident set size \(kbytes\):/ {value=$NF} END {if (value != "") print value; else print "-1"}' "$log")
    printf '%s,%s,%s,%s,%s,%s\n' "$variant" "$operation" "$seconds" "$max_rss" "$peak" "$PEAK_MODE" >>"$MEASUREMENTS"
    if [ "$rc" -ne 0 ]; then
        echo "pf14-measure: $operation failed for $variant; see $log" >&2
        return "$rc"
    fi
}

copy_after_source() {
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

copy_before_source() {
    local dest=$1
    rm -rf "$dest"
    mkdir -p "$dest"
    (cd "$ROOT" && git archive HEAD) | tar -xf - -C "$dest"
}

record_source_metrics() {
    local variant=$1 src=$2
    local main_file="$src/crates/snm-app/src/main.rs"
    local main_lines main_bytes module_files=0 module_lines=0 module_bytes=0
    main_lines=$(wc -l <"$main_file")
    main_bytes=$(stat -c %s "$main_file")
    local name file lines bytes
    for name in feed_config tray_status adblock_ui background_workers assistant_panel startup_workers notifications_reports scorecard_panel connections_view security_feeds network_graph_view firewall_catalog tray_popover rendering help_format details_panel; do
        file="$src/crates/snm-app/src/$name.rs"
        if [ -f "$file" ]; then
            lines=$(wc -l <"$file")
            bytes=$(stat -c %s "$file")
            module_files=$((module_files + 1))
            module_lines=$((module_lines + lines))
            module_bytes=$((module_bytes + bytes))
        fi
    done
    printf '%s,%s,%s,%s,%s,%s\n' "$variant" "$main_lines" "$main_bytes" "$module_files" "$module_lines" "$module_bytes" >>"$SOURCES"
}

measure_variant() {
    local variant=$1
    local src="$OUT/work/src-$variant"
    local debug_target="$OUT/work/target-$variant-debug"
    local release_target="$OUT/work/target-$variant-release"
    local vdir="$OUT/variants/$variant"
    rm -rf "$vdir" "$debug_target" "$release_target"
    mkdir -p "$vdir"

    echo "pf14-measure: copying $variant source"
    if [ "$variant" = before ]; then
        copy_before_source "$src"
    else
        copy_after_source "$src"
    fi
    record_source_metrics "$variant" "$src"

    echo "pf14-measure: clean debug check for $variant"
    run_cargo_measurement "$variant" check_clean "$src" "$debug_target" "$vdir/check-clean.log" \
        cargo check -p snm-app --bin spacenetmon

    echo "pf14-measure: spacenetmon test compile after clean check for $variant"
    run_cargo_measurement "$variant" test_compile_after_check "$src" "$debug_target" "$vdir/test-compile-after-check.log" \
        cargo test -p snm-app --bin spacenetmon --no-run

    local incremental_file backup
    if [ "$variant" = before ]; then
        incremental_file="$src/crates/snm-app/src/main.rs"
    else
        incremental_file="$src/crates/snm-app/src/details_panel.rs"
    fi
    backup="$incremental_file.pf14-measurement-backup"
    cp "$incremental_file" "$backup"
    printf '\n// PF14 incremental measurement no-op comment.\n' >>"$incremental_file"
    echo "pf14-measure: incremental debug check for $variant"
    local incremental_rc=0
    run_cargo_measurement "$variant" incremental_check_after_small_source_edit "$src" "$debug_target" "$vdir/check-incremental.log" \
        cargo check -p snm-app --bin spacenetmon || incremental_rc=$?
    cp "$backup" "$incremental_file"
    rm -f "$backup"
    if [ "$incremental_rc" -ne 0 ]; then
        return "$incremental_rc"
    fi

    echo "pf14-measure: clean release build for $variant"
    run_cargo_measurement "$variant" release_clean "$src" "$release_target" "$vdir/build-release-clean.log" \
        cargo build --release -p snm-app --bin spacenetmon

    local binary="$release_target/release/spacenetmon"
    if [ ! -x "$binary" ]; then
        echo "pf14-measure: missing release binary $binary" >&2
        return 1
    fi
    printf '%s,%s,%s\n' "$variant" "$(stat -c %s "$binary")" "$(sha256sum "$binary" | awk '{print $1}')" >>"$SIZES"

    cp "$vdir/check-clean.log" "$OUT/check-clean-$variant.log"
    cp "$vdir/test-compile-after-check.log" "$OUT/test-compile-after-check-$variant.log"
    cp "$vdir/check-incremental.log" "$OUT/check-incremental-$variant.log"
    cp "$vdir/build-release-clean.log" "$OUT/build-release-clean-$variant.log"

    if [ "${SNM_PF14_KEEP_WORK:-0}" != 1 ]; then
        rm -rf "$src" "$debug_target" "$release_target"
    fi
    echo "pf14-measure: completed $variant"
}

{
    echo "generated_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "hostname=$(hostname 2>/dev/null || echo unknown)"
    echo "uname=$(uname -srmo 2>/dev/null || uname -a)"
    echo "cpu_model=$(awk -F: '/^model name/ {sub(/^ /,"",$2); print $2; exit}' /proc/cpuinfo 2>/dev/null || echo unknown)"
    echo "logical_cpus=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo unknown)"
    echo "memory_kib=$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || echo unknown)"
    echo "rustc=$(rustc --version)"
    echo "cargo=$(cargo --version)"
    echo "git_head=$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
    echo "git_branch=$(git -C "$ROOT" branch --show-current 2>/dev/null || echo unknown)"
    echo "cargo_build_jobs=${CARGO_BUILD_JOBS:-unset}"
    echo "cargo_net_offline=true"
    echo "cargo_net_concurrency=${CARGO_NET_CONCURRENCY:-unset}"
    echo "makeflags=${MAKEFLAGS:-unset}"
    echo "cgroup_peak_mode=$PEAK_MODE"
    if cargo nextest --version >/dev/null 2>&1; then echo "cargo_nextest=present"; else echo "cargo_nextest=absent"; fi
    if command -v sccache >/dev/null 2>&1; then echo "sccache=present"; else echo "sccache=absent"; fi
    if command -v mold >/dev/null 2>&1; then echo "mold=present"; else echo "mold=absent"; fi
    if command -v ld.lld >/dev/null 2>&1; then echo "ld_lld=present"; else echo "ld_lld=absent"; fi
    if command -v clang >/dev/null 2>&1; then echo "clang=present"; else echo "clang=absent"; fi
    rust_lld="$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    if [ -x "$rust_lld" ]; then echo "rust_lld=present:$rust_lld"; else echo "rust_lld=absent"; fi
} >"$OUT/host-context.txt"

measure_variant before
measure_variant after

printf 'output=%s\n' "$OUT" >"$OUT/run-metadata.txt"
printf 'completed_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >>"$OUT/run-metadata.txt"
echo "pf14-measure: PASS"
