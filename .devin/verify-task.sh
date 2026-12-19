#!/usr/bin/env bash
# External heavyweight verification for one task row. This script is normally
# started by taskloop after the implementation agent exits, so the compiler
# does not share a memory cgroup with that agent.
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=${1:-}
if [ -z "$ID" ]; then
    echo "usage: $0 <task-id> [log-file]" >&2
    exit 64
fi
LOG=${2:-$ROOT/.devin/verification/$ID.log}
mkdir -p "$(dirname -- "$LOG")"

if [ "${SNM_RUN_CAPPED_ACTIVE:-0}" != 1 ]; then
    : >"$LOG"
    exec "$ROOT/.devin/run-capped.sh" "$0" "$ID" "$LOG"
fi

cd "$ROOT" || exit 70
exec >>"$LOG" 2>&1

trap 'cg=$(cut -d: -f3 /proc/self/cgroup 2>/dev/null); peakfile=/sys/fs/cgroup$cg/memory.peak; if [ -r "$peakfile" ]; then peak=$(cat "$peakfile"); echo "cgroup memory peak: $((peak/1024/1024)) MiB"; fi' EXIT

echo "verification for $ID started: $(date -Is)"
echo "repository: $ROOT"

run_step() {
    echo
    echo "==> $*"
    "$@"
    rc=$?
    if [ "$rc" -eq 0 ]; then
        echo "<== PASS: $*"
    else
        echo "<== FAIL($rc): $*"
    fi
    return "$rc"
}

mapfile -t changed_files < <({
    git diff --name-only HEAD --
    git ls-files --others --exclude-standard
} | sort -u)

printf 'changed files (%d):\n' "${#changed_files[@]}"
printf '  %s\n' "${changed_files[@]}"

has_changed() {
    printf '%s\n' "${changed_files[@]}" | grep -Eq "$1"
}

# QL06 is the final continuation gate, not an ordinary change-dependent row:
# it must rerun the complete release/audit sequence even when its own diff only
# touches automation. The dedicated runner owns the full mandated ordering and
# emits QL06-FINAL.md as stable evidence for the finalize review.
if [ "$ID" = "QL06" ]; then
    run_step env SNM_FINAL_GATE_ROW=QL06 ./.devin/final-quality-gate.sh || exit 1
    echo
    echo "verification PASS for $ID: $(date -Is)"
    exit 0
fi

# CB06 and CB07 are catalog-final rows, while RL102 is the release-final row.
# Reuse the generalized final-gate audit in the explicitly selected mode so each
# row still receives complete unconditional verification plus static/leak/CPU/
# security/resource evidence. RL102 additionally validates release metadata,
# workflow syntax/shape, embedded release notes, catalog identity, and report-only
# threat-feed research boundaries, but the external gate still performs no tag,
# push, release publication, asset download, or merge.
if [ "$ID" = "CB06" ] || [ "$ID" = "CB07" ] || [ "$ID" = "RL102" ]; then
    run_step env "SNM_FINAL_GATE_ROW=$ID" ./.devin/final-quality-gate.sh || exit 1
    echo
    echo "verification PASS for $ID: $(date -Is)"
    exit 0
fi

code_changed=0
if has_changed '^crates/' || has_changed '^Cargo\.toml$' || has_changed '^Cargo\.lock$'; then
    code_changed=1
fi

run_step cargo fmt --check || exit 1

case "$ID" in
    CB01j|CB01k|CB01l)
        run_step cargo run -p snm-app --bin catalog-builder || exit 1
        run_step ./.devin/check-catalog-final.sh || exit 1
        ;;
esac

run_step cargo check --workspace || exit 1

case "$ID" in
    CB01j|CB01k|CB01l)
        run_step cargo test -p snm-app --lib catalog::tests::coverage_names_resolve_through_production_catalog_lookup -- --test-threads=1 || exit 1
        run_step cargo test -p snm-app --lib catalog::tests -- --test-threads=1 || exit 1
        run_step cargo test -p snm-app --lib identify::tests -- --test-threads=1 || exit 1
        run_step ./.devin/check-static.sh || exit 1
        ;;
esac

if [ "$code_changed" -eq 1 ]; then
    run_step cargo test --workspace --no-fail-fast || exit 1
else
    echo "skipping workspace tests: no Rust/Cargo source change"
fi

if has_changed '^crates/(snm-fw|snm-core|snm-daemon)/'; then
    run_step cargo check -p snm-fw --target x86_64-pc-windows-gnu || exit 1
else
    echo "skipping Windows snm-fw cross-check: no firewall/core/daemon source change"
fi

if [ "$code_changed" -eq 1 ]; then
    run_step cargo build --release || exit 1
else
    echo "skipping release build: no Rust/Cargo source change"
fi

if [ "$ID" = "NG05" ]; then
    run_step ./.devin/test-lan-discovery-netns.sh || exit 1
elif [ "$ID" = "NG03" ] && has_changed '^crates/snm-app/(src/network/discovery\.rs|tests/lan_discovery_netns\.rs)$'; then
    run_step ./.devin/test-lan-discovery-netns.sh || exit 1
fi

if [ "$ID" = "FD03" ]; then
    run_step ./.devin/test-forwarded-device-netns.sh || exit 1
fi

if [ "$ID" = "PF02" ]; then
    run_step ./.devin/test-capture-netns.sh || exit 1
fi

if [ "$ID" = "PF03" ]; then
    run_step ./.devin/test-pf03-daemon-netns.sh || exit 1
    run_step ./.devin/measure-pf03-daemon-idle.sh target/release/spacenetmond 10 || exit 1
fi

if [ "$ID" = "PF04" ]; then
    run_step cargo check -p snm-daemon --features tls-inspection || exit 1
    run_step cargo check -p snm-daemon --no-default-features || exit 1
    run_step cargo test -p snm-daemon --no-default-features feature_off -- --nocapture --test-threads=1 || exit 1
    MINGW_CC=${SNM_MINGW_CC:-}
    if [ -z "$MINGW_CC" ]; then
        if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
            MINGW_CC=$(command -v x86_64-w64-mingw32-gcc)
        else
            MINGW_CC=/tmp/snm-mingw-root/usr/bin/x86_64-w64-mingw32-gcc-posix
        fi
    fi
    if [ ! -x "$MINGW_CC" ]; then
        echo "PF04 requires a usable x86_64-w64-mingw32 gcc for the daemon Windows cross-check" >&2
        exit 1
    fi
    MINGW_AR=${SNM_MINGW_AR:-}
    if [ -z "$MINGW_AR" ]; then
        mingw_dir=$(dirname -- "$MINGW_CC")
        if [ -x "$mingw_dir/x86_64-w64-mingw32-ar" ]; then
            MINGW_AR="$mingw_dir/x86_64-w64-mingw32-ar"
        else
            MINGW_AR=$(command -v x86_64-w64-mingw32-ar 2>/dev/null || true)
        fi
    fi
    windows_env=(env "CC_x86_64_pc_windows_gnu=$MINGW_CC")
    if [ -n "$MINGW_AR" ] && [ -x "$MINGW_AR" ]; then
        windows_env+=("AR_x86_64_pc_windows_gnu=$MINGW_AR")
    fi
    run_step "${windows_env[@]}" cargo check -p snm-daemon --target x86_64-pc-windows-gnu || exit 1
    run_step ./.devin/measure-pf04-tls-idle.sh target/release/spacenetmond 10 || exit 1
fi

if [ "$ID" = "PF05" ]; then
    run_step cargo check -p snm-daemon --features tls-inspection || exit 1
    run_step cargo check -p snm-daemon --no-default-features || exit 1
    run_step cargo test -p snm-daemon nfq_wait -- --test-threads=1 || exit 1
    run_step ./.devin/verify-pf05-wakeups.sh || exit 1
fi

if [ "$ID" = "PF06" ]; then
    run_step ./.devin/measure-pf06-gui-memory.sh target/release/spacenetmon .devin/pf06/after-software winit-software 0.6 || exit 1
    run_step python3 ./.devin/compare-pf06-memory.py .devin/pf06-baseline/software .devin/pf06/after-software || exit 1
    # The default renderer run is retained as renderer-inventory evidence rather
    # than as a strict cross-host budget: Xvfb llvmpipe/femtovg memory depends
    # strongly on the host Mesa build. The strict before/after gate above uses
    # the selectable software renderer to isolate application row/cache changes.
    run_step ./.devin/measure-pf06-gui-memory.sh target/release/spacenetmon .devin/pf06/after-femtovg default 0.6 || exit 1
fi

if [ "$ID" = "PF07" ]; then
    run_step stat -c '%n %s bytes' target/release/spacenetmon target/release/spacenetmond || exit 1
    run_step cargo test -p snm-app --release --lib scorecard_benchmark_scores_ten_thousand_items_under_budget -- --ignored --nocapture --test-threads=1 || exit 1
    run_step cargo test -p snm-core --release --lib compiled_index_release_performance_300k_domains -- --ignored --nocapture --test-threads=1 || exit 1
    run_step cargo run --release -p snm-core --example filter_benchmark -- 1000000 50000 mapped || exit 1
    run_step stat -c '%n %s bytes' target/release/examples/filter_benchmark || exit 1
    run_step ./.devin/check-cpu.sh || exit 1
    run_step ./.devin/measure-pf07-startup.sh target/release/spacenetmon .devin/pf07/startup-after-fresh 10 fresh || exit 1
    run_step ./.devin/measure-pf07-startup.sh target/release/spacenetmon .devin/pf07/startup-after-warm 10 warm || exit 1
    run_step python3 ./.devin/compare-pf07-startup.py .devin/pf07-baseline .devin/pf07 || exit 1
fi

case "$ID" in
    SL*)
        run_step ./.devin/check-static.sh || exit 1
        ;;
    ME*)
        run_step ./.devin/check-leaks.sh || exit 1
        run_step ./.devin/check-cpu.sh || exit 1
        ;;
    QL*)
        run_step ./.devin/quality-gate.sh || exit 1
        ;;
esac

echo
echo "verification PASS for $ID: $(date -Is)"
exit 0
