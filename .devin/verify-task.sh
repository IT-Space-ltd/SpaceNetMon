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

# HF101 explicitly requires a warning-clean first-party/vendored compile.
# Cargo lint-caps registry dependencies but not the workspace/path code being
# ported here, so denying warnings during the cargo compilation steps makes
# regressions fail the row instead of passing silently in the log. The flag is
# added last so it wins over any inherited warning allowance.
run_step_no_compiler_warnings() {
    local rustflags="-Dwarnings"
    if [ -n "${RUSTFLAGS:-}" ]; then
        rustflags="$RUSTFLAGS -Dwarnings"
    fi
    run_step env "RUSTFLAGS=$rustflags" "$@"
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

# QL07 is likewise an unconditional final row. Its dedicated runner owns the
# deterministic-Assistant preflight, full compile/test/release sequence,
# quality gates, reduced-width Assistant smoke, budget harness, and the
# QL07-FINAL.md audit evidence rather than the ordinary change-dependent subset.
if [ "$ID" = "QL07" ]; then
    run_step env SNM_FINAL_GATE_ROW=QL07 ./.devin/assistant-final-quality-gate.sh || exit 1
    echo
    echo "verification PASS for $ID: $(date -Is)"
    exit 0
fi

# QL08 is the final Scorecard/Network graph gate. Its dedicated runner owns
# the prerequisite/protected-file preflight, full compile/test/release sequence,
# quality gates, both reduced-width GUI smokes, the populated 1000-row/500-node
# Xvfb scale harness, and QL08-FINAL.md evidence. It must remain unconditional
# even though the implementation diff primarily touches automation/instrumentation.
if [ "$ID" = "QL08" ]; then
    run_step env SNM_FINAL_GATE_ROW=QL08 ./.devin/scorecard-network-final-quality-gate.sh || exit 1
    echo
    echo "verification PASS for $ID: $(date -Is)"
    exit 0
fi

# QL09 is the owner's second independent post-completion audit. Its dedicated
# runner owns the queue/security/optimization preflight, full compile/test/
# release sequence, canonical quality gate, populated before/after scale
# measurement, artifact validation, and QL09-FINAL.md evidence. It must remain
# unconditional because the row is an audit rather than an ordinary diff-scoped change.
if [ "$ID" = "QL09" ]; then
    run_step env SNM_FINAL_GATE_ROW=QL09 ./.devin/post-completion-quality-gate.sh || exit 1
    echo
    echo "verification PASS for $ID: $(date -Is)"
    exit 0
fi

code_changed=0
if has_changed '^crates/' || has_changed '^tests/' || has_changed '^Cargo\.toml$' || has_changed '^Cargo\.lock$'; then
    code_changed=1
fi

run_step cargo fmt --check || exit 1
if [ "$ID" = "HF101" ] || [ "$ID" = "HF102" ]; then
    run_step_no_compiler_warnings cargo check --workspace || exit 1
else
    run_step cargo check --workspace || exit 1
fi

# CAT06 changes coverage rows and path semantics before its generated catalog
# artifact can be rebuilt inside the implementation phase; CAT09 likewise adds
# schema-6 publisher data. Refresh those artifacts immediately after the compile
# check so the ordinary workspace catalog tests below exercise the same current
# asset as the focused gates.
if [ "$ID" = "CAT06" ] || [ "$ID" = "CAT07" ] || [ "$ID" = "CAT09" ] || [ "$ID" = "CAT10" ]; then
    run_step cargo run -p snm-app --bin catalog-builder || exit 1
fi

if [ "$code_changed" -eq 1 ]; then
    if [ "$ID" = "HF101" ] || [ "$ID" = "HF102" ]; then
        run_step_no_compiler_warnings cargo test --workspace --no-fail-fast || exit 1
    else
        run_step cargo test --workspace --no-fail-fast || exit 1
    fi
else
    echo "skipping workspace tests: no Rust/Cargo source or test change"
fi

if has_changed '^crates/(snm-fw|snm-core|snm-daemon)/'; then
    if [ "$ID" = "HF101" ] || [ "$ID" = "HF102" ]; then
        run_step_no_compiler_warnings cargo check -p snm-fw --target x86_64-pc-windows-gnu || exit 1
    else
        run_step cargo check -p snm-fw --target x86_64-pc-windows-gnu || exit 1
    fi
else
    echo "skipping Windows snm-fw cross-check: no firewall/core/daemon source change"
fi

if [ "$ID" = "HF101" ] || [ "$ID" = "HF102" ]; then
    MINGW_CC=${SNM_MINGW_CC:-}
    if [ -z "$MINGW_CC" ]; then
        if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
            MINGW_CC=$(command -v x86_64-w64-mingw32-gcc)
        elif [ -x /tmp/snm-mingw-root/usr/bin/x86_64-w64-mingw32-gcc-posix ]; then
            MINGW_CC=/tmp/snm-mingw-root/usr/bin/x86_64-w64-mingw32-gcc-posix
        fi
    fi
    MINGW_AR=${SNM_MINGW_AR:-}
    if [ -n "$MINGW_CC" ] && [ -x "$MINGW_CC" ] && [ -z "$MINGW_AR" ]; then
        mingw_dir=$(dirname -- "$MINGW_CC")
        if [ -x "$mingw_dir/x86_64-w64-mingw32-ar" ]; then
            MINGW_AR="$mingw_dir/x86_64-w64-mingw32-ar"
        elif command -v x86_64-w64-mingw32-ar >/dev/null 2>&1; then
            MINGW_AR=$(command -v x86_64-w64-mingw32-ar)
        fi
    fi
    if [ -n "$MINGW_CC" ] && [ -x "$MINGW_CC" ] && rustup target list --installed 2>/dev/null | grep -qx 'x86_64-pc-windows-gnu'; then
        echo "using Windows cross C compiler: $MINGW_CC"
        windows_env=(env "CC_x86_64_pc_windows_gnu=$MINGW_CC")
        if [ -n "$MINGW_AR" ] && [ -x "$MINGW_AR" ]; then
            windows_env+=("AR_x86_64_pc_windows_gnu=$MINGW_AR")
        fi
        run_step_no_compiler_warnings "${windows_env[@]}" cargo check --workspace --target x86_64-pc-windows-gnu || exit 1
    else
        echo "skipping full Windows workspace cross-check: x86_64-pc-windows-gnu target or MinGW C toolchain unavailable"
    fi

    command -v cargo-deny >/dev/null 2>&1 || { echo "cargo-deny is required for HF101/HF102"; exit 1; }
    command -v cargo-audit >/dev/null 2>&1 || { echo "cargo-audit is required for HF101/HF102"; exit 1; }
    run_step cargo deny check licenses || exit 1
    run_step cargo audit || exit 1
fi

if [ "$code_changed" -eq 1 ]; then
    if [ "$ID" = "HF101" ] || [ "$ID" = "HF102" ]; then
        run_step_no_compiler_warnings cargo build --release || exit 1
    else
        run_step cargo build --release || exit 1
    fi
else
    echo "skipping release build: no Rust/Cargo source or test change"
fi

if [ "$ID" = "DEP02" ]; then
    # Dependency-refresh evidence: the ordinary change-dependent path above has
    # already run fmt, workspace check/tests, and the release build. These are
    # the row-specific supply-chain/static-analysis gates plus the required
    # reduced-width GUI smoke for UI-adjacent notification/tray/winit updates.
    command -v cargo-audit >/dev/null 2>&1 || { echo "cargo-audit is required for DEP02"; exit 1; }
    command -v cargo-deny >/dev/null 2>&1 || { echo "cargo-deny is required for DEP02"; exit 1; }
    run_step cargo audit --deny warnings || exit 1
    run_step cargo deny check || exit 1
    run_step ./.devin/generate-assistant-dependencies.sh --check || exit 1
    run_step ./.devin/check-static.sh || exit 1
    run_step ./.devin/gui-smoke-scorecard.sh "$ROOT/.devin/verification/dep02-gui-smoke" || exit 1
fi

if [ "$ID" = "COV00" ]; then
    # Coverage baseline evidence. This row is tooling/documentation-only: the
    # implementation must not alter product Rust source or shipped Cargo
    # metadata merely to improve the measurement. The heavyweight instrumented
    # build/test sequence is deliberately executed here, after the agent exits,
    # inside the fresh capped verification cgroup.
    if has_changed '^crates/' || has_changed '^Cargo\.toml$' || has_changed '^Cargo\.lock$'; then
        echo "COV00 read-only product gate failed: Rust source or Cargo metadata changed"
        exit 1
    fi
    command -v cargo-llvm-cov >/dev/null 2>&1 || { echo "cargo-llvm-cov is required for COV00"; exit 1; }
    run_step cargo llvm-cov --version || exit 1
    run_step python3 -m py_compile ./.devin/coverage-baseline.py || exit 1
    run_step test -f docs/coverage-decisions.md || exit 1
    run_step grep -q 'cargo-llvm-cov' docs/coverage-decisions.md || exit 1
    run_step grep -q 'At least 85% of instrumented source functions' docs/coverage-decisions.md || exit 1
    run_step grep -q 'excluded from the 85% product target' docs/coverage-decisions.md || exit 1
    run_step grep -q 'Linux x86_64' docs/coverage-decisions.md || exit 1
    run_step python3 ./.devin/coverage-baseline.py --measure --write-docs || exit 1
    run_step python3 ./.devin/coverage-baseline.py --check || exit 1
    run_step grep -q 'None; every required COV00 measurement completed' docs/coverage-baseline.md || exit 1
    run_step grep -q 'snm-app-ui generated Slint expansion' docs/coverage-baseline.md || exit 1
fi

if [ "$ID" = "COV01" ]; then
    # COV01 implementation agents are forbidden from running the instrumented
    # measurement themselves. Refresh only the two small support-crate reports
    # here after the agent exits, then let the row gate record exact numbers in
    # docs/coverage-decisions.md and enforce the 85% function-coverage target.
    command -v cargo-llvm-cov >/dev/null 2>&1 || { echo "cargo-llvm-cov is required for COV01"; exit 1; }
    run_step cargo llvm-cov --version || exit 1
    run_step python3 -m py_compile ./.devin/coverage-baseline.py ./.devin/check-cov01-coverage.py || exit 1
    run_step python3 ./.devin/coverage-baseline.py --measure-only snm-core snm-ipc || exit 1
    run_step python3 ./.devin/check-cov01-coverage.py || exit 1
fi

if [ "$ID" = "COV02" ]; then
    # COV02 implementation agents are forbidden from running the instrumented
    # measurement themselves. Refresh only the two small support-crate reports
    # here after the agent exits, then let the row gate record exact numbers in
    # docs/coverage-decisions.md and enforce the 85% function-coverage target.
    command -v cargo-llvm-cov >/dev/null 2>&1 || { echo "cargo-llvm-cov is required for COV02"; exit 1; }
    run_step cargo llvm-cov --version || exit 1
    run_step python3 -m py_compile ./.devin/coverage-baseline.py ./.devin/check-cov02-coverage.py || exit 1
    run_step python3 ./.devin/coverage-baseline.py --measure-only snm-dns snm-fw || exit 1
    run_step python3 ./.devin/check-cov02-coverage.py || exit 1
fi

if [ "$ID" = "COV03" ]; then
    # COV03 implementation agents are forbidden from running the instrumented
    # measurement themselves. Refresh only the daemon report here after the
    # agent exits, then let the row gate record exact numbers in
    # docs/coverage-decisions.md and enforce the 85% function-coverage target.
    command -v cargo-llvm-cov >/dev/null 2>&1 || { echo "cargo-llvm-cov is required for COV03"; exit 1; }
    run_step cargo llvm-cov --version || exit 1
    run_step python3 -m py_compile ./.devin/coverage-baseline.py ./.devin/check-cov03-coverage.py || exit 1
    run_step python3 ./.devin/coverage-baseline.py --measure-only snm-daemon || exit 1
    run_step python3 ./.devin/check-cov03-coverage.py || exit 1
fi

if [ "$ID" = "COV04" ]; then
    # COV04 implementation agents are forbidden from running the instrumented
    # measurement themselves. Refresh only the Slint-independent app-library
    # report here after the agent exits, then let the row gate record exact
    # numbers in docs/coverage-decisions.md and enforce the 85% target.
    command -v cargo-llvm-cov >/dev/null 2>&1 || { echo "cargo-llvm-cov is required for COV04"; exit 1; }
    run_step cargo llvm-cov --version || exit 1
    run_step python3 -m py_compile ./.devin/coverage-baseline.py ./.devin/check-cov04-coverage.py || exit 1
    run_step python3 ./.devin/coverage-baseline.py --measure-only snm-app-lib || exit 1
    run_step python3 ./.devin/check-cov04-coverage.py || exit 1
fi

if [ "$ID" = "COV05" ]; then
    # COV05 implementation agents are forbidden from compiling or measuring the
    # heavyweight Slint app target themselves. Refresh only the binary-module
    # report here after the agent exits, then let the row gate record exact
    # numbers in docs/coverage-decisions.md and enforce the 85% target.
    command -v cargo-llvm-cov >/dev/null 2>&1 || { echo "cargo-llvm-cov is required for COV05"; exit 1; }
    run_step cargo llvm-cov --version || exit 1
    run_step python3 -m py_compile ./.devin/coverage-baseline.py ./.devin/check-cov05-coverage.py || exit 1
    run_step python3 ./.devin/coverage-baseline.py --measure-only snm-app-binary || exit 1
    run_step python3 ./.devin/check-cov05-coverage.py || exit 1
fi

if [ "$ID" = "COV06" ]; then
    # COV06 chooses dependency-free lightweight feature files. The ordinary
    # workspace test run above already includes the mappings; these focused
    # commands make the row evidence explicit and fail drift between feature
    # text and registered Rust scenarios.
    run_step test -f tests/support/gherkin.rs || exit 1
    for feature in \
        firewall_prompts.feature \
        scorecard_review_decisions.feature \
        assistant_review_cards.feature \
        catalog_lookup.feature \
        settings_persistence.feature \
        adblock_decisions.feature \
        connection_details.feature; do
        run_step test -f "tests/features/$feature" || exit 1
    done
    run_step test -f tests/crates/snm-daemon/cov06_firewall_prompt_behaviour.rs || exit 1
    run_step test -f tests/crates/snm-app/cov06_behaviour.rs || exit 1
    run_step test -f tests/crates/snm-dns/cov06_adblock_behaviour.rs || exit 1
    run_step grep -q 'lightweight `.feature` files mapped to hand-written Rust integration tests' docs/coverage-decisions.md || exit 1
    if grep -n 'cucumber' Cargo.toml Cargo.lock crates/*/Cargo.toml >/dev/null 2>&1; then
        echo "COV06 dependency gate failed: cucumber must not become a crate dependency"
        exit 1
    fi
    run_step cargo test -p snm-dns --test cov06_adblock_behaviour -- --test-threads=1 || exit 1
    run_step cargo test -p snm-daemon --test cov06_firewall_prompt_behaviour -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --test cov06_behaviour -- --test-threads=1 || exit 1
fi

if [ "$ID" = "COV07" ]; then
    # COV07 is the final coverage gate. Implementation agents do not run any
    # instrumented measurement themselves; this block executes the complete
    # seven-scope measurement only after the agent exits. The row is normally
    # automation/documentation-only, so the ordinary change-dependent workspace
    # test/release steps above may be skipped, but the coverage measurement
    # itself runs the instrumented test selections for every measured scope.
    command -v cargo-llvm-cov >/dev/null 2>&1 || { echo "cargo-llvm-cov is required for COV07"; exit 1; }
    run_step cargo llvm-cov --version || exit 1
    run_step python3 -m py_compile ./.devin/coverage-baseline.py ./.devin/coverage-final.py || exit 1
    run_step python3 ./.devin/coverage-final.py --self-test || exit 1
    run_step test -x ./.devin/check-coverage.sh || exit 1
    run_step grep -q 'check-coverage.sh' ./.devin/quality-gate.sh || exit 1
    run_step grep -q 'coverage-final-report' ./.devin/README.md || exit 1
    run_step grep -q 'COV07 final-gate workflow' docs/coverage-decisions.md || exit 1
    run_step grep -q 'check-coverage.sh' AGENTS.md || exit 1
    run_step grep -q 'check-coverage.sh' HANDOVER.md || exit 1
    run_step ./.devin/check-coverage.sh || exit 1
    run_step python3 ./.devin/coverage-final.py --check || exit 1
    run_step test -f .devin/COVERAGE.md || exit 1
    run_step grep -q 'result: PASS' .devin/COVERAGE.md || exit 1
    run_step test -f docs/coverage-final-report.md || exit 1
    run_step grep -qF 'Gate status: **PASS**' docs/coverage-final-report.md || exit 1
    run_step grep -q 'Total scenarios:' docs/coverage-final-report.md || exit 1
    run_step grep -q 'No additional manual production-function exclusion' docs/coverage-final-report.md || exit 1
    run_step grep -q 'Remaining uncovered code' docs/coverage-final-report.md || exit 1
    run_step grep -q 'seven sequential instrumented compile/test measurements' docs/coverage-final-report.md || exit 1
fi

if [ "$ID" = "COV08" ]; then
    # COV08 implementation agents are forbidden from running the instrumented
    # measurement themselves. Refresh only the three small-crate reports here
    # after the agent exits, then let the row gate record exact numbers in
    # docs/coverage-decisions.md and enforce the 90% function-coverage target.
    # The TORG static gate is lightweight and proves the new tests remain in
    # the permanent external test layout rather than reappearing in sources.
    command -v cargo-llvm-cov >/dev/null 2>&1 || { echo "cargo-llvm-cov is required for COV08"; exit 1; }
    run_step cargo llvm-cov --version || exit 1
    run_step python3 -m py_compile ./.devin/coverage-baseline.py ./.devin/check-cov08-coverage.py ./.devin/check-torg06-test-organization.py || exit 1
    run_step python3 ./.devin/check-torg06-test-organization.py --static || exit 1
    run_step python3 ./.devin/coverage-baseline.py --measure-only snm-ipc snm-dns snm-fw || exit 1
    run_step python3 ./.devin/check-cov08-coverage.py || exit 1
fi

if [ "$ID" = "COV09" ]; then
    # COV09 implementation agents are forbidden from running the instrumented
    # measurement themselves. Refresh only the daemon report here after the
    # agent exits, then let the row gate record exact numbers in
    # docs/coverage-decisions.md and enforce the 90% function-coverage target.
    command -v cargo-llvm-cov >/dev/null 2>&1 || { echo "cargo-llvm-cov is required for COV09"; exit 1; }
    run_step cargo llvm-cov --version || exit 1
    run_step python3 -m py_compile ./.devin/coverage-baseline.py ./.devin/check-cov09-coverage.py ./.devin/check-torg06-test-organization.py || exit 1
    run_step python3 ./.devin/check-torg06-test-organization.py --static || exit 1
    run_step python3 ./.devin/coverage-baseline.py --measure-only snm-daemon || exit 1
    run_step python3 ./.devin/check-cov09-coverage.py || exit 1
fi

if [ "$ID" = "COV10" ]; then
    # COV10 implementation agents are forbidden from compiling or measuring the
    # app library themselves. Refresh only that report here after the agent exits,
    # then let the row gate record exact numbers in docs/coverage-decisions.md and
    # enforce the 90% function-coverage target.
    command -v cargo-llvm-cov >/dev/null 2>&1 || { echo "cargo-llvm-cov is required for COV10"; exit 1; }
    run_step cargo llvm-cov --version || exit 1
    run_step python3 -m py_compile ./.devin/coverage-baseline.py ./.devin/check-cov10-coverage.py ./.devin/check-torg06-test-organization.py || exit 1
    run_step python3 ./.devin/check-torg06-test-organization.py --static || exit 1
    run_step python3 ./.devin/coverage-baseline.py --measure-only snm-app-lib || exit 1
    run_step python3 ./.devin/check-cov10-coverage.py || exit 1
fi

if [ "$ID" = "COV11" ]; then
    # COV11 implementation agents are forbidden from compiling or measuring the
    # app binary themselves. Refresh only that report here after the agent exits,
    # then let the row gate record exact numbers in docs/coverage-decisions.md and
    # enforce the 90% function-coverage target.
    command -v cargo-llvm-cov >/dev/null 2>&1 || { echo "cargo-llvm-cov is required for COV11"; exit 1; }
    run_step cargo llvm-cov --version || exit 1
    run_step python3 -m py_compile ./.devin/coverage-baseline.py ./.devin/check-cov11-coverage.py ./.devin/check-torg06-test-organization.py || exit 1
    run_step python3 ./.devin/check-torg06-test-organization.py --static || exit 1
    run_step python3 ./.devin/coverage-baseline.py --measure-only snm-app-binary || exit 1
    run_step python3 ./.devin/check-cov11-coverage.py || exit 1
fi

if [ "$ID" = "COV12" ]; then
    # COV12 raises the canonical final gate rather than adding product tests.
    # Implementation agents still do not run instrumented measurements; this
    # external block first validates the threshold/self-test/wiring and then
    # performs the complete seven-scope measurement in the fresh capped scope.
    command -v cargo-llvm-cov >/dev/null 2>&1 || { echo "cargo-llvm-cov is required for COV12"; exit 1; }
    run_step cargo llvm-cov --version || exit 1
    run_step python3 -m py_compile ./.devin/coverage-baseline.py ./.devin/coverage-final.py || exit 1
    run_step python3 ./.devin/coverage-final.py --self-test || exit 1
    run_step python3 ./.devin/check-torg06-test-organization.py --static || exit 1
    run_step test -x ./.devin/check-coverage.sh || exit 1
    run_step grep -q '^THRESHOLD_PERCENT = 90$' ./.devin/coverage-final.py || exit 1
    run_step grep -q 'SERIES90_BASELINE' ./.devin/coverage-final.py || exit 1
    run_step grep -q 'exact 90% coverage must pass' ./.devin/coverage-final.py || exit 1
    run_step grep -q '89% coverage must fail' ./.devin/coverage-final.py || exit 1
    run_step grep -q 'enforcing the 90% function gate' ./.devin/check-coverage.sh || exit 1
    run_step grep -q 'fails below 90% function coverage' AGENTS.md || exit 1
    run_step grep -q 'Current coverage-gate threshold' docs/coverage-decisions.md || exit 1
    run_step grep -q 'COV12 90% final-gate implementation record' docs/coverage-decisions.md || exit 1
    run_step grep -q 'current coverage gate threshold is 90%' HANDOVER.md || exit 1
    run_step ./.devin/check-coverage.sh || exit 1
    run_step python3 ./.devin/coverage-final.py --check || exit 1
    run_step test -f .devin/COVERAGE.md || exit 1
    run_step grep -q 'result: PASS' .devin/COVERAGE.md || exit 1
    run_step test -f docs/coverage-final-report.md || exit 1
    run_step grep -qF 'Gate status: **PASS**' docs/coverage-final-report.md || exit 1
    run_step grep -qF 'Required threshold: at least 90%' docs/coverage-final-report.md || exit 1
    run_step grep -q '90% series before' docs/coverage-final-report.md || exit 1
    run_step grep -q 'COV12 after' docs/coverage-final-report.md || exit 1
    run_step grep -q 'Total scenarios:' docs/coverage-final-report.md || exit 1
    run_step grep -q 'No additional manual production-function exclusion' docs/coverage-final-report.md || exit 1
    run_step grep -q 'Remaining uncovered code' docs/coverage-final-report.md || exit 1
    run_step grep -q 'seven sequential instrumented compile/test measurements' docs/coverage-final-report.md || exit 1
fi

if [ "$ID" = "TORG01" ]; then
    # TORG01 is the test-organization pilot. The ordinary workspace test and
    # release validation above intentionally remains in force because Cargo and
    # Rust source layout changed. These row-specific checks prove the mechanical
    # snm-ipc migration, preserve focused target evidence, and measure the
    # coverage attribution impact only after the implementation agent has exited.
    run_step python3 -m py_compile ./.devin/check-torg01-test-reorg.py || exit 1
    run_step python3 ./.devin/check-torg01-test-reorg.py --static || exit 1
    run_step cargo test -p snm-ipc --lib -- --test-threads=1 || exit 1
    run_step cargo test -p snm-ipc --test transport -- --test-threads=1 || exit 1
    command -v cargo-llvm-cov >/dev/null 2>&1 || { echo "cargo-llvm-cov is required for TORG01 coverage compatibility measurement"; exit 1; }
    run_step cargo llvm-cov --version || exit 1
    run_step python3 -m py_compile ./.devin/coverage-baseline.py || exit 1
    run_step python3 ./.devin/coverage-baseline.py --measure-only snm-ipc || exit 1
    run_step python3 ./.devin/check-torg01-test-reorg.py --coverage || exit 1
fi

if [ "$ID" = "TORG02" ]; then
    # TORG02 applies the pilot layout to the small enforcement-support crates.
    # The ordinary workspace validation above remains in force; these checks
    # then prove the exact mechanical layout/inventory and run each migrated
    # crate's complete unit plus integration test selection serially.
    run_step python3 -m py_compile ./.devin/check-torg01-test-reorg.py ./.devin/check-torg02-test-reorg.py || exit 1
    run_step python3 ./.devin/check-torg01-test-reorg.py --static || exit 1
    run_step python3 ./.devin/check-torg02-test-reorg.py --static || exit 1
    run_step cargo test -p snm-ipc --tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-core --tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-dns --tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-fw --tests -- --test-threads=1 || exit 1
fi

if [ "$ID" = "TORG03" ]; then
    # TORG03 applies the same mechanical-layout rules to the privileged daemon.
    # The ordinary workspace validation above remains in force; these checks pin
    # the exact daemon inventory/layout, then execute the default-feature daemon
    # tests, feature-off binary tests, and feature-off-only ipc case serially.
    run_step python3 -m py_compile ./.devin/check-torg01-test-reorg.py ./.devin/check-torg02-test-reorg.py ./.devin/check-torg03-test-reorg.py || exit 1
    run_step python3 ./.devin/check-torg01-test-reorg.py --static || exit 1
    run_step python3 ./.devin/check-torg02-test-reorg.py --static || exit 1
    run_step python3 ./.devin/check-torg03-test-reorg.py --static || exit 1
    run_step cargo test -p snm-daemon --tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-daemon --no-default-features --bin spacenetmond -- --test-threads=1 || exit 1
    run_step cargo test -p snm-daemon --no-default-features --test ipc tls_feature_off_status_is_explicit_and_enablement_is_rejected -- --exact --test-threads=1 || exit 1
fi

if [ "$ID" = "TORG04" ]; then
    # TORG04 applies the same mechanical-layout rules to the Slint-independent
    # snm-app library target. The ordinary workspace validation above remains
    # in force; these checks pin all prior migrations plus the exact app
    # inventory/layout, execute the library tests in the architecture-required
    # feature-off configuration, and exercise the two isolated namespace
    # harnesses whose integration-target paths moved.
    run_step python3 -m py_compile ./.devin/check-torg01-test-reorg.py ./.devin/check-torg02-test-reorg.py ./.devin/check-torg03-test-reorg.py ./.devin/check-torg04-test-reorg.py || exit 1
    run_step python3 ./.devin/check-torg01-test-reorg.py --static || exit 1
    run_step python3 ./.devin/check-torg02-test-reorg.py --static || exit 1
    run_step python3 ./.devin/check-torg03-test-reorg.py --static || exit 1
    run_step python3 ./.devin/check-torg04-test-reorg.py --static || exit 1
    run_step cargo test -p snm-app --lib --no-default-features -- --test-threads=1 || exit 1
    run_step ./.devin/test-capture-netns.sh || exit 1
    run_step ./.devin/test-lan-discovery-netns.sh || exit 1
fi

if [ "$ID" = "TORG05" ]; then
    # TORG05 completes the snm-app migration for the heavyweight private
    # binary-module tree and the catalog utility binary. The ordinary workspace
    # validation above remains in force; these checks pin every migration row
    # and then execute the two affected binary-target test selections serially.
    # catalog-builder uses the feature-off selection because the utility does
    # not require the generated Slint UI crate.
    run_step python3 -m py_compile ./.devin/check-torg01-test-reorg.py ./.devin/check-torg02-test-reorg.py ./.devin/check-torg03-test-reorg.py ./.devin/check-torg04-test-reorg.py ./.devin/check-torg05-test-reorg.py ./.devin/coverage-final.py || exit 1
    run_step python3 ./.devin/coverage-final.py --self-test || exit 1
    run_step python3 ./.devin/check-torg01-test-reorg.py --static || exit 1
    run_step python3 ./.devin/check-torg02-test-reorg.py --static || exit 1
    run_step python3 ./.devin/check-torg03-test-reorg.py --static || exit 1
    run_step python3 ./.devin/check-torg04-test-reorg.py --static || exit 1
    run_step python3 ./.devin/check-torg05-test-reorg.py --static || exit 1
    run_step cargo test -p snm-app --bin spacenetmon -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --bin catalog-builder -- --test-threads=1 || exit 1
fi

if [ "$ID" = "TORG06" ]; then
    # TORG06 is the final test-organization enforcement row. The ordinary
    # change-dependent release/test steps above are normally skipped because
    # this row changes automation/documentation only, so the complete workspace
    # test run and release build are intentionally unconditional here. The
    # workspace test output is captured separately and compared with the exact
    # pre-series aggregate rather than merely requiring exit status zero.
    run_step python3 -m py_compile ./.devin/check-torg01-test-reorg.py ./.devin/check-torg02-test-reorg.py ./.devin/check-torg03-test-reorg.py ./.devin/check-torg04-test-reorg.py ./.devin/check-torg05-test-reorg.py ./.devin/check-torg06-test-organization.py ./.devin/coverage-final.py || exit 1
    run_step python3 ./.devin/coverage-final.py --self-test || exit 1
    run_step python3 ./.devin/check-torg06-test-organization.py --self-test || exit 1
    run_step python3 ./.devin/check-torg01-test-reorg.py --static || exit 1
    run_step python3 ./.devin/check-torg02-test-reorg.py --static || exit 1
    run_step python3 ./.devin/check-torg03-test-reorg.py --static || exit 1
    run_step python3 ./.devin/check-torg04-test-reorg.py --static || exit 1
    run_step python3 ./.devin/check-torg05-test-reorg.py --static || exit 1
    run_step python3 ./.devin/check-torg06-test-organization.py --static || exit 1
    run_step bash -o pipefail -c 'cargo test --workspace --no-fail-fast 2>&1 | tee .devin/verification/TORG06-workspace-test.log' || exit 1
    run_step python3 ./.devin/check-torg06-test-organization.py --workspace-test-log .devin/verification/TORG06-workspace-test.log || exit 1
    run_step cargo build --release || exit 1

    # The canonical component gate already ends with the complete seven-scope
    # instrumented coverage measurement, so this single invocation satisfies
    # both the quality-gate requirement and the coverage rerun without running
    # the heavyweight measurement twice. The post-checks make the PASS report
    # and post-TORG wording explicit in this row's log.
    run_step ./.devin/quality-gate.sh || exit 1
    run_step python3 ./.devin/coverage-final.py --check || exit 1
    run_step test -f .devin/COVERAGE.md || exit 1
    run_step grep -q 'result: PASS' .devin/COVERAGE.md || exit 1
    run_step test -f docs/coverage-final-report.md || exit 1
    run_step grep -qF 'Gate status: **PASS**' docs/coverage-final-report.md || exit 1
    run_step grep -q 'tests/crates/snm-daemon/cov06_firewall_prompt_behaviour.rs' docs/coverage-final-report.md || exit 1
    run_step grep -q 'test functions live outside measured production source files' docs/coverage-final-report.md || exit 1
fi

if [ "$ID" = "HF101" ]; then
    run_step ./.devin/check-hf101-hotfix.sh || exit 1
fi

if [ "$ID" = "AI14" ]; then
    run_step python3 docs/archive/model-evaluation/run_evaluation.py --self-test || exit 1
    run_step python3 docs/archive/model-evaluation/check_evaluation.py || exit 1
fi

if [ "$ID" = "PF08" ]; then
    run_step ./.devin/measure-pf08-idle-cpu-profile.sh 30 "$ROOT/.devin/PF08-IDLE-CPU-PROFILE.md" "$ROOT/.devin/verification/pf08-profile" || exit 1
    run_step test -s "$ROOT/.devin/PF08-IDLE-CPU-PROFILE.md" || exit 1
    run_step grep -q '## Visible-window thread attribution' "$ROOT/.devin/PF08-IDLE-CPU-PROFILE.md" || exit 1
    run_step grep -q '## Hidden-window thread attribution' "$ROOT/.devin/PF08-IDLE-CPU-PROFILE.md" || exit 1
    run_step grep -q '## Collector phase attribution' "$ROOT/.devin/PF08-IDLE-CPU-PROFILE.md" || exit 1
    run_step grep -q '## Baseline claims validation' "$ROOT/.devin/PF08-IDLE-CPU-PROFILE.md" || exit 1
    run_step grep -q 'PF09 — collector refresh and polling slowdown' "$ROOT/.devin/PF08-IDLE-CPU-PROFILE.md" || exit 1
fi

if [ "$ID" = "PF09" ]; then
    run_step env SNM_IDLE_PROFILE_MODE=PF09 ./.devin/measure-pf08-idle-cpu-profile.sh 30 "$ROOT/.devin/PF09-IDLE-CPU-PROFILE.md" "$ROOT/.devin/verification/pf09-profile" || exit 1
    run_step test -s "$ROOT/.devin/PF09-IDLE-CPU-PROFILE.md" || exit 1
    run_step grep -q '## Visible-window thread attribution' "$ROOT/.devin/PF09-IDLE-CPU-PROFILE.md" || exit 1
    run_step grep -q '## Hidden-window thread attribution' "$ROOT/.devin/PF09-IDLE-CPU-PROFILE.md" || exit 1
    run_step grep -q '## Collector phase attribution' "$ROOT/.devin/PF09-IDLE-CPU-PROFILE.md" || exit 1
    run_step grep -q '## PF09 implementation measurement notes' "$ROOT/.devin/PF09-IDLE-CPU-PROFILE.md" || exit 1
    run_step python3 ./.devin/compare-pf09-performance.py "$ROOT/.devin/PF08-IDLE-CPU-PROFILE.md" "$ROOT/.devin/PF09-IDLE-CPU-PROFILE.md" "$ROOT/.devin/PF09-PERFORMANCE-COMPARISON.md" || exit 1
    run_step test -s "$ROOT/.devin/PF09-PERFORMANCE-COMPARISON.md" || exit 1
fi

if [ "$ID" = "PF10" ]; then
    run_step bash -n ./.devin/measure-pf10-memory.sh || exit 1
    run_step python3 -m py_compile ./.devin/analyze-pf10-memory.py || exit 1
    run_step test -s "$ROOT/.devin/verification/pf10-geo-input/dbip-country-lite.mmdb" || exit 1
    run_step test -s "$ROOT/.devin/verification/pf10-geo-input/dbip-asn-lite.mmdb" || exit 1
    run_step ./.devin/measure-pf10-memory.sh "$ROOT/target/release/spacenetmon" "$ROOT/.devin/verification/pf10-memory" "$ROOT/.devin/verification/pf10-geo-input" || exit 1
    run_step python3 ./.devin/analyze-pf10-memory.py "$ROOT/.devin/verification/pf10-memory" "$ROOT/.devin/PF10-MEMORY-PROFILE.md" || exit 1
    run_step test -s "$ROOT/.devin/PF10-MEMORY-PROFILE.md" || exit 1
    run_step grep -q '## External after-implementation measurement' "$ROOT/.devin/PF10-MEMORY-PROFILE.md" || exit 1
    run_step grep -q 'PASS: automatic final memory met the post-profile 110 MiB RSS / 60 MiB anonymous target' "$ROOT/.devin/PF10-MEMORY-PROFILE.md" || exit 1
    run_step ./.devin/gui-scorecard-network-scale.sh "$ROOT/.devin/verification/pf10-scale" || exit 1
fi

if [ "$ID" = "PF11" ]; then
    run_step bash -n ./.devin/measure-pf11-optimization.sh || exit 1
    run_step python3 -m py_compile ./.devin/analyze-pf11-optimization.py ./.devin/apply-pf11-selection.py ./.devin/check-pf11-final-size.py || exit 1
    run_step ./.devin/measure-pf11-optimization.sh "$ROOT/.devin/verification/pf11-optimization" || exit 1
    run_step python3 ./.devin/analyze-pf11-optimization.py "$ROOT/.devin/verification/pf11-optimization" "$ROOT/.devin/PF11-OPTIMIZATION-PROFILE.md" || exit 1
    run_step test -s "$ROOT/.devin/PF11-OPTIMIZATION-PROFILE.md" || exit 1
    run_step grep -q 'Cargo package-level overrides cannot target capture, collector, scorecard, or layout modules' "$ROOT/.devin/PF11-OPTIMIZATION-PROFILE.md" || exit 1
    run_step grep -q 'Harness completeness: PASS' "$ROOT/.devin/PF11-OPTIMIZATION-PROFILE.md" || exit 1
    run_step grep -q 'Selected result:' "$ROOT/.devin/PF11-OPTIMIZATION-PROFILE.md" || exit 1
    run_step python3 ./.devin/apply-pf11-selection.py "$ROOT/.devin/verification/pf11-optimization/selection.json" "$ROOT/Cargo.toml" "$ROOT/.devin/verification/pf11-optimization/apply-status.txt" || exit 1
    pf11_selected=$(awk -F= '$1=="selected" {print $2}' "$ROOT/.devin/verification/pf11-optimization/apply-status.txt")
    pf11_changed=$(awk -F= '$1=="changed" {print $2}' "$ROOT/.devin/verification/pf11-optimization/apply-status.txt")
    echo "PF11 analyzer selection: $pf11_selected (manifest changed: $pf11_changed)"
    if [ "$pf11_selected" != "none" ]; then
        run_step grep -q '^\[profile\.release\.package\.snm-core\]$' "$ROOT/Cargo.toml" || exit 1
        run_step grep -Eq '^\[profile\.release\.package\.snm-(dns|fw|daemon)\]$' "$ROOT/Cargo.toml" || exit 1
    fi
    if [ "$pf11_selected" != "none" ] || [ "$pf11_changed" = "1" ]; then
        run_step cargo build --release || exit 1
    fi
    if [ "$pf11_selected" != "none" ]; then
        run_step python3 ./.devin/check-pf11-final-size.py "$ROOT/.devin/verification/pf11-optimization" "$ROOT" || exit 1
    fi
fi

if [ "$ID" = "PF12" ]; then
    run_step python3 -m py_compile ./.devin/gui-scorecard-network-scale.py ./.devin/analyze-pf12-scorecard-scale.py || exit 1
    run_step cargo test -p snm-app --lib scorecard::publication::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::ui_glue::tests::ranged_rows_are_exact_contiguous_slices_of_the_unchanged_capped_order -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::ui_glue::tests::planned_publication_chunks_concatenate_to_the_complete_capped_order -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::ui_glue::tests::warmup_control_never_displaces_a_real_scoring_request -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::ui_glue::tests::warmup_is_read_only_bounded_and_does_not_permit_hidden_scoring -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib icons::tests::desktop_alias_lookup_preserves_scan_order_over_alias_order -- --test-threads=1 || exit 1
    run_step ./.devin/gui-scorecard-network-scale.sh "$ROOT/.devin/verification/pf12-scale" || exit 1
    pf12_baseline=NONE
    if [ -f "$ROOT/.devin/verification/pf10-scale/scale-measurements.json" ]; then
        pf12_baseline="$ROOT/.devin/verification/pf10-scale"
    fi
    run_step python3 ./.devin/analyze-pf12-scorecard-scale.py "$ROOT/.devin/verification/pf12-scale" "$pf12_baseline" "$ROOT/.devin/PF12-SCORECARD-COLD-OPEN.md" || exit 1
    run_step test -s "$ROOT/.devin/PF12-SCORECARD-COLD-OPEN.md" || exit 1
    run_step grep -q 'Result: \*\*PASS\*\*' "$ROOT/.devin/PF12-SCORECARD-COLD-OPEN.md" || exit 1
    run_step ./.devin/gui-smoke-scorecard.sh "$ROOT/.devin/verification/pf12-gui-smoke" || exit 1
fi

if [ "$ID" = "PF13" ]; then
    run_step bash -n ./.devin/measure-pf13-sqlite.sh || exit 1
    run_step python3 -m py_compile ./.devin/analyze-pf13-sqlite.py || exit 1
    run_step cargo fmt --manifest-path .devin/pf13-sqlite-bench/Cargo.toml --check || exit 1
    run_step grep -q 'cache_size", -512' crates/snm-app/src/db.rs || exit 1
    run_step grep -q 'PRAGMA optimize=0x10002' crates/snm-app/src/db.rs || exit 1
    run_step grep -q 'PRAGMA optimize")' crates/snm-app/src/db.rs || exit 1
    run_step cargo test -p snm-app --lib db::tests::sqlite_optimize_entry_points_execute_and_preserve_existing_rows -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib db::tests::clear_history_refreshes_sqlite_statistics_for_erased_tables -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib db::tests::clear_history_without_statistics_does_not_create_statistics_tables -- --test-threads=1 || exit 1
    run_step grep -q 'analyze_tables_after_clear' crates/snm-app/src/scorecard/store.rs || exit 1
    run_step grep -q 'analyze_tables_after_clear' crates/snm-app/src/assistant/store.rs || exit 1
    run_step grep -q 'analyze_tables_after_clear' crates/snm-app/src/assistant/baseline.rs || exit 1
    run_step ./.devin/measure-pf13-sqlite.sh "$ROOT/.devin/verification/pf13-sqlite-probe" || exit 1
    run_step python3 ./.devin/analyze-pf13-sqlite.py "$ROOT/.devin/verification/pf13-sqlite-probe" "$ROOT/.devin/PF13-SQLITE-CACHE.md" || exit 1
    run_step test -s "$ROOT/.devin/PF13-SQLITE-CACHE.md" || exit 1
    run_step grep -q 'Result: \*\*PASS\*\*' "$ROOT/.devin/PF13-SQLITE-CACHE.md" || exit 1
    run_step grep -q 'Keep `PRAGMA cache_size = -512`' "$ROOT/.devin/PF13-SQLITE-CACHE.md" || exit 1
    run_step grep -q 'PRAGMA optimize=0x10002' "$ROOT/.devin/PF13-SQLITE-CACHE.md" || exit 1
fi

if [ "$ID" = "PF14" ]; then
    run_step bash -n ./.devin/measure-pf14-build.sh || exit 1
    run_step python3 -m py_compile ./.devin/analyze-pf14-build.py ./.devin/check-pf14-split.py || exit 1
    run_step python3 ./.devin/check-pf14-split.py || exit 1
    run_step grep -q '^mod details_panel;' crates/snm-app/src/main.rs || exit 1
    run_step grep -q 'path = "../snm-app-ui"' crates/snm-app/Cargo.toml || exit 1
    run_step ./.devin/measure-pf14-build.sh "$ROOT/.devin/verification/pf14-build" || exit 1
    run_step python3 ./.devin/analyze-pf14-build.py "$ROOT/.devin/verification/pf14-build" "$ROOT/.devin/PF14-BUILD-ARCHITECTURE.md" || exit 1
    run_step test -s "$ROOT/.devin/PF14-BUILD-ARCHITECTURE.md" || exit 1
    run_step grep -q 'Result: \*\*PASS\*\*' "$ROOT/.devin/PF14-BUILD-ARCHITECTURE.md" || exit 1
    run_step grep -q 'cargo nextest, faster linker, and sccache evaluation' "$ROOT/.devin/PF14-BUILD-ARCHITECTURE.md" || exit 1
    run_step grep -q 'Remaining build bottlenecks and caveats' "$ROOT/.devin/PF14-BUILD-ARCHITECTURE.md" || exit 1
    run_step ./.devin/check-static.sh || exit 1
    run_step ./.devin/gui-smoke-scorecard.sh "$ROOT/.devin/verification/pf14-gui-scorecard" || exit 1
    run_step ./.devin/gui-smoke-network-graph.sh "$ROOT/.devin/verification/pf14-gui-network" || exit 1
    run_step ./.devin/gui-smoke-assistant.sh "$ROOT/.devin/verification/pf14-gui-assistant" || exit 1
fi

if [ "$ID" = "PF15" ]; then
    run_step python3 -m py_compile ./.devin/check-pf15-macos-energy.py || exit 1
    run_step python3 ./.devin/check-pf15-macos-energy.py || exit 1
    run_step cargo fmt --manifest-path .devin/pf15-qos-probe/Cargo.toml --check || exit 1
    run_step cargo check --manifest-path .devin/pf15-qos-probe/Cargo.toml || exit 1
    run_step cargo check --manifest-path .devin/pf15-qos-probe/Cargo.toml --tests || exit 1
    run_step cargo test --manifest-path .devin/pf15-qos-probe/Cargo.toml --lib -- --test-threads=1 || exit 1
    run_step cargo check --manifest-path .devin/pf15-qos-probe/Cargo.toml --target x86_64-apple-darwin || exit 1

    MACOS_CC=${SNM_MACOS_CC:-}
    if [ -z "$MACOS_CC" ]; then
        for candidate in x86_64-apple-darwin-cc x86_64-apple-darwin-clang; do
            if command -v "$candidate" >/dev/null 2>&1; then
                MACOS_CC=$(command -v "$candidate")
                break
            fi
        done
    fi
    if rustup target list --installed 2>/dev/null | grep -qx 'x86_64-apple-darwin'; then
        if [ -n "$MACOS_CC" ] && [ -x "$MACOS_CC" ]; then
            run_step env "CC_x86_64_apple_darwin=$MACOS_CC" cargo check -p snm-app --target x86_64-apple-darwin || exit 1
        else
            echo "PF15 explicit compile-evidence skip: x86_64-apple-darwin Rust target is installed, but no usable Darwin cross C compiler/SDK driver was found (SNM_MACOS_CC, x86_64-apple-darwin-cc, or x86_64-apple-darwin-clang); full snm-app macOS checking requires the Darwin C toolchain. The real control.rs macOS QoS branch was still cross-typechecked through the pure-Rust pf15-qos-probe."
        fi
    else
        echo "PF15 explicit compile-evidence skip: x86_64-apple-darwin Rust target is not installed"
    fi
fi

if [ "$ID" = "DT02" ]; then
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt || exit 1
    run_step ./.devin/check-static.sh || exit 1
    run_step ./.devin/check-security.sh || exit 1
fi

if [ "$ID" = "DT03" ]; then
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt || exit 1
    run_step ./.devin/check-dt03-assistant-cleanup.sh || exit 1
    run_step ./.devin/gui-smoke-assistant.sh "$ROOT/.devin/verification/dt03-gui" || exit 1
fi

if [ "$ID" = "DT04" ]; then
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt || exit 1
fi

if [ "$ID" = "DT05" ]; then
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt || exit 1
    echo
    echo "==> DT05 embedded glossary matches the owner-approved table bytes"
    approved_hash=$(sha256sum crates/snm-app/src/assistant/glossary.json | awk '{print $1}')
    echo "embedded glossary.json sha256: $approved_hash"
    if [ "$approved_hash" != "9741b3963fffe0161eed35914c294fb4d7f6df78925ca7188724fe0862a23f10" ]; then
        echo "<== FAIL: embedded glossary is not the owner-approved table"
        exit 1
    fi
    echo "<== PASS: DT05 embedded glossary matches the owner-approved table bytes"
    run_step cargo test -p snm-app --lib assistant::glossary::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::playbooks::tests::all_embedded_cards_render_stable_golden_output -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::playbooks::tests::all_embedded_cards_render_parseable_styled_text_with_plain_visible_bytes -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::case_view_styled_fields_preserve_plain_bytes_and_link_approved_terms -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::review_panel_source_keeps_required_boundaries_visible -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-assistant.sh "$ROOT/.devin/verification/dt05-gui" || exit 1
fi

if [ "$ID" = "DT06" ]; then
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt || exit 1
fi

if [ "$ID" = "DT07" ]; then
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt || exit 1
    run_step cargo test -p snm-app --lib assistant::suggest::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::mute::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::rendered_case_carries_click_only_suggestions_prior_decision_and_safety_state -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::app_mute_filters_same_app_across_destinations_and_correlated_rule_facts -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::persisted_app_mute_suppresses_related_rule_findings_in_review -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::store::tests::restore_dismissed_findings_removes_dismissals_and_app_mutes_only -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::cleanup::tests::first_start_cleanup_removes_only_cache_rows_and_exact_model_directory -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-assistant.sh "$ROOT/.devin/verification/dt07-gui" || exit 1
fi

if [ "$ID" = "CAT01" ]; then
    run_step cargo run -p snm-app --bin catalog-builder || exit 1
    run_step python3 ./.devin/check-cat01-relations.py || exit 1
    run_step ./.devin/check-catalog-final.sh || exit 1
    run_step cargo test -p snm-app --bin catalog-builder -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib catalog::tests -- --test-threads=1 || exit 1
fi

if [ "$ID" = "CAT02" ]; then
    run_step python3 ./.devin/check-cat02-linked-suppression.py || exit 1
    run_step cargo test -p snm-app --lib assistant::catalog::tests::linked_service_domains -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::facts::tests::scorecard_items_expose_typed_factor_and_decision_facts -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::linked_service_domain_suffixes_change_scorecard_review_signature -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib catalog::tests::linked_service_domains_returns_valid_cloud_target_suffixes -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib catalog::tests::linked_service_domains_is_empty_without_valid_link -- --test-threads=1 || exit 1
fi

if [ "$ID" = "CAT03" ]; then
    run_step python3 ./.devin/check-cat03-expected-domains.py || exit 1
    run_step cargo run -p snm-app --bin catalog-builder || exit 1
    run_step ./.devin/check-catalog-final.sh || exit 1
    run_step cargo test -p snm-app --bin catalog-builder -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib catalog::tests -- --test-threads=1 || exit 1
fi

if [ "$ID" = "CAT04" ]; then
    run_step python3 ./.devin/check-cat04-location-hints.py || exit 1
    semantic_dir=$(mktemp -d "${TMPDIR:-/tmp}/snm-cat04-semantic.XXXXXX") || exit 1
    run_step python3 ./.devin/catalog-semantic-hash.py snapshot "$semantic_dir" || exit 1
    run_step cargo run -p snm-app --bin catalog-builder || exit 1
    run_step python3 ./.devin/catalog-semantic-hash.py compare "$semantic_dir" || exit 1
    rm -f "$semantic_dir/semantic-snapshot.json"
    rmdir "$semantic_dir" 2>/dev/null || true
    run_step ./.devin/check-catalog-final.sh || exit 1
    run_step cargo test -p snm-app --bin catalog-builder -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib catalog::tests -- --test-threads=1 || exit 1
fi

if [ "$ID" = "CAT05" ]; then
    run_step python3 ./.devin/check-cat05-profile-facts.py || exit 1
    semantic_dir=$(mktemp -d "${TMPDIR:-/tmp}/snm-cat05-semantic.XXXXXX") || exit 1
    run_step python3 ./.devin/catalog-semantic-hash.py snapshot "$semantic_dir" || exit 1
    run_step cargo run -p snm-app --bin catalog-builder || exit 1
    run_step python3 ./.devin/catalog-semantic-hash.py compare "$semantic_dir" || exit 1
    rm -f "$semantic_dir/semantic-snapshot.json"
    rmdir "$semantic_dir" 2>/dev/null || true
    run_step ./.devin/check-catalog-final.sh || exit 1
    run_step cargo test -p snm-app --bin catalog-builder -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib catalog::tests -- --test-threads=1 || exit 1
fi

if [ "$ID" = "CAT06" ]; then
    # The pre-test refresh above makes the artifact post-CAT06. Snapshot it,
    # rebuild once more, and compare to prove deterministic semantic regeneration.
    semantic_dir=$(mktemp -d "${TMPDIR:-/tmp}/snm-cat06-semantic.XXXXXX") || exit 1
    run_step python3 ./.devin/catalog-semantic-hash.py snapshot "$semantic_dir" || exit 1
    run_step cargo run -p snm-app --bin catalog-builder || exit 1
    run_step python3 ./.devin/catalog-semantic-hash.py compare "$semantic_dir" || exit 1
    rm -f "$semantic_dir/semantic-snapshot.json"
    rmdir "$semantic_dir" 2>/dev/null || true
    run_step python3 ./.devin/check-cat06-identifiers.py || exit 1
    run_step ./.devin/check-catalog-final.sh || exit 1
    run_step cargo test -p snm-app --bin catalog-builder -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib catalog::tests -- --test-threads=1 || exit 1
fi

if [ "$ID" = "CAT07" ]; then
    # The pre-test refresh above makes the artifact post-CAT07. Snapshot it,
    # rebuild once more, and compare to prove deterministic semantic regeneration.
    semantic_dir=$(mktemp -d "${TMPDIR:-/tmp}/snm-cat07-semantic.XXXXXX") || exit 1
    run_step python3 ./.devin/catalog-semantic-hash.py snapshot "$semantic_dir" || exit 1
    run_step cargo run -p snm-app --bin catalog-builder || exit 1
    run_step python3 ./.devin/catalog-semantic-hash.py compare "$semantic_dir" || exit 1
    rm -f "$semantic_dir/semantic-snapshot.json"
    rmdir "$semantic_dir" 2>/dev/null || true
    run_step python3 ./.devin/check-cat07-new-entries.py || exit 1
    run_step ./.devin/check-catalog-final.sh || exit 1
    run_step cargo test -p snm-app --bin catalog-builder -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib catalog::tests -- --test-threads=1 || exit 1
fi

if [ "$ID" = "DT08" ]; then
    echo
    echo "==> DT08 inspect catalog schema before rebuild"
    if ! before_schema=$(python3 - <<'PYINNER'
import sqlite3
from pathlib import Path
path = Path('crates/snm-app/assets/catalog.sqlite')
if not path.is_file():
    raise SystemExit('catalog.sqlite is missing before the DT08 rebuild')
conn = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
metadata = dict(conn.execute('SELECT key,value FROM meta'))
conn.close()
schema = metadata.get('schema_version')
if schema not in {'2', '3'}:
    raise SystemExit(f'unexpected pre-DT08 catalog schema {schema!r}')
print(schema)
PYINNER
    ); then
        echo "<== FAIL: DT08 inspect catalog schema before rebuild"
        exit 1
    fi
    echo "DT08 catalog schema before rebuild: $before_schema"
    echo "<== PASS: DT08 inspect catalog schema before rebuild"

    run_step cargo run -p snm-app --bin catalog-builder || exit 1

    echo
    echo "==> DT08 inspect schema 3 additive output"
    if ! after_report=$(python3 - <<'PYINNER'
import sqlite3
from pathlib import Path
expected_tables = {
    'entry_expected_domains': ['entry_id', 'domain_suffix', 'purpose', 'source_type', 'source_ref'],
    'entry_location_hints': ['entry_id', 'os', 'install_folder', 'source_type', 'source_ref'],
    'entry_profile': ['entry_id', 'if_blocked', 'if_blocked_source_type', 'if_blocked_source_ref', 'background_class', 'background_class_source_type', 'background_class_source_ref', 'dual_use', 'dual_use_source_type', 'dual_use_source_ref'],
}
failures = []
reports = []
for name in ('catalog.sqlite', 'catalog-ccbysa.sqlite'):
    path = Path('crates/snm-app/assets') / name
    if not path.is_file():
        failures.append(f'{name} missing after rebuild')
        continue
    conn = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
    metadata = dict(conn.execute('SELECT key,value FROM meta'))
    if metadata.get('schema_version') != '3':
        failures.append(f'{name} schema_version={metadata.get("schema_version")!r}, expected 3')
    for table, expected_columns in expected_tables.items():
        columns = [row[1] for row in conn.execute(f'PRAGMA table_info({table})')]
        if columns != expected_columns:
            failures.append(f'{name} {table} columns={columns!r}')
        try:
            count = conn.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]
        except sqlite3.Error:
            count = -1
        if count != 0:
            failures.append(f'{name} {table} has {count} rows; DT08 ships schema support only')
    reports.append(f'{name}:schema={metadata.get("schema_version")}')
    conn.close()
if failures:
    for failure in failures:
        print(failure)
    raise SystemExit(1)
print('; '.join(reports))
PYINNER
    ); then
        echo "<== FAIL: DT08 inspect schema 3 additive output"
        exit 1
    fi
    echo "$after_report"
    echo "DT08 catalog schema version before/after: before=$before_schema after=3"
    echo "<== PASS: DT08 inspect schema 3 additive output"

    run_step ./.devin/check-catalog-final.sh || exit 1
    run_step cargo test -p snm-app --bin catalog-builder -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib catalog::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::factors::tests::local_application_metadata_has_no_scorecard_decision_input -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::factors::tests::catalog_additive_facts_have_no_scorecard_decision_input -- --test-threads=1 || exit 1
fi

if [ "$ID" = "DT09" ]; then
    run_step cargo run -p snm-app --bin catalog-builder || exit 1
    run_step ./.devin/check-catalog-final.sh || exit 1
    run_step ./.devin/check-dt09-catalog-batch1.sh || exit 1
    run_step cargo test -p snm-app --bin catalog-builder -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib catalog::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::factors::tests::local_application_metadata_has_no_scorecard_decision_input -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::factors::tests::catalog_additive_facts_have_no_scorecard_decision_input -- --test-threads=1 || exit 1
fi

if [ "$ID" = "DT10" ]; then
    run_step cargo run -p snm-app --bin catalog-builder || exit 1
    run_step ./.devin/check-catalog-final.sh || exit 1
    run_step ./.devin/check-dt10-catalog-batch2.sh || exit 1
    run_step cargo test -p snm-app --bin catalog-builder -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib catalog::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::factors::tests::local_application_metadata_has_no_scorecard_decision_input -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::factors::tests::catalog_additive_facts_have_no_scorecard_decision_input -- --test-threads=1 || exit 1
fi

if [ "$ID" = "DT11" ]; then
    run_step cargo run -p snm-app --bin catalog-builder || exit 1
    run_step ./.devin/check-catalog-final.sh || exit 1
    run_step ./.devin/check-dt11-port-metadata.sh || exit 1
    run_step cargo test -p snm-app --bin catalog-builder -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib catalog::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::evidence::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::factors::tests::local_application_metadata_has_no_scorecard_decision_input -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::factors::tests::catalog_additive_facts_have_no_scorecard_decision_input -- --test-threads=1 || exit 1
fi

if [ "$ID" = "DT12" ]; then
    run_step ./.devin/check-dt12-assistant-baseline.sh || exit 1
    run_step cargo test -p snm-app --lib assistant::baseline::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::store::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::settings::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib db::tests::schema_migrates_legacy_database_with_assistant_tables -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::settings_category_seven_is_assistant_without_moving_existing_indexes -- --test-threads=1 || exit 1
fi

if [ "$ID" = "DT15" ]; then
    run_step ./.devin/check-assistant-closeout.sh || exit 1
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt || exit 1

    echo
    echo "==> DT15 owner-approved catalog input keeps its approved bytes"
    approved_hash=$(sha256sum .devin/task-inputs/assistant/dt14-review/batch-01-catalog-approved.json | awk '{print $1}')
    echo "batch-01-catalog-approved.json sha256: $approved_hash"
    if [ "$approved_hash" != "e6d61777829eb09f381efab5cf2545fe237dcc61f89e9c40fbd62ae45ee2a194" ]; then
        echo "<== FAIL: DT15 owner-approved catalog input hash mismatch"
        exit 1
    fi
    echo "<== PASS: DT15 owner-approved catalog input keeps its approved bytes"

    run_step cargo test -p snm-app --lib assistant::catalog::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib catalog_install::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib catalog::tests::strict_exe_file_name_match_excludes_alias_bundle_wrong_entry_and_platform -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::host_match::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::playbooks::tests::catalog_cards_preserve_owner_approved_prose_bytes -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::playbooks::tests::original_embedded_cards_keep_byte_locked_stable_golden_output -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::playbooks::tests::catalog_cards_render_stable_output_in_separate_golden_file -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::facts::tests::scorecard_items_expose_typed_factor_and_decision_facts -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::catalog_informational_cards_obey_sensitivity_and_group_before_persistence -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::ui_glue::tests::same_computer_detection_is_ip_based_and_does_not_treat_lan_as_localhost -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::ui_glue::tests::outbound_initiation_evidence_is_positive_only_and_does_not_cross_row_lifetime -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::ui_glue::tests::outbound_initiation_evidence_is_bounded_fail_closed -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::expected_domain_suffix_matching_is_exact_dot_bounded_and_case_normalized -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::settings::tests -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-assistant.sh "$ROOT/.devin/verification/dt15-gui" || exit 1
fi

if [ "$ID" = "DT16" ]; then
    run_step ./.devin/check-dt16-baseline-purpose.sh || exit 1
    run_step ./.devin/check-assistant-closeout.sh || exit 1
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt || exit 1

    echo
    echo "==> DT16 owner-approved baseline/purpose input keeps its approved bytes"
    approved_hash=$(sha256sum .devin/task-inputs/assistant/dt14-review/batch-02-baseline-purpose-approved.json | awk '{print $1}')
    echo "batch-02-baseline-purpose-approved.json sha256: $approved_hash"
    if [ "$approved_hash" != "9b78f2e1cb4ea5a16743955a8e5b65e7d476cabd653e7d8b4e87165114d37b12" ]; then
        echo "<== FAIL: DT16 owner-approved baseline/purpose input hash mismatch"
        exit 1
    fi
    echo "<== PASS: DT16 owner-approved baseline/purpose input keeps its approved bytes"

    run_step cargo test -p snm-app --lib assistant::baseline_purpose::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::baseline::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::facts::tests::scorecard_items_expose_baseline_and_domain_purpose_post_scoring_facts -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::facts::tests::empty_input_marks_every_fact_source_unavailable -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::playbooks::tests::baseline_purpose_cards_preserve_owner_approved_prose_bytes -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::playbooks::tests::baseline_purpose_cards_render_stable_output_in_separate_golden_file -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::playbooks::tests::original_embedded_cards_keep_byte_locked_stable_golden_output -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::purpose_informational_cards_obey_sensitivity_and_group_before_persistence -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::baseline_file_change_card_uses_persisted_ready_baseline_and_group_before_persistence -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::catalog::tests::additive_catalog_facts_have_not_entered_item_context_or_preference_features -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::factors::tests::catalog_additive_facts_have_no_scorecard_decision_input -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::host_match::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::settings::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::store::tests::assistant_schema_tables_and_columns_are_created_additively -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib db::tests::legacy_baseline_schema_gains_file_change_columns_additively -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-assistant.sh "$ROOT/.devin/verification/dt16-gui" || exit 1
fi

if [ "$ID" = "DT18" ]; then
    run_step ./.devin/check-dt18-assistant-settings.sh || exit 1
    run_step cargo test -p snm-app --lib assistant::settings::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::thresholds::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::rules_policy::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::store::tests -- --test-threads=1 || exit 1
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step ./.devin/gui-smoke-assistant.sh "$ROOT/.devin/verification/dt18-gui" || exit 1
fi

if [ "$ID" = "DT19" ]; then
    run_step ./.devin/check-assistant-closeout.sh || exit 1
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt || exit 1
    run_step python3 .devin/generate-assistant-coverage.py --check || exit 1
    run_step cargo test -p snm-app --lib assistant::status_history::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::facts::tests::status_history_facts_use_owner_visible_keys_and_bounded_lists -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::rules_policy::tests::r07_firewall_off_positive_boundary_missing_startup_and_sensitivity -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::rules_policy::tests::r08_daemon_unreachable_positive_boundary_missing_startup_and_sensitivity -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::rules_policy::tests::r09_rule_expiry_positive_boundary_missing_and_sensitivity_window -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::d02_list_update_failures_positive_boundary_reasons_missing_and_sensitivity -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::store::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::baseline::tests::clear_learned_data_removes_baseline_tables_and_store_a -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::dt19_status_history_evaluators_emit_and_respect_group_settings_in_review -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::r09_dismissal_for_exact_expiry_set_is_honoured -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::dt19_evaluator_dismissals_are_honoured_without_inventing_app_mutes -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-assistant.sh "$ROOT/.devin/verification/dt19-gui" || exit 1
    run_step ./.devin/gui-assistant-budget.sh "$ROOT/.devin/verification/dt19-budget" || exit 1
    run_step python3 .devin/check-dt19-budget.py "$ROOT/.devin/verification/dt19-budget/assistant-budget.json" || exit 1
fi

if [ "$ID" = "DT20" ]; then
    run_step ./.devin/check-assistant-closeout.sh || exit 1
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt || exit 1
    run_step python3 .devin/generate-assistant-coverage.py --check || exit 1
    run_step cargo test -p snm-app --lib assistant::network_history::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::facts::tests::network_history_facts_expose_exact_app_port_and_store_age_evidence -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::t05_first_network_use_fires_at_boundaries_and_respects_missing_facts -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::t05_catalog_identified_recent_install_suppresses_and_sensitivity_scales_store_age -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::t06_first_recorded_port_use_fires_at_app_history_boundary_and_respects_missing_facts -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::t06_reused_port_after_thirty_day_gap_fires_without_count_proxy -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::t06_user_allow_rule_suppresses_exact_port_and_sensitivity_scales_app_history -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::t06_reuse_gap_scales_with_sensitivity -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::t06_does_not_fire_when_firewall_rule_facts_are_unavailable -- --test-threads=1 || exit 1
    run_step cargo test --release -p snm-app --lib --no-default-features assistant::network_history::tests::dt20_release_hot_path_budget_repeated_connections -- --ignored --exact --nocapture --test-threads=1 || exit 1
    run_step grep -q 'DT20_HOT_PATH existing_avg_ns=' "$LOG" || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::dt20_upgrade_empty_store_one_thousand_apps_do_not_fire_before_store_min_age -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::store::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::baseline::tests::clear_learned_data_removes_baseline_tables_and_store_a -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::dt20_t05_review_render_dismissal_mute_and_group_are_honoured -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::dt20_t06_review_render_dismissal_mute_and_group_are_honoured -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-assistant.sh "$ROOT/.devin/verification/dt20-gui" || exit 1
    run_step ./.devin/gui-assistant-budget.sh "$ROOT/.devin/verification/dt20-budget" || exit 1
    run_step python3 .devin/check-dt20-budget.py "$ROOT/.devin/verification/dt20-budget/assistant-budget.json" || exit 1
fi


if [ "$ID" = "DT21" ]; then
    run_step ./.devin/check-assistant-closeout.sh || exit 1
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt || exit 1
    run_step python3 .devin/generate-assistant-coverage.py --check || exit 1
    run_step cargo test -p snm-app --lib assistant::rolling_windows::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::network_history::tests::dt21_repeated_rolling_observation_is_allocation_free_after_bounded_insert -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::facts::tests::rolling_window_facts_include_window_coverage_and_bounded_rows -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::t07_many_destinations_fires_at_boundary_with_window_facts -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::t07_many_destinations_does_not_fire_below_boundary_or_without_full_coverage -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::t07_missing_rolling_source_or_active_overflow_does_not_fire -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::t07_sensitivity_scales_only_the_destination_count_threshold -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::t07_exact_catalog_application_kinds_are_suppressed -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::t07_uncatalogued_or_non_excluded_catalog_apps_still_fire -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::deferred_inventory_contains_exactly_the_fact_blocked_cards -- --test-threads=1 || exit 1
    run_step cargo test --release -p snm-app --lib --no-default-features assistant::network_history::tests::dt21_release_hot_path_budget_rolling_windows -- --ignored --exact --nocapture --test-threads=1 || exit 1
    run_step grep -q 'DT21_HOT_PATH existing_avg_ns=' "$LOG" || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::dt21_t07_review_render_dismissal_mute_and_group_are_honoured -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-assistant.sh "$ROOT/.devin/verification/dt21-gui" || exit 1
    run_step ./.devin/gui-assistant-budget.sh "$ROOT/.devin/verification/dt21-budget" || exit 1
    run_step python3 .devin/check-dt21-budget.py "$ROOT/.devin/verification/dt21-budget/assistant-budget.json" || exit 1
fi


if [ "$ID" = "DT22" ]; then
    run_step ./.devin/check-assistant-closeout.sh || exit 1
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt || exit 1
    run_step python3 .devin/generate-assistant-coverage.py --check || exit 1
    run_step cargo test -p snm-app --lib assistant::daily_counters::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib security::tests::compiled_matcher_preserves_original_row_priority_across_kinds -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::facts::tests::daily_counter_facts_use_scoped_exact_values_and_store_age_evidence -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::d03_exact_daily_count_sensitivity_missing_history_and_allowlist -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::t02_requires_exact_list_name_and_seven_day_history -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::t01_and_t10_use_direction_specific_exact_daily_counters -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::t01_unscoped_exact_firewall_allow_suppresses_but_scoped_rules_do_not -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::deferred_inventory_contains_exactly_the_fact_blocked_cards -- --test-threads=1 || exit 1
    run_step cargo test --release -p snm-app --lib --no-default-features assistant::daily_counters::tests::dt22_release_hot_path_budget_repeated_queries -- --ignored --exact --nocapture --test-threads=1 || exit 1
    run_step grep -q 'DT22_HOT_PATH existing_avg_ns=' "$LOG" || exit 1
    run_step cargo test -p snm-app --lib assistant::store::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::baseline::tests::clear_learned_data_removes_baseline_tables_and_store_a -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::dt22_review_render_dismissal_mute_and_groups_are_honoured -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-assistant.sh "$ROOT/.devin/verification/dt22-gui" || exit 1
    run_step ./.devin/gui-assistant-budget.sh "$ROOT/.devin/verification/dt22-budget" || exit 1
    run_step python3 .devin/check-dt22-budget.py "$ROOT/.devin/verification/dt22-budget/assistant-budget.json" || exit 1
fi

if [ "$ID" = "DT23" ]; then
    run_step ./.devin/check-assistant-closeout.sh || exit 1
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt || exit 1
    run_step python3 .devin/generate-assistant-coverage.py --check || exit 1
    run_step cargo test -p snm-app --lib assistant::program_files::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::facts::tests::scorecard_items_expose_typed_factor_and_decision_facts -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::rules_policy::tests::r14_missing_program_positive_negative_missing_fact_and_sensitivity_matrix -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::rules_policy::tests::deferred_inventory_contains_exactly_the_fact_blocked_rule_cards -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::t09_plaintext_positive_exact_negatives_updater_local_and_missing_catalog -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::t12_score_worse_positive_band_direction_age_boundary_and_sensitivity -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::t12_looks_fine_after_history_entry_suppresses_item_and_scoped_marks -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::deferred_inventory_contains_exactly_the_fact_blocked_cards -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::store::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::store::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::dt23_t09_review_render_dismissal_mute_and_group_are_honoured -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::dt23_r14_review_render_dismissal_mute_and_group_are_honoured -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::dt23_t12_review_render_dismissal_mute_and_group_are_honoured -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-assistant.sh "$ROOT/.devin/verification/dt23-gui" || exit 1
    run_step ./.devin/gui-assistant-budget.sh "$ROOT/.devin/verification/dt23-budget" || exit 1
    run_step python3 .devin/check-dt23-budget.py "$ROOT/.devin/verification/dt23-budget/assistant-budget.json" || exit 1
fi

if [ "$ID" = "DT24" ]; then
    run_step ./.devin/check-assistant-closeout.sh || exit 1
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt || exit 1
    run_step python3 .devin/generate-assistant-coverage.py --check || exit 1
    run_step cargo test -p snm-app --lib assistant::playbooks::tests::retired_duplicate_cards_remain_embedded_but_are_not_evaluatable -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::batch2_scorecard_factor_cards_positive_negative_and_exact_facts -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::expected_destination_suppresses_t16_t17_t18_for_exact_subdomain_and_case_variants -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::deferred_inventory_contains_exactly_the_fact_blocked_cards -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::rules_policy::tests::deferred_inventory_contains_exactly_the_fact_blocked_rule_cards -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-assistant.sh "$ROOT/.devin/verification/dt24-gui" || exit 1
    run_step ./.devin/gui-assistant-budget.sh "$ROOT/.devin/verification/dt24-budget" || exit 1
    run_step python3 .devin/check-dt24-budget.py "$ROOT/.devin/verification/dt24-budget/assistant-budget.json" || exit 1
fi


if [ "$ID" = "DT25" ]; then
    run_step python3 -m py_compile ./.devin/check-dt25-batch3.py ./.devin/check-dt25-batch3-budget.py ./.devin/check-assistant-closeout.py ./.devin/check-assistant-final.py ./.devin/generate-assistant-coverage.py || exit 1
    run_step python3 ./.devin/check-dt25-batch3.py || exit 1
    run_step ./.devin/check-assistant-closeout.sh || exit 1
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt crates/snm-app/src/assistant/playbooks/catalog-cards.json crates/snm-app/src/assistant/playbooks/catalog-golden-renders.txt crates/snm-app/src/assistant/playbooks/baseline-purpose-cards.json crates/snm-app/src/assistant/playbooks/baseline-purpose-golden-renders.txt crates/snm-app/src/assistant/playbooks/batch3-cards.json crates/snm-app/src/assistant/playbooks/batch3-golden-renders.txt || exit 1
    run_step python3 .devin/generate-assistant-coverage.py --check || exit 1
    run_step cargo test -p snm-app --lib assistant::playbooks::tests::embedded_playbooks_load_exactly_once -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::playbooks::tests::batch3_cards_render_stable_output_in_separate_golden_file -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::playbooks::tests::lint_accepts_assistant_settings_target_and_rejects_unknown_actions -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::adjust::tests::assistant_settings_actions_plan_focus_without_applying_changes -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::adjust::tests::assistant_settings_click_action_selection_never_stages_unchosen_mute -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::settings::tests::playbook_id_group_mapping_covers_every_group -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::adjust::tests::assistant_settings_rejects_missing_or_invalid_deterministic_prefill -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::suggest::tests::assistant_settings_actions_use_allowed_consequence_because_they_do_not_block -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::batch3_assistant_settings_actions_render_with_deterministic_prefill -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::batch3_app_mute_key_filters_findings_in_review_filter -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::assistant_settings_mute_adjust_requires_pending_confirmation_in_ui_wiring -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-assistant.sh "$ROOT/.devin/verification/dt25-gui" || exit 1
    run_step ./.devin/gui-assistant-budget.sh "$ROOT/.devin/verification/dt25-batch3-budget" || exit 1
    run_step python3 .devin/check-dt25-batch3-budget.py "$ROOT/.devin/verification/dt25-batch3-budget/assistant-budget.json" || exit 1
fi

if [ "$ID" = "DT26a" ]; then
    run_step ./.devin/check-dt26a-dns-detectors.sh || exit 1
    run_step ./.devin/check-assistant-closeout.sh || exit 1
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt crates/snm-app/src/assistant/playbooks/catalog-cards.json crates/snm-app/src/assistant/playbooks/catalog-golden-renders.txt crates/snm-app/src/assistant/playbooks/baseline-purpose-cards.json crates/snm-app/src/assistant/playbooks/baseline-purpose-golden-renders.txt crates/snm-app/src/assistant/playbooks/batch3-cards.json crates/snm-app/src/assistant/playbooks/batch3-golden-renders.txt || exit 1
    run_step python3 .devin/generate-assistant-coverage.py --check || exit 1
    run_step cargo test -p snm-app --lib assistant::dns_detectors::tests -- --test-threads=1 || exit 1
    run_step ./.devin/gui-assistant-budget.sh "$ROOT/.devin/verification/dt26a-budget" || exit 1
    run_step python3 .devin/check-dt26a-budget.py "$ROOT/.devin/verification/dt26a-budget/assistant-budget.json" || exit 1
fi

if [ "$ID" = "DT26b" ]; then
    run_step python3 -m py_compile ./.devin/check-dt26b-budget.py ./.devin/check-assistant-closeout.py ./.devin/generate-assistant-coverage.py || exit 1
    run_step bash -n ./.devin/check-dt26b-dns-wiring.sh || exit 1
    run_step ./.devin/check-dt26b-dns-wiring.sh || exit 1
    run_step ./.devin/check-assistant-closeout.sh || exit 1
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt crates/snm-app/src/assistant/playbooks/catalog-cards.json crates/snm-app/src/assistant/playbooks/catalog-golden-renders.txt crates/snm-app/src/assistant/playbooks/baseline-purpose-cards.json crates/snm-app/src/assistant/playbooks/baseline-purpose-golden-renders.txt crates/snm-app/src/assistant/playbooks/batch3-cards.json crates/snm-app/src/assistant/playbooks/batch3-golden-renders.txt || exit 1
    run_step python3 .devin/generate-assistant-coverage.py --check || exit 1
    run_step cargo test -p snm-app --lib assistant::dns_detectors::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::facts::tests::adblock_query_events_emit_bounded_attribution_catalog_and_lookalike_facts -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib dt26b -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::playbooks::tests::batch3_cards_render_stable_output_in_separate_golden_file -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::dt26b_y01_review_render_dismissal_mute_and_group_are_honoured -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-assistant.sh "$ROOT/.devin/verification/dt26b-gui" || exit 1
    run_step ./.devin/gui-assistant-budget.sh "$ROOT/.devin/verification/dt26b-budget" || exit 1
    run_step python3 .devin/check-dt26b-budget.py "$ROOT/.devin/verification/dt26b-budget/assistant-budget.json" || exit 1
fi

if [ "$ID" = "DT27a" ]; then
    run_step ./.devin/check-dt27a-network-device-detectors.sh || exit 1
    run_step ./.devin/check-assistant-closeout.sh || exit 1
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt crates/snm-app/src/assistant/playbooks/catalog-cards.json crates/snm-app/src/assistant/playbooks/catalog-golden-renders.txt crates/snm-app/src/assistant/playbooks/baseline-purpose-cards.json crates/snm-app/src/assistant/playbooks/baseline-purpose-golden-renders.txt crates/snm-app/src/assistant/playbooks/batch3-cards.json crates/snm-app/src/assistant/playbooks/batch3-golden-renders.txt || exit 1
    run_step python3 .devin/generate-assistant-coverage.py --check || exit 1
    run_step cargo test -p snm-app --lib assistant::network_device_detectors::tests -- --test-threads=1 || exit 1
    run_step ./.devin/gui-assistant-budget.sh "$ROOT/.devin/verification/dt27a-budget" || exit 1
    run_step python3 .devin/check-dt27a-budget.py "$ROOT/.devin/verification/dt27a-budget/assistant-budget.json" || exit 1
fi

if [ "$ID" = "DT27b" ]; then
    run_step python3 -m py_compile ./.devin/check-dt27b-budget.py ./.devin/check-assistant-closeout.py ./.devin/generate-assistant-coverage.py || exit 1
    run_step bash -n ./.devin/check-dt27b-network-wiring.sh || exit 1
    run_step ./.devin/check-dt27b-network-wiring.sh || exit 1
    run_step ./.devin/check-assistant-closeout.sh || exit 1
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt crates/snm-app/src/assistant/playbooks/catalog-cards.json crates/snm-app/src/assistant/playbooks/catalog-golden-renders.txt crates/snm-app/src/assistant/playbooks/baseline-purpose-cards.json crates/snm-app/src/assistant/playbooks/baseline-purpose-golden-renders.txt crates/snm-app/src/assistant/playbooks/batch3-cards.json crates/snm-app/src/assistant/playbooks/batch3-golden-renders.txt || exit 1
    run_step python3 .devin/generate-assistant-coverage.py --check || exit 1
    run_step cargo test -p snm-app --no-default-features --lib assistant::network_device_detectors::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib assistant::network_history::tests::inventory_transition_capture_uses_stored_baseline_before_current_state_overwrite -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib assistant::network_history::tests::active_connection_accessor_exposes_monitor_observation_not_socket_creation -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib assistant::network_history::tests::new_connection_churn_allocation_shape_stays_bounded -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib assistant::settings::tests::playbook_id_group_mapping_covers_every_group -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib assistant::facts::tests::dt27b_live_dns_cache_and_network_runtime_facts_are_bounded_and_explicit -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib dt27b -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib assistant::playbooks::tests::batch3_cards_render_stable_output_in_separate_golden_file -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib assistant::ui_glue::tests::dt27b_k02_review_render_dismissal_mute_and_group_are_honoured -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-assistant.sh "$ROOT/.devin/verification/dt27b-gui" || exit 1
    run_step ./.devin/gui-assistant-budget.sh "$ROOT/.devin/verification/dt27b-budget" || exit 1
    run_step python3 .devin/check-dt27b-budget.py "$ROOT/.devin/verification/dt27b-budget/assistant-budget.json" || exit 1
fi

if [ "$ID" = "DT28a" ]; then
    run_step ./.devin/check-dt28a-app-health-detectors.sh || exit 1
    run_step ./.devin/check-assistant-closeout.sh || exit 1
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt crates/snm-app/src/assistant/playbooks/catalog-cards.json crates/snm-app/src/assistant/playbooks/catalog-golden-renders.txt crates/snm-app/src/assistant/playbooks/baseline-purpose-cards.json crates/snm-app/src/assistant/playbooks/baseline-purpose-golden-renders.txt crates/snm-app/src/assistant/playbooks/batch3-cards.json crates/snm-app/src/assistant/playbooks/batch3-golden-renders.txt || exit 1
    run_step python3 .devin/generate-assistant-coverage.py --check || exit 1
    run_step cargo test -p snm-app --lib assistant::app_health_detectors::tests -- --test-threads=1 || exit 1
    run_step ./.devin/gui-assistant-budget.sh "$ROOT/.devin/verification/dt28a-budget" || exit 1
    run_step python3 .devin/check-dt28a-budget.py "$ROOT/.devin/verification/dt28a-budget/assistant-budget.json" || exit 1
fi

if [ "$ID" = "DT28b" ]; then
    run_step python3 -m py_compile ./.devin/check-dt28b-budget.py ./.devin/check-assistant-closeout.py ./.devin/generate-assistant-coverage.py || exit 1
    run_step bash -n ./.devin/check-dt28b-app-health-wiring.sh || exit 1
    run_step ./.devin/check-dt28b-app-health-wiring.sh || exit 1
    run_step ./.devin/check-assistant-closeout.sh || exit 1
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt crates/snm-app/src/assistant/playbooks/catalog-cards.json crates/snm-app/src/assistant/playbooks/catalog-golden-renders.txt crates/snm-app/src/assistant/playbooks/baseline-purpose-cards.json crates/snm-app/src/assistant/playbooks/baseline-purpose-golden-renders.txt crates/snm-app/src/assistant/playbooks/batch3-cards.json crates/snm-app/src/assistant/playbooks/batch3-golden-renders.txt || exit 1
    run_step python3 .devin/generate-assistant-coverage.py --check || exit 1
    run_step cargo test -p snm-app --no-default-features --lib assistant::app_health_detectors::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib assistant::app_health::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib catalog::tests::catalog_build_date_parser_accepts_date_and_rfc3339_shapes -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib assistant::settings::tests::emission_filtering_hides_disabled_groups_and_low_sensitivity_informationals -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib dt28b -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib assistant::playbooks::tests::batch3_cards_render_stable_output_in_separate_golden_file -- --exact --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-assistant.sh "$ROOT/.devin/verification/dt28b-gui" || exit 1
    run_step ./.devin/gui-assistant-budget.sh "$ROOT/.devin/verification/dt28b-budget" || exit 1
    run_step python3 .devin/check-dt28b-budget.py "$ROOT/.devin/verification/dt28b-budget/assistant-budget.json" || exit 1
fi

if [ "$ID" = "DT29" ]; then
    run_step ./.devin/check-dt29-protection-checklist.sh || exit 1
    run_step ./.devin/check-assistant-closeout.sh || exit 1
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt crates/snm-app/src/assistant/playbooks/catalog-cards.json crates/snm-app/src/assistant/playbooks/catalog-golden-renders.txt crates/snm-app/src/assistant/playbooks/baseline-purpose-cards.json crates/snm-app/src/assistant/playbooks/baseline-purpose-golden-renders.txt crates/snm-app/src/assistant/playbooks/batch3-cards.json crates/snm-app/src/assistant/playbooks/batch3-golden-renders.txt || exit 1
    run_step python3 .devin/generate-assistant-coverage.py --check || exit 1
    run_step cargo test -p snm-app --lib assistant::protection_checklist::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --bin spacenetmon tests::dt29_protection_checklist_golden_slint_property_values -- --exact --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-assistant.sh "$ROOT/.devin/verification/dt29-gui" || exit 1
    run_step ./.devin/gui-assistant-budget.sh "$ROOT/.devin/verification/dt29-budget" || exit 1
    run_step python3 .devin/check-dt29-budget.py "$ROOT/.devin/verification/dt29-budget/assistant-budget.json" || exit 1
fi

if [ "$ID" = "MAC00" ]; then
    run_step python3 -m py_compile ./.devin/check-mac00-ci.py || exit 1
    run_step python3 ./.devin/check-mac00-ci.py || exit 1
    run_step git diff --check || exit 1
fi

if [ "$ID" = "MAC01" ]; then
    run_step python3 -m py_compile ./.devin/check-mac01-install-path.py || exit 1
    run_step python3 ./.devin/check-mac01-install-path.py || exit 1
    run_step cargo test -p snm-core tests::install_path_insecure_status_fields_are_additive_and_serde_defaulted -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-daemon service::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib service_install::tests::keyed_service_strings_are_unique_nonempty_and_cover_uninstall_copy -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-app --bin spacenetmon firewall_ui::tests::install_path_insecurity_uses_exact_keyed_warning_in_existing_diagnostic_area -- --exact --test-threads=1 || exit 1
    run_step git diff --check || exit 1
fi

if [ "$ID" = "MAC02" ]; then
    run_step python3 -m py_compile ./.devin/check-mac02-capture-token.py || exit 1
    run_step python3 ./.devin/check-mac02-capture-token.py || exit 1
    run_step cargo test -p snm-app --no-default-features --lib capture::tests:: -- --test-threads=1 || exit 1
    run_step git diff --check || exit 1
fi

if [ "$ID" = "MAC03" ]; then
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step python3 .devin/generate-assistant-coverage.py --check || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/catalog-cards.json crates/snm-app/src/assistant/playbooks/baseline-purpose-cards.json crates/snm-app/src/assistant/playbooks/batch3-cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt crates/snm-app/src/assistant/playbooks/catalog-golden-renders.txt crates/snm-app/src/assistant/playbooks/baseline-purpose-golden-renders.txt crates/snm-app/src/assistant/playbooks/batch3-golden-renders.txt || exit 1
    run_step cargo test -p snm-app --no-default-features --lib service_install::tests::keyed_service_strings_are_unique_nonempty_and_cover_uninstall_copy -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib assistant::playbooks::tests::committed_macos_note_lists_match_owner_review_decision -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib assistant::playbooks::tests::macos_note_list_validation_reports_all_owner_invariants -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib assistant::playbooks::tests::macos_rendering_adds_the_exact_note_only_to_flagged_cards -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib assistant::playbooks::tests::macos_program_rule_adjustments_render_as_destination_or_empty_prefill -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib assistant::playbooks::tests::flagged_cards_render_macos_output_in_separate_golden_file -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib assistant::playbooks::tests::linux_and_windows_golden_rendering_is_byte_identical -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib assistant::ui_glue::tests::macos_rendered_case_shows_note_and_destination_scoped_adjustment -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib assistant::suggest::tests::destination_scoped_block_rule_label_does_not_claim_application_scope -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib assistant::adjust::tests::empty_firewall_rule_prefill_is_detected_without_note_prefill -- --exact --test-threads=1 || exit 1
    run_step git diff --check || exit 1
fi

if [ "$ID" = "MAC03b" ]; then
    run_step python3 -m py_compile ./.devin/check-mac03b-firewall-editor.py || exit 1
    run_step python3 ./.devin/check-mac03b-firewall-editor.py || exit 1
    run_step cargo test -p snm-app --no-default-features --lib service_install::tests::keyed_service_strings_are_unique_nonempty_and_cover_uninstall_copy -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib firewall_editor::tests::macos_firewall_rule_editor_state_disables_exact_owner_approved_controls -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib firewall_editor::tests::linux_and_windows_firewall_rule_editor_state_stays_enabled_without_reasons -- --exact --test-threads=1 || exit 1
    run_step git diff --check || exit 1
fi

if [ "$ID" = "MAC04" ]; then
    run_step python3 -m py_compile ./.devin/check-mac04-gate.py || exit 1
    run_step python3 ./.devin/check-mac04-gate.py || exit 1
    run_step cargo test -p snm-core tests::pf_enforcement_status_is_additive_serde_defaulted_and_versioned -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-fw pf_enforcement_state_ -- --test-threads=1 || exit 1
    run_step cargo test -p snm-fw pf_anchor_repair_rate_limit_ -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib service_install::tests::keyed_service_strings_are_unique_nonempty_and_cover_uninstall_copy -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-app --no-default-features --lib service_install::tests::enforcement_text_maps_every_state_to_exact_owner_approved_strings -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-app --bin spacenetmon firewall_ui::tests::pf_enforcement_states_use_exact_keyed_text_in_existing_diagnostic_area -- --exact --test-threads=1 || exit 1
    # This is the owner-required check-cpu regression evidence for the release
    # GUI. It cannot isolate macOS daemon pfctl cost on this Linux host; the
    # static gate/manual kit separately verify that no new thread or timer exists.
    run_step ./.devin/check-cpu.sh || exit 1
    run_step git diff --check || exit 1
fi

if [ "$ID" = "MAC05" ]; then
    run_step python3 -m py_compile ./.devin/check-mac05-qos.py || exit 1
    run_step python3 ./.devin/check-mac05-qos.py || exit 1
    run_step cargo test -p snm-app --no-default-features --lib control::tests -- --test-threads=1 || exit 1
    run_step cargo fmt --manifest-path .devin/pf15-qos-probe/Cargo.toml --check || exit 1
    run_step cargo check --manifest-path .devin/pf15-qos-probe/Cargo.toml || exit 1
    run_step cargo check --manifest-path .devin/pf15-qos-probe/Cargo.toml --tests || exit 1
    run_step cargo test --manifest-path .devin/pf15-qos-probe/Cargo.toml --lib -- --test-threads=1 || exit 1
    run_step cargo check --manifest-path .devin/pf15-qos-probe/Cargo.toml --target x86_64-apple-darwin || exit 1
    echo "MAC05 compile evidence: the pure-Rust probe typechecks the real control.rs macOS QoS branch locally; the existing every-push GitHub Actions macOS job remains the full-application compile/test gate after the finalize push."
    run_step git diff --check || exit 1
fi

if [ "$ID" = "MAC07" ]; then
    run_step python3 -m py_compile ./.devin/check-mac07-identity-cache.py || exit 1
    run_step python3 ./.devin/check-mac07-identity-cache.py || exit 1
    run_step cargo test -p snm-app --no-default-features --lib macos_identity::tests -- --test-threads=1 || exit 1
    run_step git diff --check || exit 1
fi

if [ "$ID" = "MAC08" ]; then
    run_step python3 -m py_compile ./.devin/check-mac08-signing.py || exit 1
    run_step python3 ./.devin/check-mac08-signing.py || exit 1
    run_step git diff --check || exit 1
fi

if [ "$ID" = "MAC10" ]; then
    run_step python3 -m py_compile ./.devin/check-mac10-metadata.py || exit 1
    run_step python3 ./.devin/check-mac10-metadata.py --self-test || exit 1
    run_step python3 ./.devin/check-mac10-metadata.py || exit 1
    run_step git diff --check || exit 1
fi

if [ "$ID" = "MAC11" ]; then
    run_step python3 -m py_compile ./.devin/check-mac11-capture-buffer.py || exit 1
    run_step python3 ./.devin/check-mac11-capture-buffer.py || exit 1
    run_step python3 ./.devin/check-mac02-capture-token.py || exit 1
    run_step python3 -m py_compile ./.devin/check-mac10-metadata.py || exit 1
    run_step python3 ./.devin/check-mac10-metadata.py --self-test || exit 1
    run_step python3 ./.devin/check-mac10-metadata.py || exit 1
    run_step cargo fmt --manifest-path .devin/mac11-capture-probe/Cargo.toml --check || exit 1
    run_step cargo check --manifest-path .devin/mac11-capture-probe/Cargo.toml || exit 1
    run_step cargo check --manifest-path .devin/mac11-capture-probe/Cargo.toml --tests || exit 1
    run_step cargo clippy --manifest-path .devin/mac11-capture-probe/Cargo.toml --all-targets -- -D warnings || exit 1
    run_step cargo test --manifest-path .devin/mac11-capture-probe/Cargo.toml --lib -- --test-threads=1 || exit 1
    run_step cargo check --manifest-path .devin/mac11-capture-probe/Cargo.toml --target x86_64-apple-darwin || exit 1
    run_step cargo check --manifest-path .devin/mac11-capture-probe/Cargo.toml --target x86_64-apple-darwin --tests || exit 1
    run_step cargo clippy --manifest-path .devin/mac11-capture-probe/Cargo.toml --target x86_64-apple-darwin --all-targets -- -D warnings || exit 1
    echo "MAC11 compile evidence: the pure-Rust probe typechecks the real capture.rs macOS create/activate/buffer branch for x86_64-apple-darwin locally; the existing every-push GitHub Actions macOS job remains the full-application compile/test gate after the finalize push. No real-Mac runtime or drop measurement is claimed."
    run_step cargo test -p snm-app --no-default-features --lib capture::tests:: -- --test-threads=1 || exit 1
    run_step git diff --check || exit 1
fi

if [ "$ID" = "MAC00-fix01" ]; then
    run_step python3 -m py_compile ./.devin/check-mac00-fix01.py || exit 1
    run_step python3 ./.devin/check-mac00-fix01.py || exit 1
    run_step cargo test -p snm-daemon tls_proxy::tests::lan_proxy -- --test-threads=1 || exit 1
    run_step cargo test -p snm-daemon tls_proxy::tests::accepted_lan_client_preparation_is_fail_closed_on_restore_error -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-daemon tls_proxy::tests::restore_accepted_lan_client_blocking_clears_socket_nonblocking_mode -- --exact --test-threads=1 || exit 1
    run_step git diff --check || exit 1
fi

if [ "$ID" = "MAC00-fix02" ]; then
    run_step cargo test -p snm-daemon tls::tests::generated_ca -- --test-threads=1 || exit 1
    run_step cargo test -p snm-daemon tls_proxy::tests::upstream_tls_handshake_and_platform_validation_complete -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-daemon tls_proxy::tests::tls12_upstream_valid_certificate_still_validates -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-daemon tls_proxy::tests::upstream_platform_validation_rejects_wrong_hostname_certificate -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-daemon tls_proxy::tests::upstream_platform_validation_rejects_expired_certificate -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-daemon tls_proxy::tests::tls12_downgrade_does_not_bypass_hostname_validation -- --exact --test-threads=1 || exit 1
    run_step git diff --check || exit 1
fi

if [ "$ID" = "MAC00-fix03" ]; then
    run_step python3 -m py_compile ./.devin/check-mac00-fix03.py || exit 1
    run_step python3 ./.devin/check-mac00-fix03.py || exit 1
    run_step cargo test -p snm-daemon tls_proxy::tests::connect_tunnel_passes_bytes_without_inspection -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-daemon tls_proxy::tests::accepted_proxy_client_preparation_is_fail_closed_on_restore_error -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-daemon tls_proxy::tests::restore_accepted_proxy_client_blocking_clears_socket_nonblocking_mode -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-daemon tls_proxy::tests::proxy_stop_without_client_traffic_is_prompt -- --exact --test-threads=1 || exit 1
    run_step git diff --check || exit 1
fi

if [ "$ID" = "FW08" ]; then
    run_step bash -n ./.devin/gui-smoke-fw08-service-uninstall.sh || exit 1
    run_step cargo test -p snm-app --lib service_install::tests -- --test-threads=1 || exit 1

    if rustup target list --installed 2>/dev/null | grep -qx 'x86_64-pc-windows-gnu'; then
        FW08_MINGW_CC=${SNM_MINGW_CC:-}
        if [ -z "$FW08_MINGW_CC" ]; then
            if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
                FW08_MINGW_CC=$(command -v x86_64-w64-mingw32-gcc)
            elif [ -x /tmp/snm-mingw-root/usr/bin/x86_64-w64-mingw32-gcc-posix ]; then
                FW08_MINGW_CC=/tmp/snm-mingw-root/usr/bin/x86_64-w64-mingw32-gcc-posix
            fi
        fi
        FW08_MINGW_AR=${SNM_MINGW_AR:-}
        if [ -n "$FW08_MINGW_CC" ] && [ -x "$FW08_MINGW_CC" ] && [ -z "$FW08_MINGW_AR" ]; then
            fw08_mingw_dir=$(dirname -- "$FW08_MINGW_CC")
            if [ -x "$fw08_mingw_dir/x86_64-w64-mingw32-ar" ]; then
                FW08_MINGW_AR="$fw08_mingw_dir/x86_64-w64-mingw32-ar"
            elif command -v x86_64-w64-mingw32-ar >/dev/null 2>&1; then
                FW08_MINGW_AR=$(command -v x86_64-w64-mingw32-ar)
            fi
        fi
        if [ -n "$FW08_MINGW_CC" ] && [ -x "$FW08_MINGW_CC" ]; then
            fw08_windows_env=(env "CC_x86_64_pc_windows_gnu=$FW08_MINGW_CC")
            if [ -n "$FW08_MINGW_AR" ] && [ -x "$FW08_MINGW_AR" ]; then
                fw08_windows_env+=("AR_x86_64_pc_windows_gnu=$FW08_MINGW_AR")
            fi
            run_step "${fw08_windows_env[@]}" cargo check -p snm-app --no-default-features --target x86_64-pc-windows-gnu || exit 1
        else
            echo "FW08 explicit compile-evidence skip: x86_64-pc-windows-gnu Rust target is installed, but no usable MinGW C compiler was found"
        fi
    else
        echo "FW08 explicit compile-evidence skip: x86_64-pc-windows-gnu Rust target is not installed"
    fi

    FW08_MACOS_CC=${SNM_MACOS_CC:-}
    if [ -z "$FW08_MACOS_CC" ]; then
        for fw08_candidate in x86_64-apple-darwin-cc x86_64-apple-darwin-clang; do
            if command -v "$fw08_candidate" >/dev/null 2>&1; then
                FW08_MACOS_CC=$(command -v "$fw08_candidate")
                break
            fi
        done
    fi
    if rustup target list --installed 2>/dev/null | grep -qx 'x86_64-apple-darwin'; then
        if [ -n "$FW08_MACOS_CC" ] && [ -x "$FW08_MACOS_CC" ]; then
            run_step env "CC_x86_64_apple_darwin=$FW08_MACOS_CC" cargo check -p snm-app --no-default-features --target x86_64-apple-darwin || exit 1
        else
            echo "FW08 explicit compile-evidence skip: x86_64-apple-darwin Rust target is installed, but no usable Darwin cross C compiler/SDK driver was found"
        fi
    else
        echo "FW08 explicit compile-evidence skip: x86_64-apple-darwin Rust target is not installed"
    fi

    run_step ./.devin/gui-smoke-fw08-service-uninstall.sh "$ROOT/.devin/verification/fw08-gui" || exit 1
    run_step test -s "$ROOT/.devin/verification/fw08-gui/evidence.txt" || exit 1
    run_step grep -q 'confirm outcome:' "$ROOT/.devin/verification/fw08-gui/evidence.txt" || exit 1
fi

if [ "$ID" = "SX01" ]; then
    run_step cargo test -p snm-app --lib scorecard::context_lines::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::ui_glue::tests::details_context -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::host_match::tests -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-scorecard.sh "$ROOT/.devin/verification/sx01-gui" || exit 1
fi

if [ "$ID" = "SX02" ]; then
    run_step cargo test -p snm-app --lib scorecard::history::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::ui_glue::tests::details_history -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --bin spacenetmon score_detail_history_models_cap_at_thirty_and_scale_heights -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-scorecard.sh "$ROOT/.devin/verification/sx02-gui" || exit 1
fi

if [ "$ID" = "SX03" ]; then
    run_step cargo test -p snm-app --lib scorecard::rollup::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::ui_glue::tests::newest_sort_is_newest_first_with_item_key_tiebreak_and_deterministic -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::ui_glue::tests::application_rollup_rows_show_counts_highest_band_new_and_combine_filters -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::ui_glue::tests::application_rollups_handle_one_thousand_scored_rows -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::ui_glue::tests::rows_are_capped_and_report_total -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-scorecard.sh "$ROOT/.devin/verification/sx03-gui" || exit 1
fi

if [ "$ID" = "SX04" ]; then
    run_step cargo test -p snm-app --lib scorecard::store::tests::resolve_feedback -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::store::tests::scoped_ -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::store::tests::clear_learned_and_reset_suggestions_remove_scoped_marks -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::ui_glue::tests::resolved_feedback_maps -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::ui_glue::tests::details_show_scoped_decision_source_and_exact_security_mark_text -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-scorecard.sh "$ROOT/.devin/verification/sx04-gui" || exit 1
fi

if [ "$ID" = "SX05" ]; then
    run_step cargo test -p snm-app --lib scorecard::model::tests::known_counts_produce_the_exact_specified_unusualness -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::model::tests::weighted_components_use_largest_remainder_shares_and_sum_to_100 -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::model::tests::missing_asn_drops_and_renormalises_that_term -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::ui_glue::tests::table_and_details_surface_unusualness_and_evidence -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-scorecard.sh "$ROOT/.devin/verification/sx05-gui" || exit 1
fi

if [ "$ID" = "SX06" ]; then
    run_step cargo test -p snm-app --lib assistant::review::tests::findings_for_item -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::review::tests::item_findings_index -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::completed_review_item_index_counts_case_findings_and_targets_the_presented_case -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::assistant_links::tests -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-scorecard.sh "$ROOT/.devin/verification/sx06-gui" || exit 1
fi

if [ "$ID" = "SX07" ]; then
    run_step cargo test -p snm-app --lib scorecard::export::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::ui_glue::tests::rows_are_capped_and_report_total -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::ui_glue::tests::application_rollup_rows_show_counts_highest_band_new_and_combine_filters -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-scorecard.sh "$ROOT/.devin/verification/sx07-gui" || exit 1
fi

if [ "$ID" = "SX08" ]; then
    run_step cargo test -p snm-app --lib scorecard::context_lines::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::score_changes::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::rollup::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::score::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::ui_glue::tests::capture_traffic_24h -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::ui_glue::tests::details_context -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::ui_glue::tests::app_ -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::ui_glue::tests::rollup_summary -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::model::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::store::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::history::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::export::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::assistant_links::tests -- --test-threads=1 || exit 1
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt crates/snm-app/src/assistant/playbooks/catalog-cards.json crates/snm-app/src/assistant/playbooks/catalog-golden-renders.txt crates/snm-app/src/assistant/playbooks/baseline-purpose-cards.json crates/snm-app/src/assistant/playbooks/baseline-purpose-golden-renders.txt crates/snm-app/src/assistant/playbooks/batch3-cards.json crates/snm-app/src/assistant/playbooks/batch3-golden-renders.txt || exit 1
    run_step python3 .devin/generate-assistant-coverage.py --check || exit 1
    run_step ./.devin/gui-smoke-scorecard.sh "$ROOT/.devin/verification/sx08-gui" || exit 1
    run_step ./.devin/gui-assistant-budget.sh "$ROOT/.devin/verification/sx08-budget" || exit 1
    run_step python3 .devin/check-sx08-budget.py "$ROOT/.devin/verification/sx08-budget/assistant-budget.json" || exit 1
fi

if [ "$ID" = "NGX01" ]; then
    run_step cargo test -p snm-app --lib network::graph_info::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::review::tests::device_findings_index -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::review::tests::prune_removed_cases_from_findings_indexes_removes_item_and_device_badges -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib network::graph::tests::layout_device_signature_tracks_effective_inventory -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-network-graph.sh "$ROOT/.devin/verification/ngx01-gui" || exit 1
fi

if [ "$ID" = "NGX02" ]; then
    run_step cargo test -p snm-app --lib network::graph_filter::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib network::graph::tests::layout_device_signature_tracks_effective_inventory -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-network-graph.sh "$ROOT/.devin/verification/ngx02-gui" || exit 1
fi

if [ "$ID" = "NGX03" ]; then
    run_step cargo test -p snm-app --lib network::device_sections::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib db::tests::grouped_device_activity_filters_addresses_and_cutoff_deterministically -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib network::model::tests::presence_since_tracks_observed_state_transitions -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib userdb::tests::network_devices_round_trip_preserves_user_metadata -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib userdb::tests::network_device_schema_is_migrated_additively -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::review::tests::device_findings_index_fans_out_composite_device_facts_to_both_devices -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-network-graph.sh "$ROOT/.devin/verification/ngx03-gui" || exit 1
fi

if [ "$ID" = "NGX04" ]; then
    run_step cargo test -p snm-app --lib network::graph_expand::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib network::graph::tests::virtual_ -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib network::graph::tests::collapsing_virtual_expansion_restores_exact_physical_layout -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib network::graph::tests::hidden_tab_never_requests_layout -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib network::graph::tests::manual_positions_round_trip_and_win -- --test-threads=1 || exit 1
    run_step ./.devin/gui-smoke-network-graph.sh "$ROOT/.devin/verification/ngx04-gui" || exit 1
fi

if [ "$ID" = "DT13" ]; then
    run_step cargo test -p snm-app --lib assistant::threats_dns_network_tls::tests::expected_ -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::facts::tests::scorecard_items_expose_typed_factor_and_decision_facts -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::factors::tests::catalog_additive_facts_have_no_scorecard_decision_input -- --test-threads=1 || exit 1
fi

if [ "$ID" = "CAT08" ]; then
    run_step cargo test -p snm-app --lib identify::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::factors::tests::catalog_additive_facts_have_no_scorecard_decision_input -- --test-threads=1 || exit 1
fi

if [ "$ID" = "CAT09" ]; then
    # The pre-test refresh above makes the artifact post-CAT09. Snapshot it,
    # rebuild once more, and compare to prove deterministic semantic regeneration.
    semantic_dir=$(mktemp -d "${TMPDIR:-/tmp}/snm-cat09-semantic.XXXXXX") || exit 1
    run_step python3 ./.devin/catalog-semantic-hash.py snapshot "$semantic_dir" || exit 1
    run_step cargo run -p snm-app --bin catalog-builder || exit 1
    run_step python3 ./.devin/catalog-semantic-hash.py compare "$semantic_dir" || exit 1
    rm -f "$semantic_dir/semantic-snapshot.json"
    rmdir "$semantic_dir" 2>/dev/null || true
    run_step python3 ./.devin/check-cat09-publisher-profiles.py || exit 1
    run_step ./.devin/check-catalog-final.sh || exit 1
    run_step cargo test -p snm-core catalog_publisher --lib -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --bin catalog-builder -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib catalog::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::factors::tests::catalog_additive_facts_have_no_scorecard_decision_input -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::catalog::tests::additive_catalog_facts_have_not_entered_item_context_or_preference_features -- --test-threads=1 || exit 1
fi

if [ "$ID" = "CAT10" ]; then
    # The pre-test refresh above makes the artifact post-CAT10. Snapshot it,
    # rebuild once more, and compare to prove deterministic semantic regeneration.
    semantic_dir=$(mktemp -d "${TMPDIR:-/tmp}/snm-cat10-semantic.XXXXXX") || exit 1
    run_step python3 ./.devin/catalog-semantic-hash.py snapshot "$semantic_dir" || exit 1
    run_step cargo run -p snm-app --bin catalog-builder || exit 1
    run_step python3 ./.devin/catalog-semantic-hash.py compare "$semantic_dir" || exit 1
    rm -f "$semantic_dir/semantic-snapshot.json"
    rmdir "$semantic_dir" 2>/dev/null || true
    run_step python3 ./.devin/check-cat10-bulk-import.py || exit 1
    run_step ./.devin/check-catalog-final.sh || exit 1
    run_step cargo test -p snm-app --bin catalog-builder -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib catalog::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib catalog::tests::process_lookup_cache_misses_measure_below_one_millisecond -- --ignored --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib scorecard::factors::tests::catalog_additive_facts_have_no_scorecard_decision_input -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::catalog::tests::additive_catalog_facts_have_not_entered_item_context_or_preference_features -- --test-threads=1 || exit 1
fi

if [ "$ID" = "CAT11" ]; then
    run_step python3 ./.devin/check-cat11-release-catalog.py || exit 1
    run_step cargo test -p snm-app --lib catalog::tests::import_catalog_file_rejects_unknown_schema_before_copying -- --exact --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib catalog::tests::import_catalog_file_rejects_checksum_corruption_before_copying -- --exact --test-threads=1 || exit 1
fi

if [ "$ID" = "RELEASE02" ]; then
    echo
    echo "==> RELEASE02 queue precondition check"
    python3 - <<'PY' || exit 1
import sys
from pathlib import Path

failures = []
for line in Path('.devin/SpaceNetMon-Task.md').read_text(encoding='utf-8').splitlines():
    if line.startswith('## Task details'):
        break
    text = line.strip()
    if not (text.startswith('|') and text.endswith('|')):
        continue
    cells = [cell.strip() for cell in text.strip('|').split('|')]
    if len(cells) != 5 or cells[0] in {'ID', '----'} or cells[0].startswith('---'):
        continue
    task_id, status = cells[0], cells[2]
    if task_id == 'RELEASE02' or task_id.startswith('COV'):
        continue
    if status not in {'done', 'done-partial', 'blocked', 'blocked-manual'}:
        failures.append(f'{task_id} status is {status!r}; pre-COV rows must be complete before release')
if failures:
    for failure in failures:
        print(failure, file=sys.stderr)
    raise SystemExit(1)
print('RELEASE02 pre-COV queue preconditions PASS')
PY
    echo "<== PASS: RELEASE02 queue precondition check"
    run_step python3 -m py_compile ./.devin/check-mac08-signing.py ./.devin/check-mac10-metadata.py ./.devin/check-cat11-release-catalog.py || exit 1
    run_step python3 ./.devin/check-mac08-signing.py || exit 1
    run_step python3 ./.devin/check-mac10-metadata.py --self-test || exit 1
    run_step python3 ./.devin/check-mac10-metadata.py || exit 1
    run_step python3 ./.devin/check-cat11-release-catalog.py || exit 1
    run_step ./.devin/check-catalog-final.sh || exit 1
    run_step git diff --check || exit 1
fi

if [ "$ID" = "RELEASE03" ]; then
    echo
    echo "==> RELEASE03 queue precondition check"
    python3 - <<'PY' || exit 1
import sys
from pathlib import Path

terminal = {'done', 'done-partial', 'blocked', 'blocked-manual'}
required = {'DEP02', 'UX03'} | {f'COV0{index}' for index in range(8)}
seen = {}
failures = []
for line in Path('.devin/SpaceNetMon-Task.md').read_text(encoding='utf-8').splitlines():
    if line.startswith('## Task details'):
        break
    text = line.strip()
    if not (text.startswith('|') and text.endswith('|')):
        continue
    cells = [cell.strip() for cell in text.strip('|').split('|')]
    if len(cells) != 5 or cells[0] in {'ID', '----'} or cells[0].startswith('---'):
        continue
    task_id, status = cells[0], cells[2]
    if task_id == 'RELEASE03':
        break
    seen[task_id] = status
    if status not in terminal:
        failures.append(f'{task_id} status is {status!r}; rows before RELEASE03 must be terminal before release')
for task_id in sorted(required):
    status = seen.get(task_id)
    if status not in {'done', 'done-partial'}:
        failures.append(f'{task_id} status is {status!r}; RELEASE03 requires done or done-partial')
if failures:
    for failure in failures:
        print(failure, file=sys.stderr)
    raise SystemExit(1)
print('RELEASE03 pre-TORG queue preconditions PASS')
PY
    echo "<== PASS: RELEASE03 queue precondition check"
    run_step python3 -m py_compile ./.devin/check-mac08-signing.py ./.devin/check-mac10-metadata.py ./.devin/check-cat11-release-catalog.py || exit 1
    run_step python3 ./.devin/check-mac08-signing.py || exit 1
    run_step python3 ./.devin/check-mac10-metadata.py --self-test || exit 1
    run_step python3 ./.devin/check-mac10-metadata.py || exit 1
    run_step python3 ./.devin/check-cat11-release-catalog.py || exit 1
    run_step ./.devin/check-catalog-final.sh || exit 1
    run_step git diff --check || exit 1
fi

if [ "$ID" = "CB01j" ]; then
    run_step cargo run -p snm-app --bin catalog-builder || exit 1
    run_step ./.devin/check-catalog-final.sh || exit 1
    run_step ./.devin/check-cb01j-catalog.sh || exit 1
    run_step cargo test -p snm-app --lib catalog::tests::coverage_names_resolve_through_production_catalog_lookup -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib catalog::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib identify::tests -- --test-threads=1 || exit 1
    run_step ./.devin/check-static.sh || exit 1
fi

if [ "$ID" = "CB01k" ]; then
    run_step cargo run -p snm-app --bin catalog-builder || exit 1
    run_step ./.devin/check-catalog-final.sh || exit 1
    run_step ./.devin/check-cb01k-catalog.sh || exit 1
    run_step cargo test -p snm-app --lib catalog::tests::coverage_names_resolve_through_production_catalog_lookup -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib catalog::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib identify::tests -- --test-threads=1 || exit 1
    run_step ./.devin/check-static.sh || exit 1
fi

if [ "$ID" = "CB01l" ]; then
    run_step cargo run -p snm-app --bin catalog-builder || exit 1
    run_step ./.devin/check-catalog-final.sh || exit 1
    run_step ./.devin/check-cb01l-catalog.sh || exit 1
    run_step cargo test -p snm-app --lib catalog::tests::coverage_names_resolve_through_production_catalog_lookup -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib catalog::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib identify::tests -- --test-threads=1 || exit 1
    run_step ./.devin/check-static.sh || exit 1
fi

if [ "$ID" = "CB07" ]; then
    semantic_dir=$(mktemp -d "${TMPDIR:-/tmp}/snm-cb07-semantic.XXXXXX") || exit 1
    run_step python3 ./.devin/catalog-semantic-hash.py snapshot "$semantic_dir" || exit 1
    run_step cargo run -p snm-app --bin catalog-builder || exit 1
    run_step python3 ./.devin/catalog-semantic-hash.py compare "$semantic_dir" || exit 1
    rm -f "$semantic_dir/semantic-snapshot.json"
    rmdir "$semantic_dir" 2>/dev/null || true
    run_step ./.devin/check-catalog-final.sh || exit 1
    run_step ./.devin/check-cb07-closeout.sh || exit 1
fi

if [ "$ID" = "AI05" ] || [ "$ID" = "AI15" ]; then
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
fi

if [ "$ID" = "AI16" ]; then
    run_step ./.devin/check-assistant-closeout.sh || exit 1
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt || exit 1
    run_step cargo test -p snm-app --lib assistant::store::tests::size_eviction_reaches_app_mutes_only_after_every_earlier_category -- --test-threads=1 || exit 1
    run_step ./.devin/gui-assistant-budget.sh "$ROOT/.devin/verification/ai16-budget" || exit 1
    run_step ./.devin/check-security.sh || exit 1
fi

if [ "$ID" = "AI06" ]; then
    run_step ./.devin/gui-smoke-assistant.sh "$ROOT/.devin/verification/ai06-gui" || exit 1
fi

if [ "$ID" = "NG05" ]; then
    run_step ./.devin/test-lan-discovery-netns.sh || exit 1
elif [ "$ID" = "NG03" ] && has_changed '^crates/snm-app/(src/network/discovery\.rs|tests/lan_discovery_netns\.rs)$'; then
    run_step ./.devin/test-lan-discovery-netns.sh || exit 1
fi

if [ "$ID" = "FD03" ]; then
    run_step ./.devin/test-forwarded-device-netns.sh || exit 1
fi


if [ "$ID" = "HF102" ]; then
    run_step ./.devin/check-hf101-hotfix.sh || exit 1
    run_step ./.devin/check-catalog-final.sh || exit 1
    run_step cargo test -p snm-app --lib catalog::tests::coverage_names_resolve_through_production_catalog_lookup -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib catalog::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib identify::tests -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant:: -- --test-threads=1 || exit 1
    run_step cargo run -p snm-app --bin playbook-lint --no-default-features || exit 1
    run_step ./.devin/gui-smoke-assistant.sh "$ROOT/.devin/verification/hf102-gui" || exit 1
fi

if [ "$ID" = "UX01" ]; then
    run_step cargo fmt --manifest-path .devin/ux01-badge-harness/Cargo.toml --check || exit 1
    run_step python3 -m py_compile ./.devin/check-ux01-badge-harness.py ./.devin/ux01-badge-harness/capture.py || exit 1
    run_step cargo build --manifest-path .devin/ux01-badge-harness/Cargo.toml --locked --target-dir target/ux01-harness || exit 1
    run_step ./.devin/ux01-badge-harness/run-xvfb.sh "$ROOT/target/ux01-harness/debug/ux01-badge-harness" "$ROOT/.devin/verification/ux01-badge-harness" || exit 1
    run_step python3 ./.devin/check-ux01-badge-harness.py "$ROOT/.devin/verification/ux01-badge-harness" || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::toolbar_badge_source_uses_bounded_nonoverlapping_layout -- --test-threads=1 || exit 1
fi

if [ "$ID" = "UX02" ]; then
    run_step cargo fmt --manifest-path .devin/ux02-font-harness/Cargo.toml --check || exit 1
    run_step python3 -m py_compile ./.devin/check-ux02-font-harness.py ./.devin/ux02-font-harness/capture.py || exit 1
    run_step cargo build --manifest-path .devin/ux02-font-harness/Cargo.toml --locked --target-dir target/ux02-harness || exit 1
    run_step ./.devin/ux02-font-harness/run-xvfb.sh "$ROOT/target/ux02-harness/debug/ux02-font-harness" "$ROOT/.devin/verification/ux02-font-harness" || exit 1
    run_step python3 ./.devin/check-ux02-font-harness.py "$ROOT/.devin/verification/ux02-font-harness" || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::font_role_parity_sources_use_validated_surface_sizes -- --test-threads=1 || exit 1
fi

if [ "$ID" = "UX03" ]; then
    run_step cargo fmt --manifest-path .devin/ux03-layout-harness/Cargo.toml --check || exit 1
    run_step python3 -m py_compile ./.devin/ux03-layout-harness/check-evidence.py ./.devin/ux03-layout-harness/capture.py || exit 1
    run_step cargo build --manifest-path .devin/ux03-layout-harness/Cargo.toml --locked --target-dir target/ux03-harness || exit 1
    run_step ./.devin/ux03-layout-harness/run-xvfb.sh "$ROOT/target/ux03-harness/debug/ux03-layout-harness" "$ROOT/.devin/verification/ux03-layout-harness" || exit 1
    run_step python3 ./.devin/ux03-layout-harness/check-evidence.py "$ROOT/.devin/verification/ux03-layout-harness" || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::ux03_spacing_alignment_sources_use_validated_rhythm -- --test-threads=1 || exit 1
    run_step cargo test -p snm-app --lib assistant::ui_glue::tests::font_role_parity_sources_use_validated_surface_sizes -- --test-threads=1 || exit 1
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
