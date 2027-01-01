#!/usr/bin/env bash
# QL07 final deterministic Assistant quality gate. This script is deliberately
# separate from implementation agents: verify-task.sh executes it after they
# exit, so rustc, Xvfb, and quality-gate processes never share a memory cgroup
# with agent memory. Every step is sequential; there are intentionally no shell
# background job groups or parallel test/build invocations here.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
CAPPED="$ROOT/.devin/run-capped.sh"
REPORT="$ROOT/.devin/QL07-FINAL.md"
STEP_DIR="$ROOT/.devin/verification/ql07-steps"
mkdir -p "$STEP_DIR"

START_EPOCH=$(date +%s)
STARTED=$(date -Is)
step_count=0
declare -A STEP_LOGS
SKIP_NOTES=()

slugify() {
    printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed -e 's/[^a-z0-9]\+/-/g' -e 's/^-//' -e 's/-$//'
}

append_report() {
    cat >>"$REPORT"
}

cat >"$REPORT" <<REPORT_HEADER
# QL07 final deterministic Assistant quality gate

- started: $STARTED
- host: $(uname -srmo 2>/dev/null || echo unknown)
- rustc: $(rustc --version 2>/dev/null || echo unknown)
- cargo: $(cargo --version 2>/dev/null || echo unknown)
- memory/parallelism: .devin/run-capped.sh with SNM_MEMORY_LIMIT=${SNM_MEMORY_LIMIT:-4G}, CARGO_BUILD_JOBS=1, sequential steps
- scope: deterministic Assistant final audit; no language-model runtime/helper/download/package may be present

## Step results

| Step | Result | Seconds |
|---|---:|---:|
REPORT_HEADER

fail_before_steps() {
    local message=$1
    append_report <<REPORT_FAIL

**FAIL before command sequence:** $message
REPORT_FAIL
    echo "assistant-final-quality-gate: FAIL: $message" >&2
    exit 1
}

run_step() {
    local label=$1
    shift
    step_count=$((step_count + 1))
    local slug log started elapsed rc
    slug=$(slugify "$label")
    log="$STEP_DIR/$(printf '%02d' "$step_count")-$slug.log"
    STEP_LOGS["$label"]="$log"
    echo
    echo "==> $label"
    echo "command: $*"
    started=$(date +%s)
    set +e
    "$@" 2>&1 | tee "$log"
    rc=${PIPESTATUS[0]}
    set -e
    elapsed=$(( $(date +%s) - started ))
    if [ "$rc" -eq 0 ]; then
        echo "<== PASS($elapsed s): $label"
        printf '| %s | PASS | %s |\n' "$label" "$elapsed" >>"$REPORT"
    else
        echo "<== FAIL($rc after $elapsed s): $label"
        printf '| %s | FAIL(%s) | %s |\n' "$label" "$rc" "$elapsed" >>"$REPORT"
        append_report <<REPORT_FAIL

**FAIL:** \`$label\` exited $rc. See the full verification log and the step output above.
REPORT_FAIL
        exit "$rc"
    fi
}

record_skip() {
    local label=$1 reason=$2
    step_count=$((step_count + 1))
    local slug log
    slug=$(slugify "$label")
    log="$STEP_DIR/$(printf '%02d' "$step_count")-$slug.skipped.log"
    printf '%s\n' "$reason" >"$log"
    STEP_LOGS["$label"]="$log"
    SKIP_NOTES+=("$label — $reason")
    echo
    echo "==> $label"
    echo "<== SKIP: $reason"
    printf '| %s | SKIP: %s | 0 |\n' "$label" "$reason" >>"$REPORT"
}

installed_target() {
    rustup target list --installed 2>/dev/null | grep -qx "$1"
}

# Queue, documentation, packaging, coverage, archive, and removed-model-surface
# preflight. This is intentionally first: a runnable DT/AI row or a hidden
# owner-wording gap must stop the final gate before any expensive work starts.
run_step "Assistant queue/documentation/no-model preflight" \
    python3 ./.devin/check-assistant-final.py preflight

# Formatting, host compile, complete workspace tests, playbook integrity, and
# the focused deterministic Assistant corpus are unconditional for QL07 even
# though the row itself normally changes only automation.
run_step "cargo fmt --check" \
    "$CAPPED" cargo fmt --check
run_step "cargo check --workspace" \
    "$CAPPED" cargo check --workspace
run_step "cargo test --workspace --no-fail-fast" \
    "$CAPPED" cargo test --workspace --no-fail-fast
run_step "assistant playbook lint" \
    "$CAPPED" cargo run -p snm-app --bin playbook-lint --no-default-features
run_step "approved playbook byte identity" \
    git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json crates/snm-app/src/assistant/playbooks/golden-renders.txt crates/snm-app/src/assistant/playbooks/catalog-cards.json crates/snm-app/src/assistant/playbooks/catalog-golden-renders.txt crates/snm-app/src/assistant/playbooks/baseline-purpose-cards.json crates/snm-app/src/assistant/playbooks/baseline-purpose-golden-renders.txt crates/snm-app/src/assistant/playbooks/batch3-cards.json crates/snm-app/src/assistant/playbooks/batch3-golden-renders.txt
run_step "focused assistant tests" \
    "$CAPPED" cargo test -p snm-app --lib assistant:: -- --test-threads=1
run_step "deterministic assistant closeout consistency" \
    "$CAPPED" ./.devin/check-assistant-closeout.sh
run_step "catalog final consistency gate" \
    "$CAPPED" ./.devin/check-catalog-final.sh

# Cross-compile evidence is explicit about availability. snm-fw is a small
# host-independent enforcement crate and is checked whenever the Rust target is
# installed. Full daemon/application checks additionally need a working cross C
# toolchain/SDK; their absence is recorded as unavailable evidence rather than
# silently represented as a pass or as runtime validation.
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
windows_env=(env)
if [ -n "$MINGW_CC" ] && [ -x "$MINGW_CC" ]; then
    windows_env=("env" "CC_x86_64_pc_windows_gnu=$MINGW_CC")
    if [ -n "$MINGW_AR" ] && [ -x "$MINGW_AR" ]; then
        windows_env+=("AR_x86_64_pc_windows_gnu=$MINGW_AR")
    fi
fi

if installed_target x86_64-pc-windows-gnu; then
    run_step "Windows snm-fw compile check" \
        "$CAPPED" cargo check -p snm-fw --target x86_64-pc-windows-gnu
    if [ -n "$MINGW_CC" ] && [ -x "$MINGW_CC" ]; then
        run_step "Windows snm-daemon compile check" \
            "$CAPPED" "${windows_env[@]}" cargo check -p snm-daemon --target x86_64-pc-windows-gnu
        run_step "Windows snm-app compile check" \
            "$CAPPED" "${windows_env[@]}" cargo check -p snm-app --target x86_64-pc-windows-gnu
    else
        record_skip "Windows snm-daemon compile check" "x86_64-pc-windows-gnu Rust target is installed, but no usable MinGW C compiler was found (x86_64-w64-mingw32-gcc, SNM_MINGW_CC, or the documented temporary user-local root)"
        record_skip "Windows snm-app compile check" "x86_64-pc-windows-gnu Rust target is installed, but no usable MinGW C compiler was found (x86_64-w64-mingw32-gcc, SNM_MINGW_CC, or the documented temporary user-local root)"
    fi
else
    record_skip "Windows snm-fw compile check" "x86_64-pc-windows-gnu Rust target is not installed"
    record_skip "Windows snm-daemon compile check" "x86_64-pc-windows-gnu Rust target is not installed"
    record_skip "Windows snm-app compile check" "x86_64-pc-windows-gnu Rust target is not installed"
fi

MACOS_CC=${SNM_MACOS_CC:-}
if [ -z "$MACOS_CC" ]; then
    for candidate in x86_64-apple-darwin-cc x86_64-apple-darwin-clang; do
        if command -v "$candidate" >/dev/null 2>&1; then
            MACOS_CC=$(command -v "$candidate")
            break
        fi
    done
fi
macos_env=(env)
if [ -n "$MACOS_CC" ] && [ -x "$MACOS_CC" ]; then
    macos_env=("env" "CC_x86_64_apple_darwin=$MACOS_CC")
fi
if installed_target x86_64-apple-darwin; then
    run_step "macOS snm-fw compile check" \
        "$CAPPED" cargo check -p snm-fw --target x86_64-apple-darwin
    if [ -n "$MACOS_CC" ] && [ -x "$MACOS_CC" ]; then
        run_step "macOS snm-daemon compile check" \
            "$CAPPED" "${macos_env[@]}" cargo check -p snm-daemon --target x86_64-apple-darwin
        run_step "macOS snm-app compile check" \
            "$CAPPED" "${macos_env[@]}" cargo check -p snm-app --target x86_64-apple-darwin
    else
        record_skip "macOS snm-daemon compile check" "x86_64-apple-darwin Rust target is installed, but no usable Darwin cross C compiler/SDK driver was found (SNM_MACOS_CC, x86_64-apple-darwin-cc, or x86_64-apple-darwin-clang); ring requires a Darwin C toolchain"
        record_skip "macOS snm-app compile check" "x86_64-apple-darwin Rust target is installed, but no usable Darwin cross C compiler/SDK driver was found (SNM_MACOS_CC, x86_64-apple-darwin-cc, or x86_64-apple-darwin-clang)"
    fi
else
    record_skip "macOS snm-fw compile check" "x86_64-apple-darwin Rust target is not installed"
    record_skip "macOS snm-daemon compile check" "x86_64-apple-darwin Rust target is not installed"
    record_skip "macOS snm-app compile check" "x86_64-apple-darwin Rust target is not installed"
fi

# The daemon's default TLS implementation and its explicitly smaller feature-off
# configuration both remain part of the final product boundary.
run_step "TLS feature-on daemon check" \
    "$CAPPED" cargo check -p snm-daemon --features tls-inspection
run_step "TLS feature-off daemon check" \
    "$CAPPED" cargo check -p snm-daemon --no-default-features
run_step "TLS feature-off focused tests" \
    "$CAPPED" cargo test -p snm-daemon --no-default-features feature_off -- --nocapture --test-threads=1

# Release executable first: artifact size reporting, GUI smoke, budget evidence,
# and the resource gates all use this exact build rather than compiling anything
# themselves.
run_step "cargo build --release" \
    "$CAPPED" cargo build --release
run_step "installer artifact presence and size audit" \
    python3 ./.devin/check-assistant-final.py artifacts
run_step "staged Linux catalog packaging lookup check" \
    "$CAPPED" ./.devin/check-hf101-hotfix.sh

# quality-gate.sh composes the static clippy, leak, CPU/scheduler-wakeup,
# protection-idle, cargo audit/deny, committed-secret, and heavyweight coverage
# gates sequentially.
run_step ".devin/quality-gate.sh" \
    "$CAPPED" ./.devin/quality-gate.sh

# Assistant-specific reduced-width interaction smoke and budget measurements.
# Raw screenshots/logs stay in ignored verification storage; aggregate evidence
# is copied into this report for finalize review.
run_step "reduced-width Assistant release GUI smoke" \
    "$CAPPED" ./.devin/gui-smoke-assistant.sh "$ROOT/.devin/verification/ql07-gui"
run_step "Assistant Linux Xvfb budget harness" \
    "$CAPPED" ./.devin/gui-assistant-budget.sh "$ROOT/.devin/verification/ql07-budget"

FINISHED=$(date -Is)
ELAPSED=$(( $(date +%s) - START_EPOCH ))

app_size=$(stat -c %s target/release/spacenetmon)
daemon_size=$(stat -c %s target/release/spacenetmond)
catalog_size=$(stat -c %s crates/snm-app/assets/catalog.sqlite)
catalog_cc_size=$(stat -c %s crates/snm-app/assets/catalog-ccbysa.sqlite)
icon_pack_size=$(stat -c %s crates/snm-app/assets/icons/icons.pack)
app_sha=$(sha256sum target/release/spacenetmon | awk '{print $1}')
daemon_sha=$(sha256sum target/release/spacenetmond | awk '{print $1}')
catalog_sha=$(sha256sum crates/snm-app/assets/catalog.sqlite | awk '{print $1}')
catalog_cc_sha=$(sha256sum crates/snm-app/assets/catalog-ccbysa.sqlite | awk '{print $1}')
icon_pack_sha=$(sha256sum crates/snm-app/assets/icons/icons.pack | awk '{print $1}')

cgroup_peak_mib=unavailable
cgroup_path=$(cut -d: -f3 /proc/self/cgroup 2>/dev/null || true)
if [ -n "$cgroup_path" ] && [ -r "/sys/fs/cgroup$cgroup_path/memory.peak" ]; then
    cgroup_peak_bytes=$(cat "/sys/fs/cgroup$cgroup_path/memory.peak")
    cgroup_peak_mib="$((cgroup_peak_bytes / 1024 / 1024)) MiB"
fi

workspace_test_summary=$(python3 - "${STEP_LOGS[cargo test --workspace --no-fail-fast]}" <<'PYTESTSUM' 2>/dev/null || echo 'aggregate unavailable'
import re
import sys
passed = failed = ignored = measured = filtered = 0
result_lines = 0
try:
    text = open(sys.argv[1], encoding='utf-8', errors='replace').read()
except OSError:
    print('aggregate unavailable: missing workspace test log')
    raise SystemExit(0)
for line in text.splitlines():
    match = re.match(r'test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out', line)
    if match:
        result_lines += 1
        passed += int(match.group(1))
        failed += int(match.group(2))
        ignored += int(match.group(3))
        measured += int(match.group(4))
        filtered += int(match.group(5))
if result_lines == 0:
    print('aggregate unavailable: no cargo test-result lines parsed')
else:
    print(f'aggregate across {result_lines} test targets: {passed} passed, {failed} failed, {ignored} ignored, {measured} measured, {filtered} filtered out')
PYTESTSUM
)

assistant_test_summary=$(python3 - "${STEP_LOGS[focused assistant tests]}" <<'PYASSISTANT' 2>/dev/null || echo 'assistant aggregate unavailable'
import re
import sys
try:
    text = open(sys.argv[1], encoding='utf-8', errors='replace').read()
except OSError:
    print('assistant aggregate unavailable: missing log')
    raise SystemExit(0)
lines = [line.strip() for line in text.splitlines() if line.startswith('test result:')]
print(' | '.join(lines) if lines else 'assistant aggregate unavailable: no test-result line')
PYASSISTANT
)

terminal_gaps=$(grep -h '^explicit-terminal-assistant-gaps:' "${STEP_LOGS[Assistant queue/documentation/no-model preflight]}" 2>/dev/null || echo 'explicit-terminal-assistant-gaps: unavailable')
terminal_gaps_text=${terminal_gaps#explicit-terminal-assistant-gaps: }
coverage_summary=$(grep -h '^coverage-summary:' "${STEP_LOGS[Assistant queue/documentation/no-model preflight]}" 2>/dev/null || echo 'coverage-summary: unavailable')
packaging_summary=$(grep -h '^packaging-static:' "${STEP_LOGS[installer artifact presence and size audit]}" 2>/dev/null || echo 'packaging-static: unavailable')
artifact_summary=$(grep -h '^artifact-size ' "${STEP_LOGS[installer artifact presence and size audit]}" 2>/dev/null || echo 'artifact-size summary unavailable')
staged_packaging_summary=$(grep -h '^HF101 ' "${STEP_LOGS[staged Linux catalog packaging lookup check]}" 2>/dev/null || echo 'HF101 staged packaging summary unavailable')
playbook_summary=$(grep -hE 'playbook|glossary|card' "${STEP_LOGS[assistant playbook lint]}" 2>/dev/null | tail -20 || echo 'playbook lint summary unavailable')
gui_summary=$(cat .devin/verification/ql07-gui/evidence.txt 2>/dev/null || echo 'GUI evidence unavailable')

budget_summary=$(python3 - .devin/verification/ql07-budget/assistant-budget.json <<'PYBUDGET' 2>/dev/null || echo 'budget JSON summary unavailable'
import json
import sys
try:
    with open(sys.argv[1], encoding='utf-8') as handle:
        data = json.load(handle)
except OSError:
    print('budget JSON summary unavailable: missing file')
    raise SystemExit(0)
populated = data.get('populated_open', {})
manual = data.get('manual_review', {})
comparison = data.get('continuous_work_comparison', {})
store = data.get('assistant_store', {})
coverage = data.get('coverage', {})
repeat = data.get('repeat_opens', [])
repeat_text = ', '.join(
    f"visible {item.get('panel_visible_ms', '?')} ms/content {item.get('content_visible_ms', '?')} ms"
    for item in repeat
) or 'unavailable'
print(
    'first populated panel visible {visible} ms/content {content} ms; repeat opens {repeat}; '
    'manual review coverage-write {write} s/UI-result {ui} s from click including throttle queue; '
    'paused means closed {closed_cpu}% CPU/{closed_events} events/s versus open {open_cpu}% CPU/{open_events} events/s; '
    'logical assistant content {logical} bytes of {limit}; physical SQLite {physical} bytes; '
    'coverage {observations} observations across {kinds} kinds; binary {binary_size} bytes sha256 {binary_sha}'.format(
        visible=populated.get('panel_visible_ms', '?'),
        content=populated.get('content_visible_ms', '?'),
        repeat=repeat_text,
        write=manual.get('seconds_from_rerun_click_to_coverage_write_detection', '?'),
        ui=manual.get('seconds_from_rerun_click_to_ui_result_detection', '?'),
        closed_cpu=comparison.get('mean_closed_cpu_percent', '?'),
        closed_events=comparison.get('mean_closed_scheduler_events_per_second', '?'),
        open_cpu=comparison.get('mean_open_cpu_percent', '?'),
        open_events=comparison.get('mean_open_scheduler_events_per_second', '?'),
        logical=store.get('logical_size_bytes', '?'),
        limit=store.get('size_limit_bytes', '?'),
        physical=store.get('physical_sqlite_bytes_including_wal_shm', '?'),
        observations=coverage.get('observations', '?'),
        kinds=coverage.get('kinds', '?'),
        binary_size=data.get('binary_size_bytes', '?'),
        binary_sha=data.get('binary_sha256', '?'),
    )
)
print('measurement scope: ' + data.get('measurement_scope', 'unavailable'))
PYBUDGET
)

skip_summary='none'
if [ "${#SKIP_NOTES[@]}" -gt 0 ]; then
    skip_summary=$(printf '%s\n' "${SKIP_NOTES[@]}")
fi

append_report <<REPORT_SUMMARY

## Exact test-count summary

$workspace_test_summary

Focused Assistant corpus: $assistant_test_summary

\`\`\`text
$(grep -h '^test result:' "${STEP_LOGS[cargo test --workspace --no-fail-fast]}" 2>/dev/null || echo 'no workspace test-result lines captured')
\`\`\`

## Release artifact sizes and hashes

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| target/release/spacenetmon | $app_size | \`$app_sha\` |
| target/release/spacenetmond | $daemon_size | \`$daemon_sha\` |
| crates/snm-app/assets/catalog.sqlite | $catalog_size | \`$catalog_sha\` |
| crates/snm-app/assets/catalog-ccbysa.sqlite | $catalog_cc_size | \`$catalog_cc_sha\` |
| crates/snm-app/assets/icons/icons.pack | $icon_pack_size | \`$icon_pack_sha\` |

\`\`\`text
$artifact_summary
\`\`\`

## Assistant playbook and coverage evidence

\`\`\`text
$playbook_summary
$coverage_summary
\`\`\`

The byte-identity step proves QL07 itself did not alter the owner-approved \`cards.json\` or existing \`golden-renders.txt\`. The current coverage inventory is 179 embedded owner-approved cards, 156 implemented deterministic evaluator kinds, 2 retired duplicates, 13 batch-3 cards pending evaluator wiring, and 8 original deferred cards with exact missing facts; the byte-identity lock applies to every owner-approved embedded card/golden file: original `cards.json`/`golden-renders.txt`, catalog, baseline/purpose, and DT25 batch-3 card/golden files.

## Installer/packaging consistency

\`\`\`text
$packaging_summary
$staged_packaging_summary
\`\`\`

This is static workflow/packaging validation plus exact local artifact sizes and a staged Linux executable-relative catalog lookup. It proves the release workflow stages and checks the offline catalog database/license payloads for Linux, Windows, macOS, and FreeBSD and contains no Assistant model/helper artifact. It does not claim that locally unavailable Windows/macOS installers were built or executed during QL07.

## Quality-gate report summaries

\`\`\`text
STATIC: $(grep -m1 '^- result:' .devin/STATIC.md 2>/dev/null || echo missing)
LEAKS package results: $(grep '^- result:' .devin/LEAKS.md 2>/dev/null | tr '\n' ' '; echo)
CPU: $(grep -E '^- (average cpu|growth:|peak RSS|RSS growth|result:)' .devin/CPU.md 2>/dev/null | tr '\n' ' '; echo)
SECURITY: $(grep -m1 '^- result:' .devin/SECURITY.md 2>/dev/null || echo missing)
COVERAGE: $(grep -m1 '^- result:' .devin/COVERAGE.md 2>/dev/null || echo missing)
\`\`\`

## Assistant GUI smoke evidence

\`\`\`text
$gui_summary
\`\`\`

Xvfb has no real desktop tray host or window manager. Coordinates/pixel heuristics are smoke evidence that the release GUI starts, opens/closes the Assistant panel, opens Settings → Assistant, and continues rendering at reduced width; they are not proof of every interactive path and are not runtime evidence outside Linux.

## Assistant budget harness evidence

\`\`\`text
$budget_summary
\`\`\`

These are Linux Xvfb whole-process measurements with the attribution, quantization, and noise caveats documented in \`docs/assistant-budgets.md\`. They do not prove zero Assistant cost, Windows/macOS/FreeBSD runtime behavior, or assistant-only kernel CPU attribution.

## Cross-compile availability evidence

\`\`\`text
$skip_summary
\`\`\`

A SKIP here means the Rust target or required cross C/SDK toolchain was unavailable in this Linux environment; it is explicit missing compile evidence, not a pass and not runtime validation. The host-independent \`snm-fw\` checks run whenever their Rust targets are installed. Windows/macOS enforcement remains compile-checked only unless separately runtime-validated; no such runtime validation was performed by QL07.

## Owner decisions and unresolved Assistant scope

- Owner decision 2026-12-21 closed and removed the optional language-model path. Deterministic embedded playbook cards are the only source of **In plain words** text; there is no model runtime, helper process, tokenizer/candle dependency, model download/package, model CI artifact, chat, telemetry, cloud assistance, or Assistant network transfer in the product source.
- Historical FLAN-T5 measurements remain only in \`docs/archive/model-evaluation/\`, explicitly marked as archived evaluation evidence rather than product implementation or rebuild instructions. The external GitHub model release/tag cleanup remains outside this repository and is not claimed here.
- Expected-destination suppression is owner-approved default-yes evaluator-only behavior; baseline learning is owner-approved default-on local-only behavior; Hungarian text is intentionally out of scope for now.
- Terminal owner-wording gaps: $terminal_gaps_text
- The 8 original deferred cards remain deferred with exact missing facts, while PB-T08 and PB-T11 are retired duplicates of implemented PB-T16/PB-T23 rather than deferred gaps. The six PB-Y01 through PB-Y06 DT25 batch-3 DNS cards are embedded, byte-locked, and wired by DT26b; the other 13 batch-3 cards remain embedded and byte-locked but pending evaluator wiring rather than implemented coverage. The Catalog group is active with the five DT15 cards, the Baseline group with PB-B03/PB-B04, and the Purpose group with PB-U01/PB-U02/PB-U03. Protocol/Hygiene groups remain explicit no-op settings because their evaluators or required fact plumbing are not implemented in this build, or their rows are explicitly deferred; they are not hidden, counted as implemented, or counted as deferred playbook coverage.

## Completion

- finished: $FINISHED
- elapsed seconds: $ELAPSED
- Windows cross C compiler: ${MINGW_CC:-unavailable}
- macOS cross C compiler/SDK driver: ${MACOS_CC:-unavailable}
- cgroup memory peak while final gate was active: $cgroup_peak_mib
- result: PASS
REPORT_SUMMARY

echo
echo "assistant-final-quality-gate: PASS; report: $REPORT"
cat "$REPORT"
