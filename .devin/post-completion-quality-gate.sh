#!/usr/bin/env bash
# QL09 independent post-completion quality/security/resource audit. This is
# executed by verify-task.sh only after the implementation agent exits. Every
# step is sequential and heavyweight children stay inside .devin/run-capped.sh.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
CAPPED="$ROOT/.devin/run-capped.sh"
REPORT="$ROOT/.devin/QL09-FINAL.md"
STEP_DIR="$ROOT/.devin/verification/ql09-steps"
SCALE_DIR="$ROOT/.devin/verification/ql09-scale"
mkdir -p "$STEP_DIR" "$SCALE_DIR"

START_EPOCH=$(date +%s)
STARTED=$(date -Is)
step_count=0
declare -A STEP_LOGS

slugify() {
    printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed -e 's/[^a-z0-9]\+/-/g' -e 's/^-//' -e 's/-$//'
}

cat >"$REPORT" <<REPORT_HEADER
# QL09 independent post-completion quality, security, resource, and optimization audit

- started: $STARTED
- host: $(uname -srmo 2>/dev/null || echo unknown)
- rustc: $(rustc --version 2>/dev/null || echo unknown)
- cargo: $(cargo --version 2>/dev/null || echo unknown)
- memory/parallelism: .devin/run-capped.sh with SNM_MEMORY_LIMIT=${SNM_MEMORY_LIMIT:-4G}, CARGO_BUILD_JOBS=1, RUST_TEST_THREADS=1 for workspace tests, strictly sequential steps
- scope: second independent audit after QL08 covering DT15/DT16, SX01-SX07, NGX01-NGX04, and their UI integration; not a repeat claim of QL08 evidence

## Step results

| Step | Result | Seconds |
|---|---:|---:|
REPORT_HEADER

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
        cat >>"$REPORT" <<REPORT_FAIL

**FAIL:** \`$label\` exited $rc. See the full verification log and the step output above.
REPORT_FAIL
        exit "$rc"
    fi
}

run_step "QL09 queue/security/optimization preflight" \
    python3 ./.devin/check-post-completion-quality.py preflight

run_step "cargo fmt --check" \
    "$CAPPED" cargo fmt --check
run_step "cargo check --workspace" \
    "$CAPPED" cargo check --workspace
run_step "cargo test --workspace --no-fail-fast" \
    env RUST_TEST_THREADS=1 "$CAPPED" cargo test --workspace --no-fail-fast
run_step "focused Scorecard tests" \
    "$CAPPED" cargo test -p snm-app --lib scorecard:: -- --test-threads=1
run_step "focused Network graph tests" \
    "$CAPPED" cargo test -p snm-app --lib network::graph -- --test-threads=1
run_step "focused Assistant boundary tests" \
    "$CAPPED" cargo test -p snm-app --lib assistant::catalog::tests::additive_catalog_facts_have_not_entered_item_context_or_preference_features -- --test-threads=1

# Build once so static/leak/CPU/security and the populated scale harness measure
# the same release artifact; coverage uses its own instrumented build afterward.
run_step "cargo build --release" \
    "$CAPPED" cargo build --release

# quality-gate.sh itself is sequential and composes check-static.sh,
# check-leaks.sh, check-cpu.sh, the inherited PF05 daemon idle measurement,
# check-security.sh, and check-coverage.sh. Keeping the composed invocation here
# prevents accidental divergence from the repository's canonical quality gate while the report below
# names each component explicitly.
run_step ".devin/quality-gate.sh (static/leak/CPU/PF05/security/coverage)" \
    "$CAPPED" ./.devin/quality-gate.sh

run_step "populated Scorecard/Network graph scale harness" \
    "$CAPPED" ./.devin/gui-scorecard-network-scale.sh "$SCALE_DIR"
run_step "populated scale artifact validation" \
    python3 ./.devin/check-scorecard-network-final.py benchmark "$SCALE_DIR/scale-measurements.json"
run_step "QL08/QL09 before-after comparison" \
    python3 ./.devin/check-post-completion-quality.py compare "$ROOT/.devin/QL08-FINAL.md" "$SCALE_DIR/scale-measurements.json"

FINISHED=$(date -Is)
ELAPSED=$(( $(date +%s) - START_EPOCH ))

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

comparison=$(python3 ./.devin/check-post-completion-quality.py compare "$ROOT/.devin/QL08-FINAL.md" "$SCALE_DIR/scale-measurements.json" 2>/dev/null || echo 'comparison unavailable')
scale_evidence=$(cat "$SCALE_DIR/evidence.txt" 2>/dev/null || echo 'scale evidence unavailable')
preflight_notes=$(cat "${STEP_LOGS[QL09 queue/security/optimization preflight]}" 2>/dev/null || echo 'preflight notes unavailable')
implementation_audit=$(cat "$ROOT/.devin/QL09-IMPLEMENTATION-AUDIT.md" 2>/dev/null || echo 'implementation audit unavailable')

static_result=$(grep -m1 -- '- result:' .devin/STATIC.md 2>/dev/null || echo 'static result unavailable')
cpu_result=$(grep -m1 -- '- result:' .devin/CPU.md 2>/dev/null || echo 'CPU result unavailable')
security_result=$(grep -m1 -- '- result:' .devin/SECURITY.md 2>/dev/null || echo 'security result unavailable')
coverage_result=$(grep -m1 -- '- result:' .devin/COVERAGE.md 2>/dev/null || echo 'coverage result unavailable')
leak_results=$(grep -E '^- result:' .devin/LEAKS.md 2>/dev/null | sort | uniq -c | tr '\n' ';' || echo 'leak results unavailable')

cgroup_peak_mib=unavailable
cgroup_path=$(cut -d: -f3 /proc/self/cgroup 2>/dev/null || true)
if [ -n "$cgroup_path" ] && [ -r "/sys/fs/cgroup$cgroup_path/memory.peak" ]; then
    cgroup_peak_bytes=$(cat "/sys/fs/cgroup$cgroup_path/memory.peak")
    cgroup_peak_mib="$((cgroup_peak_bytes / 1024 / 1024)) MiB"
fi

app_size=$(stat -c %s target/release/spacenetmon)
daemon_size=$(stat -c %s target/release/spacenetmond)
app_sha=$(sha256sum target/release/spacenetmon | awk '{print $1}')
daemon_sha=$(sha256sum target/release/spacenetmond | awk '{print $1}')

cat >>"$REPORT" <<REPORT_SUMMARY

## Exact command coverage

The step table above records exact externally executed commands and their results. In particular:

- code quality/static analysis: \`cargo fmt --check\`, \`cargo check --workspace\`, \`cargo test --workspace --no-fail-fast\`, and \`.devin/check-static.sh\` (inside the canonical quality gate);
- security: \`.devin/check-security.sh\` (inside the canonical quality gate) plus the focused implementation review reproduced below and the queue/security preflight source invariants;
- coverage: \`.devin/check-coverage.sh\` (inside the canonical quality gate), enforcing the documented 85% function-execution threshold and Gherkin-suite minimum;
- memory leaks/lifetime growth: \`.devin/check-leaks.sh\` plus populated whole-process memory deltas and bounded-cache review;
- CPU/resource use: \`.devin/check-cpu.sh\`, the inherited PF05 daemon-idle measurement, populated graph/scorecard timing evidence, and continuous-work review;
- optimization: before/after populated measurements for the implemented low-risk clone/query elimination, plus explicit deferred ideas.

## Workspace test-count summary

$workspace_test_summary

## Quality-gate component results

- static analysis component: $static_result
- memory leak component package rows: $leak_results
- CPU/resource component: $cpu_result
- dependency/security component: $security_result
- coverage component: $coverage_result
- full component logs/reports: \`.devin/STATIC.md\`, \`.devin/LEAKS.md\`, \`.devin/CPU.md\`, \`.devin/SECURITY.md\`, \`.devin/COVERAGE.md\`, and \`.devin/verification/ql09-steps/\`

## QL08-to-QL09 optimization comparison

$comparison

## Populated scale harness X11 evidence

\`\`\`text
$scale_evidence
\`\`\`

## Release artifact identity

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| target/release/spacenetmon | $app_size | $app_sha |
| target/release/spacenetmond | $daemon_size | $daemon_sha |

## Implementation-phase focused audit and optimization rationale

The following implementation-agent audit notes were frozen before heavyweight
verification and are reproduced verbatim so the external results cannot rewrite
the review scope or caveats:

\`\`\`markdown
$implementation_audit
\`\`\`

## External preflight notes

\`\`\`text
$preflight_notes
\`\`\`

## Remaining resource caveats and platform boundaries

- Linux compile/unit/Xvfb evidence only. QL09 does not claim Windows, macOS, or FreeBSD runtime validation, physical compositor behavior, physical heterogeneous-LAN behavior, or real tray/window-manager integration.
- Xvfb uses software rendering and no desktop window manager. Scale timing proves bounded work in this controlled harness, not hardware rendering or every interactive path.
- The Scorecard before/after table comparison uses the warm-reopen Rust table-model rebuild because that is the repeat-refresh path optimized in this row. Initial cold publication also performs first-use icon/catalog/cache work, so it is retained as separate X11 evidence rather than interpreted as warm-path improvement or regression. Network graph click-to-visible wall clock is only a loose upper-bound visual-polling observation; the post-update rendered-frame callback and exact Rust-side model update are separate measurements.
- The scale fixture is synthetic/offline and saturated at 1000 Scorecard rows plus 500 displayed graph nodes. Whole-process memory includes allocator retention, GUI state, ambient host monitoring, catalog/icon state, and prior warmup; it is not allocator-exact feature attribution.
- QL08-before/QL09-after timing and memory rows are separate integrated runs, not controlled microbenchmarks. Small differences may be noise; the audit therefore also relies on the removed static work counts: eliminated full scored-item presentation clones, eliminated per-item history round trips (replaced by chunks of at most 200 keys), eliminated repeated additive-fact clones, and eliminated per-second deep clones of canonical graph state.
- Valgrind leak coverage remains support-crate unit-test coverage rather than full GUI/daemon Memcheck coverage; expanding it must remain sequential and inside the 4 GiB cgroup.
- Deferred optimization ideas and the reasons they were not taken are documented in the implementation audit above. No scoring weight, band threshold, approved card text, golden file, firewall behavior, dependency, polling timer, or network access changed.

## Completion

- finished: $FINISHED
- elapsed seconds: $ELAPSED
- cgroup memory peak while final gate was active: $cgroup_peak_mib
- result: PASS
REPORT_SUMMARY

cat "$REPORT"
