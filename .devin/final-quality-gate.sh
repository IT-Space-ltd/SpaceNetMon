#!/usr/bin/env bash
# Final continuation quality-gate machinery. QL06 is the strict project-final
# default; CB06/CB07 explicitly select catalog-scope adaptations, and RL102
# selects the release-final adaptation. This script is
# deliberately separate from implementation agents: it is executed by
# verify-task.sh after they exit, so rustc and the GUI never share a memory
# cgroup with an agent.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
CAPPED="$ROOT/.devin/run-capped.sh"
# QL06 remains the strict project-final default. CB06/CB07 reuse the same audit
# machinery as catalog-scope final gates because their rows are catalog-scoped
# closeouts while the release row legitimately remains pending. RL102 reuses the
# complete audit as the release-final gate and adds release-metadata/readiness
# evidence, but it still performs no tag, push, publication, or network mutation.
GATE_ROW=${SNM_FINAL_GATE_ROW:-QL06}
case "$GATE_ROW" in
    QL06)
        GATE_TITLE="QL06 final continuation quality gate"
        ;;
    CB06)
        GATE_TITLE="CB06 catalog final quality gate"
        ;;
    CB07)
        GATE_TITLE="CB07 catalog security-batch closeout quality gate"
        ;;
    RL102)
        GATE_TITLE="RL102 final v1.0.2 release validation gate"
        ;;
    *)
        echo "final-quality-gate: unsupported SNM_FINAL_GATE_ROW=$GATE_ROW" >&2
        exit 64
        ;;
esac
ROW_SLUG=$(printf '%s' "$GATE_ROW" | tr '[:upper:]' '[:lower:]')
REPORT=${SNM_FINAL_GATE_REPORT:-$ROOT/.devin/$GATE_ROW-FINAL.md}
STEP_DIR=${SNM_FINAL_GATE_STEP_DIR:-$ROOT/.devin/verification/$ROW_SLUG-steps}
mkdir -p "$STEP_DIR"

START_EPOCH=$(date +%s)
STARTED=$(date -Is)
step_count=0
declare -A STEP_LOGS

slugify() {
    printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed -e 's/[^a-z0-9]\+/-/g' -e 's/^-//' -e 's/-$//'
}

append_report() {
    cat >>"$REPORT"
}

cat >"$REPORT" <<REPORT_HEADER
# $GATE_TITLE

- started: $STARTED
- host: $(uname -srmo 2>/dev/null || echo unknown)
- rustc: $(rustc --version 2>/dev/null || echo unknown)
- cargo: $(cargo --version 2>/dev/null || echo unknown)
- memory/parallelism: .devin/run-capped.sh with SNM_MEMORY_LIMIT=${SNM_MEMORY_LIMIT:-4G}, CARGO_BUILD_JOBS=1, sequential steps
- pre-SC01 release GUI baseline: 38,646,264 bytes (PF01 final measurement, the recorded pre-scorecard baseline)

## Step results

| Step | Result | Seconds |
|---|---:|---:|
REPORT_HEADER

fail_before_steps() {
    local message=$1
    append_report <<REPORT_FAIL

**FAIL before command sequence:** $message
REPORT_FAIL
    echo "final-quality-gate: FAIL: $message" >&2
    exit 1
}

fail_after_step() {
    local label=$1 message=$2
    append_report <<REPORT_AUDIT_FAIL

**FAIL after \`$label\`:** $message
REPORT_AUDIT_FAIL
    echo "final-quality-gate: FAIL after $label: $message" >&2
    exit 1
}

require_no_skip_output() {
    local label=$1 pattern=$2
    local log=${STEP_LOGS[$label]:-}
    if [ -n "$log" ] && grep -Eq "$pattern" "$log" 2>/dev/null; then
        fail_after_step "$label" "namespace test output contains a skip even though final-gate namespace execution is mandatory"
    fi
}

require_output() {
    local label=$1 pattern=$2 message=$3
    local log=${STEP_LOGS[$label]:-}
    if [ -z "$log" ] || ! grep -Eq "$pattern" "$log" 2>/dev/null; then
        fail_after_step "$label" "$message"
    fi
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

# Queue preflight: QL06 must genuinely be last. PL03 is the accepted terminal
# architectural-boundary row; WM02 is the only accepted manual-hardware row.
# CB06/CB07 deliberately use a narrower catalog-final prerequisite: the already
# completed QL06 project gate remains the baseline, every other CB row must be
# done, and later non-catalog PF/RL rows may honestly remain pending. CB07 is
# the security/network-batch closeout. RL102 is stricter: every prerequisite row
# must be terminal, with only the documented PL03/WM02 terminal exceptions, and
# RL102 itself is the sole active release/tag row.
set +e
GATE_ROW="$GATE_ROW" python3 - >"$STEP_DIR/00-queue-preflight.log" 2>&1 <<'PY'
import os
import sys
from pathlib import Path
path = Path('.devin/SpaceNetMon-Task.md')
gate_row = os.environ.get('GATE_ROW', 'QL06')
rows = {}
for line in path.read_text(encoding='utf-8').splitlines():
    if line.startswith('## Task details'):
        break
    text = line.strip()
    if not (text.startswith('|') and text.endswith('|')):
        continue
    cells = [cell.strip() for cell in text.strip('|').split('|')]
    if len(cells) == 5 and cells[0] not in ('ID', '----') and not cells[0].startswith('---'):
        rows[cells[0]] = cells
errors = []
if gate_row == 'QL06':
    if 'QL06' not in rows:
        errors.append('QL06 row is missing')
    elif rows['QL06'][2] not in ('verify', 'finalize', 'in_progress'):
        errors.append(f"QL06 has unexpected verification-time status {rows['QL06'][2]!r}")
    for task_id, cells in sorted(rows.items()):
        if task_id == 'QL06':
            continue
        status = cells[2]
        if status in ('pending', 'in_progress', 'verify', 'finalize'):
            errors.append(f'{task_id} is non-terminal ({status})')
        if status == 'blocked-manual' and task_id != 'WM02':
            errors.append(f'{task_id} is blocked-manual, but only WM02 may use that state')
        if status == 'blocked' and task_id != 'PL03':
            errors.append(f'{task_id} is blocked without being the accepted PL03 architectural boundary')
    for required in ('FD03', 'ME01', 'SL01'):
        if rows.get(required, [None, None, 'missing'])[2] != 'done':
            errors.append(f'mandatory prerequisite {required} is not done')
    if rows.get('WM02', [None, None, 'missing'])[2] != 'blocked-manual':
        errors.append('WM02 is not blocked-manual with the committed manual validation kit')
    elif 'docs/platform-validation.md' not in rows['WM02'][4] and 'validation kit' not in rows['WM02'][4]:
        errors.append('WM02 notes do not identify the manual validation kit evidence')
    if not Path('docs/platform-validation.md').is_file():
        errors.append('docs/platform-validation.md is missing')
    else:
        import subprocess
        tracked = subprocess.run(['git', 'ls-files', '--error-unmatch', 'docs/platform-validation.md'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if tracked.returncode != 0:
            errors.append('docs/platform-validation.md is not tracked in git')
    if rows.get('PL03', [None, None, 'missing'])[2] != 'blocked':
        errors.append('PL03 is not the documented terminal architectural-boundary row')
    elif 'kernel-mode WFP callout' not in rows['PL03'][4] and 'architectural boundary' not in rows['PL03'][4]:
        errors.append('PL03 notes lack precise architectural-boundary evidence')
elif gate_row in ('CB06', 'CB07'):
    if rows.get('QL06', [None, None, 'missing'])[2] != 'done':
        errors.append('QL06 project-final baseline is not done')
    if gate_row not in rows:
        errors.append(f'{gate_row} row is missing')
    elif rows[gate_row][2] not in ('verify', 'finalize', 'in_progress'):
        errors.append(f"{gate_row} has unexpected verification-time status {rows[gate_row][2]!r}")
    catalog_rows = sorted(task_id for task_id in rows if task_id.startswith('CB'))
    if len(catalog_rows) < 2:
        errors.append('catalog task rows are missing')
    for task_id in catalog_rows:
        if task_id != gate_row and rows[task_id][2] != 'done':
            errors.append(f'catalog prerequisite {task_id} is {rows[task_id][2]}, not done')
    for required_doc in ('docs/catalog-contributing.md', 'docs/catalog-final-report.md'):
        if not Path(required_doc).is_file():
            errors.append(f'{required_doc} is missing')
    for artifact in ('crates/snm-app/assets/catalog.sqlite', 'crates/snm-app/assets/catalog-ccbysa.sqlite'):
        if not Path(artifact).is_file():
            errors.append(f'{artifact} is missing')
    if not Path('.devin/check-catalog-final.sh').is_file():
        errors.append('.devin/check-catalog-final.sh is missing')
    if gate_row == 'CB07' and rows.get('RL102', [None, None, 'missing'])[2] != 'pending':
        errors.append(f"RL102 must remain pending during the CB07 closeout gate, not {rows.get('RL102', [None, None, 'missing'])[2]!r}")
elif gate_row == 'RL102':
    if 'RL102' not in rows:
        errors.append('RL102 row is missing')
    elif rows['RL102'][2] not in ('verify', 'finalize', 'in_progress'):
        errors.append(f"RL102 has unexpected verification-time status {rows['RL102'][2]!r}")
    for task_id, cells in sorted(rows.items()):
        if task_id == 'RL102':
            continue
        status = cells[2]
        if status in ('pending', 'in_progress', 'verify', 'finalize'):
            errors.append(f'release prerequisite {task_id} is non-terminal ({status})')
        elif status == 'blocked-manual' and task_id != 'WM02':
            errors.append(f'{task_id} is blocked-manual, but only WM02 may use that state')
        elif status == 'blocked' and task_id != 'PL03':
            errors.append(f'{task_id} is blocked without being the accepted PL03 architectural boundary')
        elif status not in ('done', 'blocked', 'blocked-manual'):
            errors.append(f'release prerequisite {task_id} has unrecognized status {status!r}')
    for required in ('QL06', 'CB07', 'TI-R', 'PF02', 'PF03', 'PF04', 'PF05', 'PF06', 'PF07'):
        if rows.get(required, [None, None, 'missing'])[2] != 'done':
            errors.append(f'mandatory release prerequisite {required} is not done')
    if rows.get('WM02', [None, None, 'missing'])[2] != 'blocked-manual':
        errors.append('WM02 is not blocked-manual with the committed manual validation kit')
    elif 'docs/platform-validation.md' not in rows['WM02'][4] and 'validation kit' not in rows['WM02'][4]:
        errors.append('WM02 notes do not identify the manual validation kit evidence')
    if rows.get('PL03', [None, None, 'missing'])[2] != 'blocked':
        errors.append('PL03 is not the documented terminal architectural-boundary row')
    elif 'kernel-mode WFP callout' not in rows['PL03'][4] and 'architectural boundary' not in rows['PL03'][4]:
        errors.append('PL03 notes lack precise architectural-boundary evidence')
    for required_path in (
        'docs/platform-validation.md',
        'docs/catalog-contributing.md',
        'docs/catalog-final-report.md',
        'docs/threat-feed-research.md',
        '.github/workflows/release.yml',
        '.devin/check-catalog-final.sh',
        '.devin/check-release-readiness.sh',
        'crates/snm-app/assets/catalog.sqlite',
        'crates/snm-app/assets/catalog-ccbysa.sqlite',
    ):
        if not Path(required_path).is_file():
            errors.append(f'{required_path} is missing')
else:
    errors.append(f'unsupported gate row {gate_row}')
if errors:
    print('queue preflight: FAIL')
    for error in errors:
        print('-', error)
    sys.exit(1)
print('queue preflight: PASS')
print('terminal rows:', sum(1 for cells in rows.values() if cells[2] in ('done', 'blocked', 'blocked-manual')))
if gate_row == 'QL06':
    print('accepted terminal exceptions: PL03=blocked architectural boundary; WM02=blocked-manual validation kit')
    print('QL06 is the only non-terminal requirement row')
elif gate_row == 'RL102':
    print('accepted terminal exceptions: PL03=blocked architectural boundary; WM02=blocked-manual validation kit')
    print('release-final scope: every row except active RL102 is terminal; all CB, TI-R, and PF02-PF07 prerequisites are done')
    print('RL102 is the only row permitted to tag/release v1.0.2 after this validation passes')
else:
    print(f'catalog-final scope: every CB row except active {gate_row} is done; later non-catalog rows may remain pending')
    print('QL06 is the completed project-final baseline reused by this catalog-scope gate')
    if gate_row == 'CB07':
        print('CB07 is a catalog/security-batch closeout only; RL102 remains the only release/tag row')
PY
preflight_rc=$?
set -e
cat "$STEP_DIR/00-queue-preflight.log"
[ "$preflight_rc" -eq 0 ] || fail_before_steps "queue preflight failed"
printf '| queue prerequisite preflight | PASS | 0 |\n' >>"$REPORT"

# Formatting, host compile check, and complete workspace tests. These are
# unconditional in both gate modes even though these rows often change only automation.
run_step "cargo fmt --check" \
    "$CAPPED" cargo fmt --check
run_step "cargo check --workspace" \
    "$CAPPED" cargo check --workspace
run_step "cargo test --workspace --no-fail-fast" \
    "$CAPPED" cargo test --workspace --no-fail-fast

if [ "$GATE_ROW" = "CB06" ] || [ "$GATE_ROW" = "CB07" ] || [ "$GATE_ROW" = "RL102" ]; then
    run_step "catalog static final consistency gate" \
        "$CAPPED" ./.devin/check-catalog-final.sh
    run_step "catalog process lookup cache-miss budget" \
        "$CAPPED" cargo test -p snm-app --lib process_lookup_cache_misses_measure_below_one_millisecond -- --ignored --nocapture --test-threads=1
    run_step "metadata worker cache-miss budget" \
        "$CAPPED" cargo test -p snm-app --lib linux_metadata_worker_cache_misses_measure_below_twenty_milliseconds_per_app -- --ignored --nocapture --test-threads=1
    require_output "catalog static final consistency gate" '^catalog-final: PASS$' \
        "catalog static consistency gate did not print explicit PASS evidence"
    require_output "catalog process lookup cache-miss budget" 'CB06 catalog process lookup cache-miss evidence' \
        "process lookup cache-miss budget did not print measurement evidence"
    require_output "metadata worker cache-miss budget" 'CB06 Linux metadata worker cache-miss evidence' \
        "metadata worker cache-miss budget did not print measurement evidence"
fi

if [ "$GATE_ROW" = "RL102" ]; then
    run_step "release metadata workflow notes readiness" \
        "$CAPPED" ./.devin/check-release-readiness.sh
    require_output "release metadata workflow notes readiness" '^release-readiness: PASS$' \
        "release readiness gate did not print explicit PASS evidence"
fi

# Windows cross-target compile evidence. Tray/platform code changed during
# the continuation rows, so snm-app is included in addition to the mandatory
# firewall and daemon crates. The temporary user-local MinGW root is never
# installed system-wide; if it is absent, the gate fails rather than silently
# narrowing the required cross-target evidence.
MINGW_CC=${SNM_MINGW_CC:-}
if [ -z "$MINGW_CC" ]; then
    if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
        MINGW_CC=$(command -v x86_64-w64-mingw32-gcc)
    elif [ -x /tmp/snm-mingw-root/usr/bin/x86_64-w64-mingw32-gcc-posix ]; then
        MINGW_CC=/tmp/snm-mingw-root/usr/bin/x86_64-w64-mingw32-gcc-posix
    fi
fi
[ -n "$MINGW_CC" ] && [ -x "$MINGW_CC" ] || fail_before_steps "no usable x86_64-w64-mingw32 gcc for required Windows cross-checks"
MINGW_AR=${SNM_MINGW_AR:-}
if [ -z "$MINGW_AR" ]; then
    mingw_dir=$(dirname -- "$MINGW_CC")
    if [ -x "$mingw_dir/x86_64-w64-mingw32-ar" ]; then
        MINGW_AR="$mingw_dir/x86_64-w64-mingw32-ar"
    elif command -v x86_64-w64-mingw32-ar >/dev/null 2>&1; then
        MINGW_AR=$(command -v x86_64-w64-mingw32-ar)
    fi
fi
windows_env=(env "CC_x86_64_pc_windows_gnu=$MINGW_CC")
if [ -n "$MINGW_AR" ] && [ -x "$MINGW_AR" ]; then
    windows_env+=("AR_x86_64_pc_windows_gnu=$MINGW_AR")
fi
printf 'using Windows cross C compiler: %s\n' "$MINGW_CC" | tee "$STEP_DIR/windows-toolchain.log"

run_step "cargo check -p snm-fw --target x86_64-pc-windows-gnu" \
    "$CAPPED" "${windows_env[@]}" cargo check -p snm-fw --target x86_64-pc-windows-gnu
run_step "cargo check -p snm-daemon --target x86_64-pc-windows-gnu" \
    "$CAPPED" "${windows_env[@]}" cargo check -p snm-daemon --target x86_64-pc-windows-gnu
run_step "cargo check -p snm-app --target x86_64-pc-windows-gnu" \
    "$CAPPED" "${windows_env[@]}" cargo check -p snm-app --target x86_64-pc-windows-gnu

# TL02 added the tls-inspection Cargo feature. Make both sides explicit in
# the final audit even though the default workspace steps already exercise the
# feature-on compilation and test corpus.
run_step "TLS feature-on daemon check" \
    "$CAPPED" cargo check -p snm-daemon --features tls-inspection
run_step "cargo check -p snm-daemon --no-default-features" \
    "$CAPPED" cargo check -p snm-daemon --no-default-features
run_step "TLS feature-off focused tests" \
    "$CAPPED" cargo test -p snm-daemon --no-default-features feature_off -- --nocapture --test-threads=1

# Release executable, all quality gates, explicit namespace acceptance,
# reduced-width GUI smoke, and final performance evidence.
run_step "cargo build --release" \
    "$CAPPED" cargo build --release
run_step ".devin/quality-gate.sh" \
    "$CAPPED" ./.devin/quality-gate.sh
run_step "daemon Linux namespace integration suite" \
    "$CAPPED" ./.devin/test-daemon-netns.sh
run_step "firewall Linux namespace integration tests" \
    "$CAPPED" cargo test -p snm-fw --lib namespace -- --nocapture --test-threads=1
require_no_skip_output "firewall Linux namespace integration tests" 'skipping .*namespace test'
run_step "DNS bypass Linux namespace integration test" \
    "$CAPPED" cargo test -p snm-fw --lib dns_bypass_netns_rules_refuse_unmarked_dns_and_exempt_marked_traffic -- --nocapture --test-threads=1
require_no_skip_output "DNS bypass Linux namespace integration test" 'skipping .*namespace test'
run_step "LAN discovery namespace integration test" \
    "$CAPPED" ./.devin/test-lan-discovery-netns.sh
require_no_skip_output "LAN discovery namespace integration test" '^SKIP:'
run_step "reduced-width Scorecard release GUI smoke" \
    "$CAPPED" ./.devin/gui-smoke-scorecard.sh "$ROOT/.devin/verification/$ROW_SLUG-gui"
run_step "scorecard release benchmark" \
    "$CAPPED" cargo test -p snm-app --release --lib scorecard_benchmark_scores_ten_thousand_items_under_budget -- --ignored --nocapture --test-threads=1
run_step "adblock ignored release benchmark acceptance test" \
    "$CAPPED" cargo test -p snm-core --release --lib compiled_index_release_performance_300k_domains -- --ignored --nocapture --test-threads=1
run_step "adblock compiled-index release benchmark" \
    "$CAPPED" cargo run --release -p snm-core --example filter_benchmark -- 1000000 50000 mapped

FINISHED=$(date -Is)
ELAPSED=$(( $(date +%s) - START_EPOCH ))
app_size=$(stat -c %s target/release/spacenetmon)
daemon_size=$(stat -c %s target/release/spacenetmond)
pack_size=$(stat -c %s crates/snm-app/assets/icons/icons.pack)
baseline=38646264
delta=$((app_size - baseline))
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
    print('aggregate unavailable')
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

append_report <<REPORT_SUMMARY

## Release artifact sizes

| Artifact | Bytes |
|---|---:|
| target/release/spacenetmon | $app_size |
| target/release/spacenetmond | $daemon_size |
| crates/snm-app/assets/icons/icons.pack | $pack_size |

Release GUI change from the recorded pre-SC01 PF01 baseline (38,646,264 bytes): $delta bytes.

## Workspace test result lines

$workspace_test_summary

\`\`\`text
$(grep -h '^test result:' "${STEP_LOGS[cargo test --workspace --no-fail-fast]}" 2>/dev/null || echo 'no test-result lines captured')
\`\`\`

## Quality-gate report summaries

\`\`\`text
STATIC: $(grep -m1 '^- result:' .devin/STATIC.md 2>/dev/null || echo missing)
LEAKS package results: $(grep '^- result:' .devin/LEAKS.md 2>/dev/null | tr '\n' ' '; echo)
CPU: $(grep -E '^- (average cpu|growth:|peak RSS|RSS growth|result:)' .devin/CPU.md 2>/dev/null | tr '\n' ' '; echo)
SECURITY: $(grep -m1 '^- result:' .devin/SECURITY.md 2>/dev/null || echo missing)
\`\`\`

## Namespace and GUI smoke summaries

\`\`\`text
daemon summary:
$(grep -hE 'daemon-netns-summary' "${STEP_LOGS[daemon Linux namespace integration suite]}" 2>/dev/null || echo 'no daemon namespace summary captured')

daemon individual results:
$(grep -hE '^(==> netns_|<== (PASS|FAIL).*: netns_)' "${STEP_LOGS[daemon Linux namespace integration suite]}" 2>/dev/null || echo 'no daemon namespace individual results captured')

firewall/DNS-bypass test result lines:
$(grep -hE '^(test .*namespace.*(ok|FAILED)|test result:|test .*dns_bypass_netns_.*(ok|FAILED))' "${STEP_LOGS[firewall Linux namespace integration tests]}" "${STEP_LOGS[DNS bypass Linux namespace integration test]}" 2>/dev/null || echo 'no firewall namespace result lines captured')

LAN/GUI evidence:
$(grep -hE 'LAN discovery namespace test|gui-smoke-scorecard: PASS|window geometry|click target|screenshot:|tab-strip changed pixels|content-difference' "${STEP_LOGS[LAN discovery namespace integration test]}" "${STEP_LOGS[reduced-width Scorecard release GUI smoke]}" 2>/dev/null || echo 'no LAN/GUI summary lines captured')
\`\`\`

## Benchmark evidence

\`\`\`text
scorecard:
$(grep -hE 'scorecard benchmark:|^test result:' "${STEP_LOGS[scorecard release benchmark]}" 2>/dev/null || echo 'no scorecard benchmark output captured')

adblock ignored acceptance benchmark:
$(grep -hE 'parsed .* rules in .*compiled in|^test result:' "${STEP_LOGS[adblock ignored release benchmark acceptance test]}" 2>/dev/null || echo 'no ignored adblock benchmark output captured')

adblock compiled index:
$(sed -n '/^fixture:/,$p' "${STEP_LOGS[adblock compiled-index release benchmark]}" 2>/dev/null || echo 'no adblock benchmark output captured')

Ignored encrypted-DNS/GeoIP download tests are network-dependent utility tests, not required offline release benchmarks, and are intentionally outside this final gate.
\`\`\`

REPORT_SUMMARY

if [ "$GATE_ROW" = "CB06" ] || [ "$GATE_ROW" = "CB07" ] || [ "$GATE_ROW" = "RL102" ]; then
    append_report <<REPORT_CATALOG_SECTION

## Catalog final evidence

The process/metadata cache-miss measurements reuse the production budget tests introduced by CB06; their test-output labels retain \`CB06\` as the introducing row even when this report is generated for CB07 or RL102.

\`\`\`text
static consistency:
$(grep -h '^catalog-final:' "${STEP_LOGS[catalog static final consistency gate]}" 2>/dev/null || echo 'no catalog static output captured')

process lookup budget:
$(grep -hE 'CB06 catalog process lookup|^test result:' "${STEP_LOGS[catalog process lookup cache-miss budget]}" 2>/dev/null || echo 'no process lookup budget output captured')

metadata worker budget:
$(grep -hE 'CB06 Linux metadata worker|^test result:' "${STEP_LOGS[metadata worker cache-miss budget]}" 2>/dev/null || echo 'no metadata worker budget output captured')
\`\`\`
REPORT_CATALOG_SECTION
fi

if [ "$GATE_ROW" = "RL102" ]; then
    append_report <<REPORT_RELEASE_SECTION

## Release readiness evidence

This release-final gate validates release metadata, workflow syntax/shape, embedded release-note evidence, exact catalog artifact identity, and TI-R report-only boundaries before any tag exists. It deliberately performs no tag, push, GitHub release publication, asset download, or merge; those live release operations and their evidence remain finalize-phase requirements after this validation passes.

\`\`\`text
$(cat "${STEP_LOGS[release metadata workflow notes readiness]}" 2>/dev/null || echo 'no release readiness output captured')
\`\`\`
REPORT_RELEASE_SECTION
fi

append_report <<REPORT_COMPLETION

## Completion

- finished: $FINISHED
- elapsed seconds: $ELAPSED
- Windows cross C compiler: $MINGW_CC
- cgroup memory peak while final gate was active: $cgroup_peak_mib
- result: PASS
REPORT_COMPLETION

echo
echo "final-quality-gate: PASS; report: $REPORT"
cat "$REPORT"
