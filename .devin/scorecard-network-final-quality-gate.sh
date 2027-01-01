#!/usr/bin/env bash
# QL08 final Scorecard/Network graph quality gate. verify-task.sh executes
# this only after implementation agents exit, so rustc, Xvfb, and quality-gate
# processes never share a memory cgroup with agent memory. Every step is
# intentionally sequential; there are no shell job groups or parallel tests.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
CAPPED="$ROOT/.devin/run-capped.sh"
REPORT="$ROOT/.devin/QL08-FINAL.md"
STEP_DIR="$ROOT/.devin/verification/ql08-steps"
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
# QL08 final Scorecard and Network graph quality gate

- started: $STARTED
- host: $(uname -srmo 2>/dev/null || echo unknown)
- rustc: $(rustc --version 2>/dev/null || echo unknown)
- cargo: $(cargo --version 2>/dev/null || echo unknown)
- memory/parallelism: .devin/run-capped.sh with SNM_MEMORY_LIMIT=${SNM_MEMORY_LIMIT:-4G}, CARGO_BUILD_JOBS=1, RUST_TEST_THREADS=1 for workspace tests, sequential steps
- scope: final Scorecard/Network graph audit after SX01-SX07 and NGX01-NGX04; QL09 remains a separate later audit row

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
        append_report <<REPORT_FAIL

**FAIL:** \`$label\` exited $rc. See the full verification log and the step output above.
REPORT_FAIL
        exit "$rc"
    fi
}

# Queue state, documentation disclosure, protected approved-card bytes, and
# protected weight/band source identity are checked before expensive work.
run_step "Scorecard/network final preflight" \
    python3 ./.devin/check-scorecard-network-final.py preflight

run_step "cargo fmt --check" \
    "$CAPPED" cargo fmt --check
run_step "cargo check --workspace" \
    "$CAPPED" cargo check --workspace
run_step "cargo test --workspace --no-fail-fast" \
    env RUST_TEST_THREADS=1 "$CAPPED" cargo test --workspace --no-fail-fast
run_step "assistant playbook lint" \
    "$CAPPED" cargo run -p snm-app --bin playbook-lint
run_step "focused scorecard tests" \
    "$CAPPED" cargo test -p snm-app --lib scorecard:: -- --test-threads=1
run_step "focused network graph tests" \
    "$CAPPED" cargo test -p snm-app --lib network::graph -- --test-threads=1

# Build first so the resource gates and all three GUI harnesses exercise the
# exact release artifact reported below.
run_step "cargo build --release" \
    "$CAPPED" cargo build --release

# quality-gate.sh composes check-static.sh, check-leaks.sh, check-cpu.sh,
# the PF05 protection-idle measurement, check-security.sh, and the heavyweight
# check-coverage.sh instrumented measurement sequentially.
# The extra PF05 measurement is intentional inherited QL06/QL07 coverage and
# is reported as such rather than silently hidden.
run_step ".devin/quality-gate.sh (static/leak/CPU/PF05/security/coverage)" \
    "$CAPPED" ./.devin/quality-gate.sh

run_step "reduced-width Scorecard release GUI smoke" \
    "$CAPPED" ./.devin/gui-smoke-scorecard.sh "$ROOT/.devin/verification/ql08-scorecard-gui"
run_step "reduced-width Network graph release GUI smoke" \
    "$CAPPED" ./.devin/gui-smoke-network-graph.sh "$ROOT/.devin/verification/ql08-network-graph-gui"
run_step "populated Scorecard/Network graph scale harness" \
    "$CAPPED" ./.devin/gui-scorecard-network-scale.sh "$ROOT/.devin/verification/ql08-scale"
run_step "populated scale artifact validation" \
    python3 ./.devin/check-scorecard-network-final.py benchmark "$ROOT/.devin/verification/ql08-scale/scale-measurements.json"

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

scorecard_gui_summary=$(cat .devin/verification/ql08-scorecard-gui/evidence.txt 2>/dev/null || echo 'Scorecard GUI evidence unavailable')
graph_gui_summary=$(cat .devin/verification/ql08-network-graph-gui/evidence.txt 2>/dev/null || echo 'Network graph GUI evidence unavailable')
scale_evidence=$(cat .devin/verification/ql08-scale/evidence.txt 2>/dev/null || echo 'scale evidence unavailable')
preflight_notes=$(cat "${STEP_LOGS[Scorecard/network final preflight]}" 2>/dev/null || echo 'preflight notes unavailable')
playbook_summary=$(grep -hE 'playbook|glossary|card' "${STEP_LOGS[assistant playbook lint]}" 2>/dev/null | tail -20 || echo 'playbook lint summary unavailable')

scale_summary=$(python3 - .devin/verification/ql08-scale/scale-measurements.json <<'PYSCALE' 2>/dev/null || echo 'scale measurement summary unavailable'
import json
import sys
try:
    with open(sys.argv[1], encoding='utf-8') as handle:
        data = json.load(handle)
except OSError:
    print('scale measurement summary unavailable: missing file')
    raise SystemExit(0)
scorecard = data['scorecard']
graph = data['network_graph']
database = data['database']
sizes = database['sizes']
growth = database['growth_bytes']
counts = database.get('row_counts', {})

def memory_text(section):
    delta = section['memory_delta']
    return (
        f"RSS {delta.get('VmRSS_delta_kib')} KiB, HWM {delta.get('VmHWM_delta_kib')} KiB, "
        f"anonymous RSS {delta.get('RssAnon_delta_kib')} KiB"
    )

print('## Populated scale measurements')
print()
print('| Measurement | Result |')
print('|---|---:|')
print(f"| Scorecard rendered rows | {scorecard['rows']} |")
print(f"| Scorecard worker items (including any ambient host rows) | {scorecard['worker_items']} |")
print(f"| Scorecard scoring worker time | {scorecard['worker_ms']:.3f} ms |")
print(f"| Scorecard warm-reopen Rust table-model rebuild time | {scorecard['table_update_ms']:.3f} ms |")
print(f"| Scorecard click-to-model-publication upper bound | {scorecard['click_to_model_publication_upper_ms']:.3f} ms |")
print(f"| Scorecard click-to-visible-update upper bound | {scorecard['click_to_visible_update_upper_ms']:.3f} ms |")
if scorecard.get('post_update_rendered_frame_upper_ms') is not None:
    print(f"| Scorecard post-update rendered-frame upper bound | {scorecard['post_update_rendered_frame_upper_ms']:.3f} ms |")
print(f"| Scorecard whole-process memory delta | {memory_text(scorecard)} |")
print(f"| Network graph displayed nodes | {graph['displayed_nodes']} |")
print(f"| Network graph layout-worker time | {graph['layout_ms']:.3f} ms |")
print(f"| Network graph first populated model update | {graph['first_populated_update_ms']:.3f} ms |")
print(f"| Network graph collector-driven populated updates observed | {graph['update_count_observed']} |")
print(f"| Network graph update mean/max | {graph['update_mean_ms']:.3f} ms / {graph['update_max_ms']:.3f} ms |")
print(f"| Network graph click-to-model-publication upper bound | {graph['click_to_model_publication_upper_ms']:.3f} ms |")
print(f"| Network graph click-to-visible-update upper bound | {graph['click_to_visible_update_upper_ms']:.3f} ms |")
if graph.get('post_update_rendered_frame_upper_ms') is not None:
    print(f"| Network graph post-update rendered-frame upper bound | {graph['post_update_rendered_frame_upper_ms']:.3f} ms |")
print(f"| Network graph whole-process memory delta | {memory_text(graph)} |")
retention = database.get('network_device_retention', {})
if retention:
    print(
        f"| Network device fixture rows seeded/retained | "
        f"{retention.get('seeded_fixture_rows')} / {retention.get('final_fixture_rows')} |"
    )
    print(
        f"| Network device final rows/runtime capacity | "
        f"{retention.get('final_total_rows')} / {retention.get('runtime_inventory_capacity')} |"
    )
    print(
        f"| Network device ambient/this-computer rows in final table | "
        f"{retention.get('final_nonfixture_rows')} |"
    )
print()
print('### Database size growth (SQLite physical/allocated bytes)')
print()
print('| Scope | Baseline physical | Fixture-seeded physical | Final physical | Fixture-input growth | Application-generated growth | Total growth | Final allocated | Final free pages |')
print('|---|---:|---:|---:|---:|---:|---:|---:|---:|')
for scope in ('spacenetmon.db', 'user.sqlite', 'total'):
    baseline = sizes['baseline'][scope]
    seeded = sizes['seeded'][scope]
    final = sizes['final'][scope]
    fixture = growth['fixture_input'][scope]
    generated = growth['application_generated'][scope]
    total = growth['total'][scope]
    print(
        f"| {scope} | {baseline['physical_bytes']} | {seeded['physical_bytes']} | {final['physical_bytes']} | "
        f"{fixture['physical_bytes']} | {generated['physical_bytes']} | {total['physical_bytes']} | "
        f"{final['allocated_bytes']} | {final['freelist_bytes']} |"
    )
print()
print('Relevant final row counts: ' + ', '.join(f'{key}={value}' for key, value in sorted(counts.items())))
print()
print('Measurement definitions:')
print('- Scorecard render evidence is exact Rust-side table-model rebuild/publication time. The summarized table/memory measurements are warm-reopen values after initial fixture population and hidden-row release; initial cold publication also performed first-use icon/catalog/cache work and is retained in the X11 evidence. When the renderer supports the opt-in notifier, the post-update rendered-frame measurement is the first Slint AfterRendering callback after model publication; X11 wall-clock visual detection remains an upper-bound external observation. Neither is represented as a vertical-scanout guarantee. If visual sampling remains unchanged after the rendered-frame callback, click-to-visible wall clock can be dominated by the bounded polling timeout and is only a coarse loose upper bound.')
print('- Network graph update evidence separates the exact layout-worker duration from exact Rust-side model update durations; collector-driven populated updates after the click-initiated first publication are reported individually in the JSON artifact.')
print('- Memory is whole-process `/proc` RSS/HWM/anonymous-RSS delta for the integrated application, not allocator-exact memory attributable only to one feature.')
print('- Database sizes are checkpointed physical bytes including main/WAL/SHM files plus allocated/free-page accounting; application-generated growth can be zero or negative when SQLite reuses existing/free pages.')
print('- The fixture is synthetic and offline: 1000 stored connection-activity rows and 550 stored network-device rows saturate the caps. The device seed intentionally exceeds the centralized 512-device runtime inventory cap, so bounded retention is expected to evict some seeded rows while this-computer/ambient host rows occupy part of the cap; the audit validates exact saturated-cap accounting rather than impossible retention of all 550 seeds. The fixture is not physical heterogeneous-LAN or live-traffic proof.')
PYSCALE
)

append_report <<REPORT_SUMMARY

## Exact test-count summary

$workspace_test_summary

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

## Protected cards, weights, and bands

\`\`\`text
$preflight_notes
$playbook_summary
\`\`\`

The preflight hashes all three owner-approved playbook/golden pairs (the original pair plus the DT15/DT16 additions) and the current \`scorecard/factors.rs\`/\`scorecard/score.rs\` sources. QL08 therefore proves byte-for-byte that it did not alter approved card/golden files and source-for-source that it did not alter score weights or band thresholds. It does not claim those files can never change in a later separately reviewed task.

## Quality-gate report summaries

\`\`\`text
STATIC: $(grep -m1 '^- result:' .devin/STATIC.md 2>/dev/null || echo missing)
LEAKS package results: $(grep '^- result:' .devin/LEAKS.md 2>/dev/null | tr '\n' ' '; echo)
CPU: $(grep -E '^- (average cpu|growth:|peak RSS|RSS growth|result:)' .devin/CPU.md 2>/dev/null | tr '\n' ' '; echo)
SECURITY: $(grep -m1 '^- result:' .devin/SECURITY.md 2>/dev/null || echo missing)
COVERAGE: $(grep -m1 '^- result:' .devin/COVERAGE.md 2>/dev/null || echo missing)
\`\`\`

## Reduced-width GUI smoke evidence

### Scorecard smoke

\`\`\`text
$scorecard_gui_summary
\`\`\`

### Network graph smoke

\`\`\`text
$graph_gui_summary
\`\`\`

## Populated Scorecard/Network graph scale evidence

$scale_summary

### Scale harness X11 evidence

\`\`\`text
$scale_evidence
\`\`\`

Raw PNGs, JSON measurements, seed/final SQLite accounting, warmup/application logs, and per-step logs are retained in ignored \`.devin/verification/ql08-*\` storage for finalize review.

## Platform and measurement boundaries

- Linux compile/unit/Xvfb evidence only. QL08 does not claim Windows, macOS, or FreeBSD runtime validation, physical display-compositor behavior, physical heterogeneous-LAN behavior, or real tray/window-manager integration.
- Xvfb uses software rendering and no desktop window manager. Pixel/screenshot evidence proves material visible changes in this controlled environment, not every interactive path or hardware-accelerated rendering behavior.
- The scale fixture uses isolated synthetic rows/devices. Inside that throwaway data directory it suppresses the first-run GeoIP download and one-time bundled threat-feed seed so those one-time downloads/writes cannot confound the offline scale measurement. It does not alter user settings or product defaults, and passive host/network monitoring may still describe ambient host evidence honestly.
- Whole-process memory includes allocator retention, prior warmup/initial population, GUI state, Assistant/catalog/platform state, and ambient host monitoring; it is an integrated-product upper-bound measurement, not allocator-exact feature attribution.
- Scorecard internal timing is the Rust-side bounded row model rebuild/publication path. Network graph internal timing is split into layout-worker and model-update durations. Click-to-visible timings are upper-bound external observations because a process outside the compositor cannot prove the exact vertical-scanout/frame-completion instant.
- GUI evidence uses the release artifact built in this gate. Unit/source evidence covers bounded caps and deterministic behavior, while coordinate smoke does not prove every control state.

## Completion

- finished: $FINISHED
- elapsed seconds: $ELAPSED
- cgroup memory peak while final gate was active: $cgroup_peak_mib
- result: PASS
REPORT_SUMMARY

echo
echo "scorecard-network-final-quality-gate: PASS; report: $REPORT"
cat "$REPORT"
