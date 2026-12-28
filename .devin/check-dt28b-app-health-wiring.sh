#!/usr/bin/env bash
# Read-only row gate for DT28b app-health evaluator wiring.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT" || exit 1

fail() {
    echo "dt28b-app-health-wiring: FAIL: $*" >&2
    exit 1
}

EVALUATOR=crates/snm-app/src/assistant/app_health.rs
DETECTORS=crates/snm-app/src/assistant/app_health_detectors.rs
FACTS=crates/snm-app/src/assistant/facts.rs
THRESHOLDS=crates/snm-app/src/assistant/thresholds.rs
HISTORY=crates/snm-app/src/assistant/status_history.rs
PANEL=crates/snm-app/src/assistant_panel.rs
UI=crates/snm-app/src/assistant/ui_glue.rs
SETTINGS=crates/snm-app/src/assistant/settings.rs
CAPTURE=crates/snm-app/src/capture.rs
CATALOG=crates/snm-app/src/catalog.rs
GEO=crates/snm-app/src/geo.rs

for file in "$EVALUATOR" "$DETECTORS" "$FACTS" "$THRESHOLDS" "$HISTORY" "$PANEL" "$UI" "$SETTINGS" "$CAPTURE" "$CATALOG" "$GEO"; do
    [ -f "$file" ] || fail "$file is missing"
done

grep -q '^pub mod app_health;$' crates/snm-app/src/assistant/mod.rs \
    || fail "assistant module does not register app_health"
for kind in PB-H01 PB-H02 PB-H03 PB-H04 PB-H05 PB-H06; do
    grep -F -q "\"$kind\"" "$EVALUATOR" || fail "$kind is not constructed in the app-health evaluator"
done
for registration in \
    'evaluate_capture_health(snapshot, &mut findings);' \
    'evaluate_geoip_age(snapshot, context.sensitivity, &mut findings);' \
    'evaluate_catalog_build_age(snapshot, context.sensitivity, &mut findings);' \
    'evaluate_assistant_storage(snapshot, context.sensitivity, &mut findings);' \
    'evaluate_integrity_failure(snapshot, context.sensitivity, &mut findings);' \
    'evaluate_data_drive_space(snapshot, context.sensitivity, &mut findings);'; do
    grep -q "$registration" "$EVALUATOR" || fail "missing evaluator registration: $registration"
done
for helper in \
    assess_capture_health \
    assess_file_age \
    assess_version_build_age \
    assess_storage_ratio \
    assess_integrity_check \
    assess_free_space; do
    grep -q "$helper" "$EVALUATOR" || fail "DT28b evaluator does not reuse pure helper $helper"
done
if grep -En 'std::thread|thread::spawn|TcpStream|UdpSocket|ureq|reqwest' "$EVALUATOR" >/dev/null; then
    fail "app-health evaluator appears to add a thread or network path"
fi

for constant in \
    'GEOIP_DATABASE_OLDER_THAN_MS: i64 = 180 \* 24 \* 60 \* 60 \* 1000' \
    'CATALOG_BUILD_OLDER_THAN_MS: i64 = 180 \* 24 \* 60 \* 60 \* 1000' \
    'ASSISTANT_DATA_NEAR_LIMIT_PERCENT: i64 = 90' \
    'LOW_DISK_SPACE_THRESHOLD_BYTES: i64 = 500_000_000' \
    'INTEGRITY_CHECK_INTERVAL_MS: i64 = 7 \* 24 \* 60 \* 60 \* 1000'; do
    grep -Eq "pub const $constant;" "$THRESHOLDS" || fail "missing exact centralized threshold $constant"
done
grep -q 'scale_direct' "$EVALUATOR" || fail "direct sensitivity scaling is missing"
grep -q 'scale_inverse' "$EVALUATOR" || fail "inverse sensitivity scaling is missing"

for fact in \
    capture_available \
    kernel_dropped_packets \
    interface_dropped_packets \
    geoip_file_state \
    geoip_file_timestamp \
    catalog_build_state \
    catalog_build_timestamp \
    assistant_used_bytes \
    assistant_limit_bytes \
    data_dir_free_bytes; do
    grep -q "\"$fact\"" "$FACTS" || fail "missing app-health fact projection $fact"
done
grep -q 'FactSource::AppHealth' "$FACTS" || fail "typed AppHealth fact source is missing"
grep -q 'status.integrity_check.state' "$FACTS" || fail "integrity state fact projection is missing"
grep -q 'status.integrity_check.checked_at_ms' "$FACTS" || fail "integrity timestamp fact projection is missing"

grep -q 'pub capture_active: Option<bool>' "$CAPTURE" || fail "typed capture availability evidence is missing"
grep -q 'kernel_stats_available' "$PANEL" || fail "review request does not gate drop counters on stats availability"
grep -q 'scan_in_progress' "$PANEL" || fail "review request does not carry scan busy evidence"
grep -q 'scorecard_in_progress' "$PANEL" || fail "review request does not carry scorecard busy evidence"
grep -q 'default_country_database_path' "$PANEL" || fail "corrupt-existing GeoIP candidate fallback is not wired"
grep -q 'pub fn default_country_database_path' "$GEO" || fail "GeoIP metadata candidate helper is missing"
grep -q 'pub fn country_database_path' "$GEO" || fail "opened GeoIP database path evidence is missing"

grep -q 'primary_catalog_build_date_evidence' "$CATALOG" || fail "catalog build-date evidence reader is missing"
grep -q 'SELECT value FROM meta WHERE key=?1' "$CATALOG" || fail "catalog metadata read is not read-only meta evidence"
grep -q 'build_date' "$CATALOG" || fail "catalog build_date metadata is not read"
grep -q 'catalog_version' "$CATALOG" || fail "catalog_version date fallback is not read"

grep -q 'PRAGMA quick_check' "$EVALUATOR" || fail "bounded quick_check implementation is missing"
grep -q 'startup_trigger' "$EVALUATOR" || fail "startup suppression input is missing"
grep -q '!app_idle' "$EVALUATOR" || fail "idle-only cadence gate is missing"
grep -q 'latest_integrity_check' "$HISTORY" || fail "Store A latest-integrity accessor is missing"
grep -q 'record_integrity_check_result' "$HISTORY" || fail "Store A integrity writer is missing"
grep -q 'flush_status_history_now' "$EVALUATOR" || fail "weekly integrity row is not durably force-flushed"
grep -q 'perform_due_integrity_check' "$UI" || fail "review worker does not invoke the integrity cadence"
grep -q 'matches!(request.trigger, AssistantReviewTrigger::Startup)' "$UI" || fail "startup trigger is not passed to the cadence gate"
grep -q 'assistant_logical_size_bytes' "$UI" || fail "Assistant logical-size evidence is not wired"
grep -q 'data_folder_free_bytes' "$UI" || fail "free-space evidence is not wired"
grep -q 'evaluate_app_health' "$UI" || fail "app-health evaluator is not registered in review evaluation"

grep -q 'matches!(kind, "PB-H01" | "PB-H05" | "PB-H06")' "$SETTINGS" \
    || fail "owner-approved always-show Hygiene exception is missing"
grep -q 'PRAGMA quick_check` runs at most once every seven days' docs/assistant.md \
    || fail "assistant documentation does not disclose the weekly idle quick_check cadence"
grep -q 'DT28b app-health wiring verification' docs/assistant-fact-report.md \
    || fail "fact report is missing the DT28b evidence section"
grep -q '| PB-H06 | Hygiene | batch 3 | Low disk space | implemented |' docs/assistant-coverage-report.md \
    || fail "coverage report does not count PB-H06 as implemented"

if git diff --quiet HEAD -- crates/snm-dns crates/snm-daemon crates/snm-core; then
    :
else
    fail "daemon/resolver/core files changed even though DT28b forbids daemon or IPC changes"
fi
for locked in \
    crates/snm-app/src/assistant/playbooks/cards.json \
    crates/snm-app/src/assistant/playbooks/golden-renders.txt \
    crates/snm-app/src/assistant/playbooks/catalog-cards.json \
    crates/snm-app/src/assistant/playbooks/catalog-golden-renders.txt \
    crates/snm-app/src/assistant/playbooks/baseline-purpose-cards.json \
    crates/snm-app/src/assistant/playbooks/baseline-purpose-golden-renders.txt \
    crates/snm-app/src/assistant/playbooks/batch3-cards.json \
    crates/snm-app/src/assistant/playbooks/batch3-golden-renders.txt; do
    git diff --quiet HEAD -- "$locked" || fail "$locked changed; DT28b must not alter approved card bytes"
done

echo "dt28b-app-health-wiring: PASS"
