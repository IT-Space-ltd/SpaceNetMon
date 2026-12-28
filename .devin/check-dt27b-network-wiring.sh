#!/usr/bin/env bash
# Read-only row gate for DT27b network/device evaluator wiring.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT" || exit 1

fail() {
    echo "dt27b-network-wiring: FAIL: $*" >&2
    exit 1
}

EVALUATOR=crates/snm-app/src/assistant/threats_dns_network_tls.rs
FACTS=crates/snm-app/src/assistant/facts.rs
THRESHOLDS=crates/snm-app/src/assistant/thresholds.rs
HISTORY=crates/snm-app/src/assistant/network_history.rs
PANEL=crates/snm-app/src/assistant_panel.rs
UI=crates/snm-app/src/assistant/ui_glue.rs
SETTINGS=crates/snm-app/src/assistant/settings.rs

for file in "$EVALUATOR" "$FACTS" "$THRESHOLDS" "$HISTORY" "$PANEL" "$UI" "$SETTINGS"; do
    [ -f "$file" ] || fail "$file is missing"
done

for kind in PB-K01 PB-K02 PB-K03 PB-K04 PB-N26 PB-N27 PB-N28; do
    count=$(grep -F -o "\"$kind\"" "$EVALUATOR" | wc -l)
    [ "$count" -ge 1 ] || fail "$kind is not constructed in the evaluator"
done
grep -q 'evaluate_network_device_batch3(snapshot, context.sensitivity, &mut findings);' "$EVALUATOR" \
    || fail "network/device batch-3 evaluator is not registered"
grep -q 'start_time_known=false' "$EVALUATOR" \
    || fail "PB-K01 exact-start-time unavailable boundary is not explicit"
grep -q 'if sensitivity == AssistantSensitivity::High' "$EVALUATOR" \
    || fail "PB-K04 High-sensitivity gate is missing"
grep -q 'live_connection_counting_is_complete' "$EVALUATOR" \
    || fail "bounded live-connection completeness gate is missing"
grep -q 'A MAC-matched rule can retain old IP text as a creation-time' "$EVALUATOR" \
    || fail "PB-N27 MAC-match/IP-snapshot distinction is missing"

for constant in \
    'LONG_OPEN_CONNECTION_THRESHOLD_MS: i64 = 24 \* 60 \* 60 \* 1000' \
    'PARALLEL_CONNECTIONS_THRESHOLD: i64 = 100' \
    'NO_RECORDED_NAME_DISTINCT_THRESHOLD: i64 = 5' \
    'DEVICE_NOT_SEEN_THRESHOLD_MS: i64 = 30 \* 24 \* 60 \* 60 \* 1000'; do
    grep -Eq "pub const $constant;" "$THRESHOLDS" || fail "missing exact centralized threshold $constant"
done

grep -q 'pub const MAX_COLLECTED_LIVE_CONNECTIONS: usize = 2_048;' "$FACTS" \
    || fail "live-connection fact bound changed or is missing"
grep -q 'pub const MAX_COLLECTED_NETWORK_ACTIVE_CONNECTIONS: usize = 2_048;' "$FACTS" \
    || fail "active-connection fact bound changed or is missing"
grep -q 'pub const MAX_COLLECTED_DEVICE_TRANSITIONS: usize = 500;' "$FACTS" \
    || fail "device-transition fact bound changed or is missing"
grep -q 'pub const MAX_COLLECTED_DNS_CACHE_IPS: usize = 5_000;' "$FACTS" \
    || fail "DNS-cache fact bound changed or is missing"
grep -q 'exact_start_time_unix_ms' "$FACTS" \
    || fail "explicit optional exact socket-start fact is missing"
grep -q 'network_active_connection' "$FACTS" \
    || fail "active-connection fact projection is missing"
grep -q 'network_device_transition' "$FACTS" \
    || fail "device-transition fact projection is missing"
grep -q 'dns_cache_entry' "$FACTS" \
    || fail "DNS-cache presence projection is missing"

grep -q 'NetworkHistoryActiveConnection' "$HISTORY" \
    || fail "Store B ingestor active-connection snapshot is missing"
grep -q 'NetworkHistoryDeviceTransition' "$HISTORY" \
    || fail "Store B device-transition capture is missing"
grep -q 'never the kernel socket creation time' "$HISTORY" \
    || fail "first-observation timestamp honesty note is missing"
grep -q 'live_connection_review_batch' "$PANEL" \
    || fail "existing review request does not copy bounded live socket rows"
grep -q 'exact_start_time_unix_ms: None' "$PANEL" \
    || fail "UI wiring must leave unavailable socket start time as None"
grep -q 'snapshot.active_connections = request.network_history_active_connections.clone();' "$UI" \
    || fail "review worker does not merge active-connection runtime evidence"
grep -q 'snapshot.device_transitions = request.network_history_device_transitions.clone();' "$UI" \
    || fail "review worker does not merge device-transition runtime evidence"
grep -q 'SELECT ip FROM dns_cache ORDER BY ip LIMIT ?1' "$UI" \
    || fail "review worker does not preload bounded DNS-cache presence keys"
grep -q 'if id == "PB-N27"' "$SETTINGS" \
    || fail "PB-N27 does not use the Rules group required by its approved card"

if git diff --quiet HEAD -- crates/snm-dns crates/snm-daemon crates/snm-core; then
    :
else
    fail "daemon/resolver/core files changed even though DT27b forbids daemon or IPC changes"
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
    git diff --quiet HEAD -- "$locked" || fail "$locked changed; DT27b must not alter approved card bytes"
done

grep -q 'production rows carry `start_time_known=false`' docs/assistant.md \
    || fail "assistant documentation does not disclose the PB-K01 unavailable-start boundary"
grep -q 'MAC-matched forwarded-device rules do not fire PB-N27' docs/assistant.md \
    || fail "assistant documentation does not disclose the PB-N27 MAC-match boundary"
grep -q 'DT27b network/device wiring verification' docs/assistant-fact-report.md \
    || fail "fact report is missing the DT27b evidence section"
grep -q '| PB-N28 | Network | batch 3 | Device not seen for a long time | implemented |' docs/assistant-coverage-report.md \
    || fail "coverage report does not count PB-N28 as implemented"

echo "dt27b-network-wiring: PASS"
