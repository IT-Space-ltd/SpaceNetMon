#!/usr/bin/env bash
# Read-only row gate for DT26b DNS-behaviour evaluator wiring.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT" || exit 1

fail() {
    echo "dt26b-dns-wiring: FAIL: $*" >&2
    exit 1
}

EVALUATOR=crates/snm-app/src/assistant/threats_dns_network_tls.rs
FACTS=crates/snm-app/src/assistant/facts.rs
THRESHOLDS=crates/snm-app/src/assistant/thresholds.rs
PANEL=crates/snm-app/src/assistant_panel.rs
UI=crates/snm-app/src/assistant/ui_glue.rs

for file in "$EVALUATOR" "$FACTS" "$THRESHOLDS" "$PANEL" "$UI"; do
    [ -f "$file" ] || fail "$file is missing"
done

for kind in PB-Y01 PB-Y02 PB-Y03 PB-Y04 PB-Y05 PB-Y06; do
    count=$(grep -F -o "\"$kind\"" "$EVALUATOR" | wc -l)
    [ "$count" -ge 1 ] || fail "$kind is not constructed in the evaluator"
done
grep -q 'evaluate_dns_behavior(snapshot, context.sensitivity, &mut findings);' "$EVALUATOR" \
    || fail "DNS behaviour evaluator is not registered in the threats evaluator"
grep -q 'if sensitivity == AssistantSensitivity::High' "$EVALUATOR" \
    || fail "PB-Y05 High-sensitivity gate is missing"
grep -q 'query_log_mode.*!= Some("Full")' "$EVALUATOR" \
    || fail "PB-Y06 Full-query-log evidence gate is missing"
grep -q 'dns_name_is_builtin_content_network' "$EVALUATOR" \
    || fail "PB-Y04 built-in content-network exclusion is missing"

for constant in \
    'DNS_BEHAVIOR_WINDOW_MS: i64 = 10 \* 60 \* 1000' \
    'DNS_LONG_NAME_MIN_CHARS: usize = 60' \
    'DNS_LONG_NAME_DISTINCT_THRESHOLD: i64 = 20' \
    'DNS_UNUSUAL_QUERY_TYPE_THRESHOLD: i64 = 20' \
    'DNS_FAILING_LOOKUP_DISTINCT_THRESHOLD: i64 = 30' \
    'DNS_RANDOM_NAME_DISTINCT_THRESHOLD: i64 = 10' \
    'DNS_RANDOM_MAIN_LABEL_MIN_CHARS: usize = 12' \
    'DNS_RANDOM_MIN_ENTROPY_BITS_X100: i64 = 380' \
    'DNS_LOOKALIKE_MIN_LABEL_CHARS: usize = 8' \
    'DNS_MOSTLY_BLOCKED_MIN_LOOKUPS: i64 = 50' \
    'DNS_MOSTLY_BLOCKED_MIN_PERCENT: i64 = 80'; do
    grep -Eq "pub const $constant;" "$THRESHOLDS" || fail "missing exact centralized threshold $constant"
done

grep -q 'pub const MAX_COLLECTED_DNS_CATALOG_APPS: usize = 128;' "$FACTS" \
    || fail "catalog DNS application bound changed or is missing"
grep -q 'pub const MAX_DNS_CATALOG_EXPECTED_DOMAINS_PER_APP: usize = 64;' "$FACTS" \
    || fail "catalog expected-domain bound changed or is missing"
grep -q 'adblock_query_event' "$FACTS" \
    || fail "bounded per-query fact projection is missing"
grep -q 'CatalogDnsMetadataBatch' "$FACTS" \
    || fail "catalog DNS metadata batch is missing"
grep -q 'catalog_dns_metadata_for_review' "$PANEL" \
    || fail "existing review request does not construct catalog DNS metadata"
grep -q 'catalog_dns_metadata: request.catalog_dns_metadata.as_ref()' "$UI" \
    || fail "review worker does not pass catalog DNS metadata into fact collection"

if git diff --quiet HEAD -- crates/snm-dns crates/snm-daemon crates/snm-core; then
    :
else
    fail "daemon/resolver/core files changed even though DT26b forbids daemon or IPC changes"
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
    git diff --quiet HEAD -- "$locked" || fail "$locked changed; DT26b must not alter approved card bytes"
done

grep -q 'production rows using only the result strings `blocked` and `forwarded`' docs/assistant.md \
    || fail "assistant documentation does not disclose missing NXDOMAIN production evidence"
grep -q 'PB-Y06 is stricter' docs/assistant.md \
    || fail "assistant documentation does not disclose the PB-Y06 Full-log boundary"
grep -q 'DT26b DNS-behaviour wiring verification' docs/assistant-fact-report.md \
    || fail "fact report is missing the DT26b evidence section"
grep -q '| PB-Y06 | DNS | batch 3 | Application mostly blocked | implemented |' docs/assistant-coverage-report.md \
    || fail "coverage report does not count PB-Y06 as implemented"

echo "dt26b-dns-wiring: PASS"
