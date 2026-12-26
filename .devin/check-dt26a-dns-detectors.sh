#!/usr/bin/env bash
# Read-only row gate for the pure DNS analysis-helper slice.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT" || exit 1

fail() {
    echo "dt26a-dns-detectors: FAIL: $*" >&2
    exit 1
}

MODULE=crates/snm-app/src/assistant/dns_detectors.rs
[ -f "$MODULE" ] || fail "$MODULE is missing"
grep -q '^pub mod dns_detectors;$' crates/snm-app/src/assistant/mod.rs \
    || fail "assistant module does not register dns_detectors"
grep -q 'pub use dns_detectors::' crates/snm-app/src/assistant/mod.rs \
    || fail "assistant module does not re-export the pure helper API"

if grep -En 'PB-[A-Z][0-9]|(^|[^A-Za-z0-9])Y0[1-6]([^A-Za-z0-9]|$)' "$MODULE" >/dev/null; then
    fail "pure detector module references forbidden card identifiers"
fi
if grep -En 'rusqlite|snm_core|std::net|TcpStream|UdpSocket|thread::|std::thread|ipc' "$MODULE" >/dev/null; then
    fail "pure detector module appears to use storage, network, threading, or daemon interfaces"
fi

for required in \
    shannon_entropy_bits \
    ascii_case_insensitive_levenshtein \
    long_name_counts_by_app \
    unusual_query_type_counts_by_app \
    failing_name_counts \
    random_looking_name_counts_by_app \
    blocked_lookup_ratios_by_app \
    look_alike_service_match; do
    grep -q "pub fn $required" "$MODULE" || fail "missing public pure helper $required"
done

for unchanged in \
    crates/snm-app/src/assistant/playbooks \
    crates/snm-app/src/assistant/threats_dns_network_tls.rs \
    crates/snm-app/src/assistant/rules_policy.rs \
    crates/snm-app/src/assistant/catalog.rs \
    crates/snm-app/src/assistant/baseline_purpose.rs \
    crates/snm-app/src/assistant/facts.rs \
    crates/snm-app/src/assistant/ui_glue.rs \
    crates/snm-app/src/assistant/thresholds.rs; do
    if ! git diff --quiet HEAD -- "$unchanged"; then
        fail "$unchanged changed even though this row must not wire evaluators or cards"
    fi
done
if [ -n "$(git ls-files --others --exclude-standard -- crates/snm-app/src/assistant/playbooks)" ]; then
    fail "untracked playbook files are present"
fi

grep -q 'not wired into review evaluation' docs/assistant.md \
    || fail "assistant documentation does not disclose the no-wiring boundary"
grep -q 'result strings `blocked` or `forwarded`' docs/assistant-fact-report.md \
    || fail "fact report does not record exact resolver result evidence"
grep -q 'pure DNS analysis helpers with no evaluator wiring' docs/assistant-coverage-report.md \
    || fail "coverage report does not disclose the pure-helper coverage boundary"

echo "dt26a-dns-detectors: PASS"
