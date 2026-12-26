#!/usr/bin/env bash
# Read-only row gate for the pure network/device analysis-helper slice.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT" || exit 1

fail() {
    echo "dt27a-network-device-detectors: FAIL: $*" >&2
    exit 1
}

MODULE=crates/snm-app/src/assistant/network_device_detectors.rs
[ -f "$MODULE" ] || fail "$MODULE is missing"
grep -q '^pub mod network_device_detectors;$' crates/snm-app/src/assistant/mod.rs \
    || fail "assistant module does not register network_device_detectors"
grep -q 'pub use network_device_detectors::' crates/snm-app/src/assistant/mod.rs \
    || fail "assistant module does not re-export the pure helper API"

if grep -En 'PB-[A-Z][0-9]|(^|[^A-Za-z0-9])K0[1-4]([^A-Za-z0-9]|$)|(^|[^A-Za-z0-9])N2[6-8]([^A-Za-z0-9]|$)' "$MODULE" >/dev/null; then
    fail "pure detector module references forbidden card identifiers"
fi
if grep -En 'rusqlite|snm_core|TcpStream|UdpSocket|thread::|std::thread|std::fs|ipc' "$MODULE" >/dev/null; then
    fail "pure detector module appears to use storage, network I/O, threading, filesystem, or daemon interfaces"
fi

for required in \
    assess_long_open_connection \
    parallel_connection_counts_reaching \
    assess_first_seen_country \
    no_recorded_name_counts_reaching \
    newly_open_ports \
    forwarding_rules_referencing_old_device_address \
    devices_unseen_for_at_least; do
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
    crates/snm-app/src/assistant/thresholds.rs \
    crates/snm-app/src/assistant/network_history.rs \
    crates/snm-app/src/assistant/dns_detectors.rs; do
    if ! git diff --quiet HEAD -- "$unchanged"; then
        fail "$unchanged changed even though this row must not wire evaluators, facts, cards, or stored history"
    fi
done
if [ -n "$(git ls-files --others --exclude-standard -- crates/snm-app/src/assistant/playbooks)" ]; then
    fail "untracked playbook files are present"
fi

grep -q 'not wired into review evaluation' docs/assistant.md \
    || fail "assistant documentation does not disclose the no-wiring boundary"
grep -q 'has no connection-start timestamp' docs/assistant-fact-report.md \
    || fail "fact report does not record exact connection-start evidence"
grep -q 'pure network/device analysis helpers with no evaluator wiring' docs/assistant-coverage-report.md \
    || fail "coverage report does not disclose the pure-helper coverage boundary"

echo "dt27a-network-device-detectors: PASS"
