#!/usr/bin/env bash
# Read-only row gate for the pure app-health analysis-helper slice.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT" || exit 1

fail() {
    echo "dt28a-app-health-detectors: FAIL: $*" >&2
    exit 1
}

MODULE=crates/snm-app/src/assistant/app_health_detectors.rs
[ -f "$MODULE" ] || fail "$MODULE is missing"
grep -q '^pub mod app_health_detectors;$' crates/snm-app/src/assistant/mod.rs \
    || fail "assistant module does not register app_health_detectors"
grep -q 'pub use app_health_detectors::' crates/snm-app/src/assistant/mod.rs \
    || fail "assistant module does not re-export the pure helper API"

if grep -En 'PB-[A-Z][0-9]|(^|[^A-Za-z0-9])H0[1-6]([^A-Za-z0-9]|$)' "$MODULE" >/dev/null; then
    fail "pure detector module references forbidden card identifiers"
fi
if grep -En 'rusqlite|snm_core|std::net|TcpStream|UdpSocket|thread::|std::thread|std::fs|ipc' "$MODULE" >/dev/null; then
    fail "pure detector module appears to use storage, network, threading, filesystem, or daemon interfaces"
fi

for required in \
    assess_capture_health \
    assess_file_age \
    assess_version_build_age \
    assess_storage_ratio \
    assess_integrity_check \
    assess_free_space; do
    grep -q "pub fn $required" "$MODULE" || fail "missing public pure helper $required"
done

for unchanged in \
    crates/snm-app/src/assistant/playbooks \
    crates/snm-app/src/assistant/threats_dns_network_tls.rs \
    crates/snm-app/src/assistant/rules_policy.rs \
    crates/snm-app/src/assistant/catalog.rs \
    crates/snm-app/src/assistant/baseline_purpose.rs \
    crates/snm-app/src/assistant/facts.rs \
    crates/snm-app/src/assistant/review.rs \
    crates/snm-app/src/assistant/ui_glue.rs \
    crates/snm-app/src/assistant/thresholds.rs \
    crates/snm-app/src/assistant/status_history.rs \
    crates/snm-app/src/assistant/store.rs \
    crates/snm-app/src/assistant/dns_detectors.rs \
    crates/snm-app/src/assistant/network_device_detectors.rs; do
    if ! git diff --quiet HEAD -- "$unchanged"; then
        fail "$unchanged changed even though this row must not wire evaluators, facts, cards, storage, or cadence"
    fi
done
if [ -n "$(git ls-files --others --exclude-standard -- crates/snm-app/src/assistant/playbooks)" ]; then
    fail "untracked playbook files are present"
fi

grep -q 'not wired into review evaluation' docs/assistant.md \
    || fail "assistant documentation does not disclose the no-wiring boundary"
grep -q 'no cross-platform free-space facility' docs/assistant-fact-report.md \
    || fail "fact report does not record exact free-space evidence"
grep -q 'pure app-health analysis helpers with no evaluator wiring' docs/assistant-coverage-report.md \
    || fail "coverage report does not disclose the pure-helper coverage boundary"

echo "dt28a-app-health-detectors: PASS"
