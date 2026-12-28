#!/usr/bin/env bash
# Read-only row gate for the DT29 Protection checklist slice.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT" || exit 1

fail() {
    echo "dt29-protection-checklist: FAIL: $*" >&2
    exit 1
}

MODULE=crates/snm-app/src/assistant/protection_checklist.rs
[ -f "$MODULE" ] || fail "$MODULE is missing"
grep -q '^pub mod protection_checklist;$' crates/snm-app/src/assistant/mod.rs \
    || fail "assistant module does not register protection_checklist"
grep -q 'pub use protection_checklist::' crates/snm-app/src/assistant/mod.rs \
    || fail "assistant module does not re-export the checklist API"

python3 - <<'PY' || fail "protection checklist static source invariants failed"
from pathlib import Path
import re

module = Path("crates/snm-app/src/assistant/protection_checklist.rs").read_text()
for forbidden in ("std::net", "TcpStream", "UdpSocket", "std::thread", "thread::spawn", "std::fs", "rusqlite"):
    if forbidden in module:
        raise SystemExit(f"forbidden infrastructure token {forbidden}")
for required in (
    "assistant.protection_checklist.row.firewall",
    "assistant.protection_checklist.row.default_policy",
    "assistant.protection_checklist.row.threat_blocking",
    "assistant.protection_checklist.row.ad_blocking",
    "assistant.protection_checklist.row.encrypted_dns",
    "assistant.protection_checklist.row.connection_inspection",
    "assistant.protection_checklist.state.on",
    "assistant.protection_checklist.state.off",
    "assistant.protection_checklist.state.not_available",
):
    if required not in module:
        raise SystemExit(f"missing stable key {required}")
match = re.search(r"pub fn checklist_text\(.*?\n\}", module, re.S)
if not match:
    raise SystemExit("checklist_text lookup is missing")
values = re.findall(r'=>\s*Some\("([^"]+)"\)', match.group(0))
if len(values) != 11:
    raise SystemExit(f"expected 11 keyed English strings, found {len(values)}")
for value in values:
    lower = value.lower()
    for forbidden in ("safe", "trusted", "malware", "malicious"):
        if forbidden in lower:
            raise SystemExit(f"forbidden verdict word {forbidden} in {value!r}")
row_order = [
    "Self::Firewall",
    "Self::DefaultPolicy",
    "Self::ThreatBlocking",
    "Self::AdBlocking",
    "Self::EncryptedDns",
    "Self::ConnectionInspection",
]
all_match = re.search(r"pub const ALL: \[Self; PROTECTION_CHECKLIST_ROW_COUNT\] = \[(.*?)\];", module, re.S)
if not all_match or [item.strip() for item in all_match.group(1).split(",") if item.strip()] != row_order:
    raise SystemExit("row order is not the required six-row order")

panel = Path("crates/snm-app/src/assistant_panel.rs").read_text()
refresh = panel.index("pub(crate) fn refresh_assistant_panel")
checklist_call = panel.index("refresh_assistant_protection_checklist(app, state);", refresh)
review_off = panel.index("if !state.assistant_review_enabled", refresh)
if not checklist_call < review_off:
    raise SystemExit("checklist refresh does not happen before review-off early returns")
for token in (
    "app.set_current_tab(7);",
    "app.set_current_tab(9);",
    "app.set_settings_category(2);",
    "app.set_settings_category(3);",
    "app.set_firewall_section(0);",
    "app.set_firewall_section(7);",
):
    if token not in panel:
        raise SystemExit(f"missing navigation token {token}")

slint = Path("crates/snm-app/src/assistant_review_panel.slint").read_text()
for token in (
    "export struct AssistantProtectionChecklistRow",
    "protection_rows",
    "protection_open_requested(string)",
    "row.state_label",
    "row.action_label",
    "row.navigation_key",
):
    if token not in slint:
        raise SystemExit(f"missing Slint token {token}")
ui = Path("crates/snm-app/src/ui.rs").read_text()
for token in (
    "assistant_protection_rows",
    "assistant_protection_title_key",
    "assistant_protection_open(string)",
    "protection_open_requested(key)",
):
    if token not in ui:
        raise SystemExit(f"missing root UI token {token}")

golden = Path(".devin/dt29-protection-checklist-golden.txt").read_text()
for token in (
    "label=Firewall",
    "label=Default policy",
    "label=Threat blocking",
    "label=Ad blocking",
    "label=Encrypted DNS",
    "label=Connection inspection",
    "state_key=assistant.protection_checklist.state.on",
    "navigation=firewall_control_settings",
    "navigation=firewall_default_policy_settings",
    "navigation=threat_intelligence_settings",
    "navigation=adblock_list_settings",
    "navigation=encrypted_dns_settings",
    "navigation=tls_inspection_settings",
):
    if token not in golden:
        raise SystemExit(f"golden snapshot missing {token}")
PY

for unchanged in \
    crates/snm-app/src/assistant/facts.rs \
    crates/snm-app/src/assistant/review.rs \
    crates/snm-app/src/assistant/thresholds.rs \
    crates/snm-app/src/assistant/status_history.rs \
    crates/snm-app/src/assistant/store.rs \
    crates/snm-core \
    crates/snm-daemon \
    crates/snm-fw; do
    if ! git diff --quiet HEAD -- "$unchanged"; then
        fail "$unchanged changed even though DT29 must not alter facts, scoring/review, storage, daemon, IPC, or firewall enforcement"
    fi
done
if [ -n "$(git ls-files --others --exclude-standard -- crates/snm-core crates/snm-daemon crates/snm-fw)" ]; then
    fail "untracked daemon/core/firewall files are present"
fi

grep -q '## Protection checklist' docs/assistant.md \
    || fail "assistant documentation does not document the checklist"
grep -q 'Protection checklist status verification' docs/assistant-fact-report.md \
    || fail "fact report does not record exact checklist status evidence"
grep -q 'read-only protection-checklist projection with no evaluator wiring' docs/assistant-coverage-report.md \
    || fail "coverage report does not disclose the checklist coverage boundary"
grep -q 'DT29 Protection-checklist rendering preserves the same architecture' docs/assistant-budgets.md \
    || fail "budget documentation does not disclose the continuous-work boundary"

echo "dt29-protection-checklist: PASS"
