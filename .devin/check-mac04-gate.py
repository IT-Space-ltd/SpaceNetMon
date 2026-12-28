#!/usr/bin/env python3
"""Static MAC04 gate for the macOS pf enforcement self-check slice."""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
errors = []


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def require(condition, message):
    if not condition:
        errors.append(message)


core = read("crates/snm-core/src/lib.rs")
fw = read("crates/snm-fw/src/macos.rs")
daemon = read("crates/snm-daemon/src/firewall.rs")
server = read("crates/snm-daemon/src/server.rs")
service = read("crates/snm-app/src/service_install.rs")
firewall_ui = read("crates/snm-app/src/firewall_ui.rs")
help_text = read("crates/snm-app/src/help_format.rs")
requirements = read("REQUIREMENTS.md")
validation = read("docs/platform-validation.md")

for needle in [
    "pub enum PfNotEnforcingReason",
    "AnchorReferenceMissing",
    "PfDisabled",
    "AnchorEmpty",
    "pub enum PfEnforcementState",
    "pub struct PfEnforcementStatus",
    "pub pf_enforcement: Option<PfEnforcementStatus>",
    "pf_enforcement_status_is_additive_serde_defaulted_and_versioned",
]:
    require(needle in core, f"snm-core missing {needle}")
require(
    re.search(r"IPC_PROTOCOL_VERSION:\s*u16\s*=\s*11\b", core) is not None,
    "MAC04 must remain additive at IPC protocol version 11",
)
require(
    re.search(
        r"pub struct FirewallDaemonStatus[\s\S]*#\[serde\(default\)\]\s*\n\s*pub pf_enforcement",
        core,
    )
    is not None,
    "FirewallDaemonStatus.pf_enforcement must be additive and serde-defaulted",
)

for needle in [
    "pub fn pf_enforcement_state(",
    "pub struct PfAnchorRepairRateLimit",
    "pub enum PfAnchorRepairDecision",
    "pub fn pf_anchor_repair_decision(",
    "const PF_ANCHOR_REPAIR_MIN_INTERVAL_MS: u64 = 60_000;",
    "const PF_ANCHOR_REPAIR_WINDOW_MS: u64 = 60 * 60_000;",
    "const PF_ANCHOR_REPAIR_MAX_ATTEMPTS: u8 = 3;",
    "fn pf_info_enabled(",
    "fn marked_main_anchor_reference_present(",
    "pf_enforcement_state_classifies_owner_fixtures",
    "pf_anchor_repair_rate_limit_enforces_minute_hourly_and_reset_boundaries",
    "pf_anchor_repair_rate_limit_treats_clock_rewind_conservatively",
]:
    require(needle in fw, f"snm-fw macOS module missing {needle}")
require(
    "attempts_unix_ms" in fw and "normalized_repair_rate_limit" in fw,
    "repair limiter must use rolling attempt history, not a fixed hourly window",
)
require("saturating_sub" in fw, "repair limiter must treat clock rewind conservatively")
require(
    'run_pfctl(&["-s", "info"])' in fw
    and 'run_pfctl(&["-a", &self.anchor, "-s", "rules"])' in fw
    and "std::fs::read_to_string(PF_CONF_PATH)" in fw,
    "runtime probe must use only read-only pfctl commands and /etc/pf.conf",
)
require(
    re.search(
        r"Some\(false\).*PfDisabled[\s\S]*marked_main_anchor_reference_present[\s\S]*AnchorReferenceMissing[\s\S]*AnchorEmpty[\s\S]*Enforcing",
        fw,
    )
    is not None,
    "state precedence must be pf-disabled, missing reference, empty anchor, then enforcing",
)

for needle in [
    "fn pf_enforcement_state(&self) -> snm_core::PfEnforcementState",
    "pub fn maintain_pf_enforcement(&mut self)",
    "self.executor.pf_enforcement_state()",
    "snm_fw::macos::pf_anchor_repair_decision",
    "self.apply_current().is_ok()",
    "pf_anchor_repair_clock_start.elapsed()",
    "pf_enforcement: {",
]:
    require(needle in daemon, f"daemon firewall wiring missing {needle}")
require(
    "guard.firewall.maintain_pf_enforcement();" in server,
    "server slow maintenance tick must invoke the macOS enforcement maintenance hook",
)
require(
    re.search(
        r"MAINTENANCE_SLOW_SYSTEM_INTERVAL[\s\S]{0,2200}maintain_pf_enforcement", server
    )
    is not None,
    "enforcement maintenance must remain inside the existing slow-system interval branch",
)
for forbidden in ["thread::spawn", "tokio::spawn", "Timer::start", "set_interval"]:
    require(
        forbidden not in daemon and forbidden not in fw,
        f"MAC04 probe/repair path must not add a thread/timer or polling loop ({forbidden})",
    )

approved = {
    "daemon.enforcement.active": "Firewall rules are active.",
    "daemon.enforcement.anchor_missing": "The firewall rules are not active. macOS removed the link to them, and the app is restoring it.",
    "daemon.enforcement.anchor_missing_gave_up": "The firewall rules are not active. The app could not restore the link to them.",
    "daemon.enforcement.pf_disabled": "The firewall rules are not active. The macOS packet filter is switched off.",
    "daemon.enforcement.anchor_empty": "The firewall rules are not active. The rule set loaded into macOS is empty.",
    "daemon.enforcement.unknown": "The app could not check whether the firewall rules are active.",
}
for key, sentence in approved.items():
    require(key in service, f"service_install.rs missing key {key}")
    require(sentence in service, f"service_install.rs changed approved text for {key}")
    require(sentence in firewall_ui, f"firewall_ui.rs missing exact rendering fixture for {key}")
for needle in [
    "pub fn enforcement_text(enforcement: snm_core::PfEnforcementStatus) -> &'static str",
    "enforcement_text_maps_every_state_to_exact_owner_approved_strings",
    "pf_enforcement_states_use_exact_keyed_text_in_existing_diagnostic_area",
    ".pf_enforcement",
    "firewall_diagnostic_text",
]:
    require(
        needle in service or needle in firewall_ui,
        f"UI enforcement text surface missing {needle}",
    )
require(
    'format!("{enforcement} · {}", status.last_error)' in firewall_ui
    and "push_warning(enforcement);" in firewall_ui,
    "enforcement sentence must be additive alongside warnings/errors in the existing diagnostic area",
)

require(
    "On macOS the daemon rechecks the packet-filter link" in help_text
    and "at most once per minute and three times per hour" in help_text,
    "firewall help must disclose the bounded macOS enforcement self-check",
)
require(
    "macOS enforcement self-check" in requirements
    and "at most once per minute and three times per hour" in requirements,
    "REQUIREMENTS.md must state the macOS enforcement self-check boundary",
)
for needle in [
    "macOS pf enforcement self-check",
    "Firewall rules are active.",
    "The firewall rules are not active. macOS removed the link to them, and the app is restoring it.",
    "at most once per minute and three times per hour",
    "not runtime validation",
]:
    require(needle in validation, f"platform-validation.md missing {needle}")

if errors:
    print("MAC04 static gate FAILED:", file=sys.stderr)
    for error in errors:
        print(f"- {error}", file=sys.stderr)
    sys.exit(1)
print("MAC04 static gate PASS")
