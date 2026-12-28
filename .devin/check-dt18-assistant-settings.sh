#!/usr/bin/env bash
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

python3 - <<'PY'
from pathlib import Path

failures = []

def require(path, needle, label):
    text = Path(path).read_text()
    if needle not in text:
        failures.append(f'{label}: missing {needle!r} in {path}')
    return text

def reject(path, needle, label):
    text = Path(path).read_text()
    if needle in text:
        failures.append(f'{label}: forbidden {needle!r} in {path}')
    return text

thresholds = Path('crates/snm-app/src/assistant/thresholds.rs').read_text()
for needle in [
    'pub fn scale_direct(value: i64, sensitivity: super::settings::AssistantSensitivity) -> i64',
    'pub fn scale_inverse(value: i64, sensitivity: super::settings::AssistantSensitivity) -> i64',
    'UNUSUAL_HOUR_NO_TRAFFIC_WINDOW_MS: i64 = 14 * 24 * 60 * 60 * 1000',
    'REFUSED_CONNECTIONS_PER_MINUTE_THRESHOLD: i64 = 20',
    'PROMPT_FATIGUE_PER_DAY_THRESHOLD: i64 = 5',
]:
    if needle not in thresholds:
        failures.append(f'thresholds: missing {needle!r}')

settings = Path('crates/snm-app/src/assistant/settings.rs').read_text()
for needle in [
    'SENSITIVITY_SETTING: &str = "assistant_sensitivity"',
    'pub enum AssistantSensitivity',
    '#[default]\n    Normal',
    'pub enum AssistantFindingGroup',
    '"assistant_group_rules"',
    '"assistant_group_threats"',
    '"assistant_group_dns"',
    '"assistant_group_network"',
    '"assistant_group_tls"',
    '"assistant_group_catalog"',
    '"assistant_group_protocol"',
    '"assistant_group_baseline"',
    '"assistant_group_purpose"',
    '"assistant_group_hygiene"',
    'pub fn informational_hidden_at_low_sensitivity',
    'kind.starts_with("PB-U") || kind == "PB-C04" || kind == "PB-C05"',
    'pub fn emission_allows_kind',
]:
    if needle not in settings:
        failures.append(f'settings: missing {needle!r}')

for evaluator in [
    'crates/snm-app/src/assistant/rules_policy.rs',
    'crates/snm-app/src/assistant/threats_dns_network_tls.rs',
]:
    text = Path(evaluator).read_text()
    if 'pub sensitivity: AssistantSensitivity,' not in text:
        failures.append(f'{evaluator}: evaluator context does not carry sensitivity')
    if 'scale_direct(' not in text:
        failures.append(f'{evaluator}: no direct threshold scaling wired')

rules = Path('crates/snm-app/src/assistant/rules_policy.rs').read_text()
for needle in [
    'scale_direct(UNUSED_RULE_MIN_AGE_MS, sensitivity)',
    'scale_direct(UNUSED_RULE_WITHOUT_HIT_MS, sensitivity)',
    'scale_direct(RULE_WITHOUT_NOTE_MIN_AGE_MS, sensitivity)',
    'scale_direct(RULES_WITHOUT_GROUP_THRESHOLD, sensitivity)',
    'scale_direct(BROAD_PORT_RANGE_THRESHOLD_PORTS, sensitivity)',
    'scale_direct(LARGE_FIREWALL_RULE_LIST_THRESHOLD_RULES, sensitivity)',
    'scale_direct(DISABLED_RULE_WITH_TRAFFIC_MIN_AGE_MS, sensitivity)',
    'scale_direct(BROAD_REJECT_RULE_THRESHOLD_PORTS, sensitivity)',
    'scale_direct(INBOUND_ALLOW_MANY_PORTS_THRESHOLD, sensitivity)',
    'scale_direct(VERY_LONG_TEMPORARY_RULE_SECONDS, sensitivity)',
    'scale_direct(OLD_ONCE_RULE_MIN_AGE_MS, sensitivity)',
    'scale_direct(BUSY_RULE_GROUP_THRESHOLD, sensitivity)',
    'scale_direct(FORWARDED_RULE_WITHOUT_NOTE_MIN_AGE_MS, sensitivity)',
    'scale_direct(UNUSED_FORWARDED_RULE_MIN_AGE_MS, sensitivity)',
]:
    if needle not in rules:
        failures.append(f'rules_policy scaling: missing {needle!r}')

threats = Path('crates/snm-app/src/assistant/threats_dns_network_tls.rs').read_text()
for needle in [
    'scale_direct(STALE_LIST_OLDER_THAN_MS, sensitivity)',
    'scale_direct(CUSTOM_LIST_BAD_LINES_THRESHOLD, sensitivity)',
    'scale_inverse(NEW_DEVICE_INVENTORY_WINDOW_MS, sensitivity)',
    'scale_direct(MANY_OPEN_SERVICE_PORTS_THRESHOLD, sensitivity)',
    'scale_inverse(SHARED_ADDRESS_RECENT_WINDOW_MS, sensitivity)',
    'scale_direct(HEAVILY_BLOCKED_DOMAIN_THRESHOLD, sensitivity)',
    'scale_direct(REPEATED_BLOCKS_THRESHOLD, sensitivity)',
    'scale_direct(DISTINCT_BLOCKED_DOMAINS_THRESHOLD, sensitivity)',
    'scale_direct(BLOCKED_QUERY_SHARE_MIN_PERCENT, sensitivity)',
    'scale_inverse(GATEWAY_KIND_MIN_CONFIDENCE, sensitivity)',
    'scale_inverse(LOW_DEVICE_KIND_CONFIDENCE, sensitivity)',
    'scale_direct(MANY_MDNS_SERVICES_THRESHOLD, sensitivity)',
    'scale_inverse(TLS_CA_RENEWAL_WARNING_DAYS, sensitivity)',
]:
    if needle not in threats:
        failures.append(f'threats/dns/network/tls scaling: missing {needle!r}')
for needle in [
    'scale_direct(HEAVILY_BLOCKED_DOMAIN_WINDOW_MS',
    'scale_direct(REPEATED_BLOCKS_WINDOW_MS',
    'scale_inverse(HEAVILY_BLOCKED_DOMAIN_WINDOW_MS',
    'scale_inverse(REPEATED_BLOCKS_WINDOW_MS',
    'scale_direct(BLOCKED_QUERY_SHARE_MIN_ROWS',
    'scale_direct(ALLOW_LIST_SHORT_PATTERN_MAX_CHARS',
    'scale_inverse(ALLOW_LIST_SHORT_PATTERN_MAX_CHARS',
]:
    if needle in threats:
        failures.append(
            f'verbatim-wording/evidence-adequacy boundary: forbidden scaled fixed constant {needle!r}'
        )

glue = Path('crates/snm-app/src/assistant/ui_glue.rs').read_text()
for needle in [
    'super::settings::emission_allows_kind(',
    'super::settings::finding_group_enabled(db, group)',
    'super::settings::sensitivity(db)',
]:
    if needle not in glue:
        failures.append(f'ui_glue emission filtering: missing {needle!r}')
retain_pos = glue.find('super::settings::emission_allows_kind(')
states_pos = glue.find('finding_states_for_persistence(&findings, collected_at)')
if retain_pos < 0 or states_pos < 0 or retain_pos > states_pos:
    failures.append(
        'ui_glue emission filtering: group/sensitivity retain must happen before first-seen state persistence'
    )

ui = Path('crates/snm-app/src/ui.rs').read_text()
for needle in [
    'model: ["Low", "Normal", "High"];',
    'root.assistant_sensitivity_selected(self.current-index)',
    'root.assistant_group_toggled(index, value)',
    'root.assistant_group_toggled(index + 5, value)',
    '["Rules", "Threats", "DNS", "Network", "TLS"]',
    '["Catalog", "Protocol", "Baseline", "Purpose", "Hygiene"]',
    'root.assistant_unmute_requested(row.app_key)',
    'text: "Unmute";',
    'Muted applications',
    'export struct AssistantMutedRow',
]:
    if needle not in ui:
        failures.append(f'settings UI: missing {needle!r}')

main = Path('crates/snm-app/src/main.rs').read_text()
for needle in [
    'app.on_assistant_sensitivity_selected({',
    'app.on_assistant_group_toggled({',
    'app.on_assistant_unmute_requested({',
    'assistant::settings::set_sensitivity(&db, value)',
    'assistant::settings::set_finding_group_enabled(&db, group, enabled)',
    'assistant::store::delete_app_mute(&db, key)',
    'refresh_assistant_muted_list(&app, &db)',
    'refresh_assistant_muted_list(app, db)',
    'assistant_group_enabled_model(&db)',
]:
    if needle not in main:
        failures.append(f'main wiring: missing {needle!r}')
for needle in [
    'Sensitivity and finding groups',
]:
    if needle not in main:
        failures.append(f'assistant help: missing {needle!r}')

docs = Path('docs/assistant.md').read_text()
if '## Sensitivity and finding groups' not in docs:
    failures.append('docs/assistant.md: missing sensitivity/groups section')
if 'Muted applications' not in docs:
    failures.append('docs/assistant.md: muted-list surface undocumented')
if 'remains the later DT18 requirements row' in docs:
    failures.append('docs/assistant.md: stale DT18 forward reference remains')

readme = Path('README.md').read_text()
if 'Muted applications list also unmutes individual keys' not in readme:
    failures.append('README.md: muted-list surface undocumented')

requirements = Path('REQUIREMENTS.md').read_text()
if 'Sensitivity Low/Normal/High multiplying only the centralized thresholds.rs detection thresholds' not in requirements:
    failures.append('REQUIREMENTS.md: settings category 7 requirement not updated')

smoke = Path('.devin/gui-smoke-assistant.sh').read_text()
for needle in [
    '07-settings-assistant-reduced-700x620',
    '06-settings-assistant-1280x720',
]:
    if needle not in smoke:
        failures.append(f'gui smoke reduced-width settings coverage: missing {needle!r}')

# Card wording, severity ordering, and golden renders must be untouched by
# this row: the filtering lives in emission, never in the approved playbook.
import subprocess
diff = subprocess.run(
    ['git', 'diff', '--name-only', 'HEAD', '--',
     'crates/snm-app/src/assistant/playbooks'],
    capture_output=True, text=True,
)
changed_playbooks = [line for line in diff.stdout.splitlines() if line.strip()]
if changed_playbooks:
    failures.append(
        'approved playbook boundary: DT18 must not change playbook/cards/golden files: '
        + ', '.join(changed_playbooks)
    )

if failures:
    print('check-dt18-assistant-settings: FAIL')
    for failure in failures:
        print(f'  - {failure}')
    raise SystemExit(1)
print('check-dt18-assistant-settings: PASS')
PY
