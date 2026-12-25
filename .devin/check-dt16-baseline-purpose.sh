#!/usr/bin/env bash
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

python3 - <<'PY'
import hashlib
import json
import subprocess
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

approved_path = Path('.devin/task-inputs/assistant/dt14-review/batch-02-baseline-purpose-approved.json')
approved_hash = hashlib.sha256(approved_path.read_bytes()).hexdigest()
if approved_hash != '9b78f2e1cb4ea5a16743955a8e5b65e7d476cabd653e7d8b4e87165114d37b12':
    failures.append(f'approved batch-02 input hash mismatch: {approved_hash}')

cards_path = Path('crates/snm-app/src/assistant/playbooks/baseline-purpose-cards.json')
cards = json.loads(cards_path.read_text())['cards']
ids = [card['id'] for card in cards]
if ids != ['PB-B03', 'PB-B04', 'PB-U01', 'PB-U02', 'PB-U03']:
    failures.append(f'baseline/purpose card order or inventory mismatch: {ids}')
approved_cards = {card['id']: card for card in json.loads(approved_path.read_text())['cards']}
for card in cards:
    approved = approved_cards[card['id']]
    for field in ['title', 'severity_hint', 'fires_when', 'not_when', 'meaning', 'why', 'if_allowed', 'if_blocked', 'if_ignored', 'steps', 'false_positive']:
        if card.get(field) != approved.get(field):
            failures.append(f'{card["id"]}: approved prose field {field} differs')
    if card.get('evidence') and 'item_key' in card['evidence']:
        failures.append(f'{card["id"]}: item_key must remain prefill-only, not user evidence')

for locked in ['crates/snm-app/src/assistant/playbooks/cards.json', 'crates/snm-app/src/assistant/playbooks/golden-renders.txt']:
    diff = subprocess.run(['git', 'diff', '--exit-code', 'HEAD', '--', locked], cwd='.', capture_output=True)
    if diff.returncode != 0:
        failures.append(f'byte-locked original playbook file differs: {locked}')

playbooks = require('crates/snm-app/src/assistant/playbooks/mod.rs', 'baseline-purpose-cards.json', 'playbook embedding')
for needle in [
    'BASELINE_PURPOSE_PLAYBOOK_COUNT: usize = 5',
    'PlaybookGroup::Baseline',
    'PlaybookGroup::Purpose',
    'baseline_purpose_cards_preserve_owner_approved_prose_bytes',
    'baseline_purpose_cards_render_stable_output_in_separate_golden_file',
]:
    if needle not in playbooks:
        failures.append(f'playbook embedding: missing {needle!r}')

evaluator = require('crates/snm-app/src/assistant/baseline_purpose.rs', 'evaluate_baseline_purpose', 'evaluator')
for needle in [
    '"PB-B03"',
    '"PB-B04"',
    '"PB-U01"',
    '"PB-U02"',
    '"PB-U03"',
    'host_matches_exact_or_dot_boundary',
    'baseline_ready',
    'learning_enabled',
    'item.decision == 0',
    'UNUSUAL_HOUR_NO_TRAFFIC_WINDOW_MS',
    'baseline_file_change_item_key != item.item_key',
]:
    if needle not in evaluator:
        failures.append(f'evaluator: missing {needle!r}')

schema = Path('crates/snm-app/src/db.rs').read_text()
for needle in [
    'apply_additive_migrations',
    'ALTER TABLE assistant_baseline_apps ADD COLUMN file_change_conn_key',
    'legacy_baseline_schema_gains_file_change_columns_additively',
]:
    if needle not in schema:
        failures.append(f'database migration: missing {needle!r}')

baseline = require('crates/snm-app/src/assistant/baseline.rs', 'baseline_apps_for_keys', 'baseline store')
for needle in [
    'file_change_conn_key',
    'file_change_item_key',
    'file_change_previous_size',
    'file_change_previous_modified_ns',
    'file_change_detected',
    'baseline_hours_for_apps',
    'params_from_iter',
    'MAX_FILE_SCAN_CACHE_ENTRIES',
    'FILE_SCAN_REFRESH_INTERVAL',
]:
    if needle not in baseline:
        failures.append(f'baseline store: missing {needle!r}')
for needle in ['Sha256', 'md5', 'TcpStream', 'UdpSocket', 'ureq', 'std::fs::read(']:
    if needle in baseline:
        failures.append(f'baseline no-network/no-hashing boundary: forbidden {needle!r}')

facts = require('crates/snm-app/src/assistant/facts.rs', 'FactSource::Baseline', 'facts')
for needle in [
    'FactSource::CatalogPurpose',
    'catalog_background_class',
    'catalog_domain_purpose_tags',
    'baseline_file_change_item_key',
    'baseline_file_change_detected',
]:
    if needle not in facts:
        failures.append(f'facts: missing {needle!r}')

scorecard_context = Path('crates/snm-app/src/scorecard/context.rs').read_text()
scorecard_model = Path('crates/snm-app/src/scorecard/model.rs').read_text()
scorecard_factors = Path('crates/snm-app/src/scorecard/factors.rs').read_text()
for forbidden in ['catalog_background_class', 'catalog_domain_purpose_tags', 'baseline_file_change_item_key', 'baseline_file_change_detected']:
    for label, source in [('context', scorecard_context), ('model', scorecard_model), ('factors', scorecard_factors)]:
        if forbidden in source:
            failures.append(f'scoring boundary: {forbidden} appears in scorecard {label}')

ui = require('crates/snm-app/src/assistant/ui_glue.rs', 'evaluate_baseline_purpose', 'review integration')
for needle in [
    'baseline_apps_for_keys',
    'baseline_hours_for_apps',
    'purpose_informational_cards_obey_sensitivity_and_group_before_persistence',
    'baseline_file_change_card_uses_persisted_ready_baseline_and_group_before_persistence',
]:
    if needle not in ui:
        failures.append(f'review integration: missing {needle!r}')

settings = require('crates/snm-app/src/assistant/settings.rs', 'PB-U01', 'settings')
for needle in ['PB-U02', 'PB-U03', 'AssistantFindingGroup::Baseline', 'AssistantFindingGroup::Purpose']:
    if needle not in settings:
        failures.append(f'settings: missing {needle!r}')

coverage = require('docs/assistant-coverage-report.md', '| Embedded owner-approved cards | 160 |', 'coverage report')
for needle in [
    '| Implemented deterministic evaluator kinds | 140 |',
    '| Baseline | 2 | 0 | 2 |',
    '| Purpose | 3 | 0 | 3 |',
]:
    if needle not in coverage:
        failures.append(f'coverage report: missing {needle!r}')

if failures:
    for failure in failures:
        print(f'FAIL: {failure}')
    raise SystemExit(1)
print('dt16 baseline/purpose row evidence: PASS')
PY
