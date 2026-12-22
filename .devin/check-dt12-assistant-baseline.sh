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

schema = Path('crates/snm-app/src/db.rs').read_text()
for needle in [
    'CREATE TABLE IF NOT EXISTS assistant_baseline_apps',
    'first_seen INTEGER NOT NULL',
    'total_connections INTEGER NOT NULL DEFAULT 0',
    'file_size INTEGER',
    'file_modified_ns INTEGER',
    'CREATE TABLE IF NOT EXISTS assistant_baseline_destinations',
    'PRIMARY KEY(app_key, destination)',
    'CREATE TABLE IF NOT EXISTS assistant_baseline_hourly',
    'PRIMARY KEY(app_key, hour)',
]:
    if needle not in schema:
        failures.append(f'schema: missing {needle!r}')

baseline = Path('crates/snm-app/src/assistant/baseline.rs').read_text()
for needle in [
    'BASELINE_MAX_DESTINATIONS_PER_APP: usize = 200',
    'BASELINE_DESTINATION_RETENTION_SECS: i64 = 30 * 24 * 60 * 60',
    'BASELINE_HOURLY_RETENTION_SECS: i64 = 14 * 24 * 60 * 60',
    'BASELINE_MIN_AGE_SECS: i64 = 7 * 24 * 60 * 60',
    'BASELINE_MIN_CONNECTIONS: u64 = 200',
    'pub fn baseline_ready',
    'pub fn clear_learned_data',
    'pub(crate) fn delete_baseline_size_excess',
    'std::fs::metadata',
]:
    if needle not in baseline:
        failures.append(f'baseline: missing {needle!r}')
for needle in [
    'sha2',
    'Sha256',
    'md5',
    'TcpStream',
    'UdpSocket',
    'ureq',
    'thread::sleep',
    'std::fs::read(',
]:
    if needle in baseline:
        failures.append(f'baseline no-network/no-hashing boundary: forbidden {needle!r}')
if 'scan_metadata(&exe_path)' not in baseline or 'is_new_connection' not in baseline:
    failures.append('baseline no-new-polling boundary: executable metadata is not visibly tied to new connection events')

settings = Path('crates/snm-app/src/assistant/settings.rs').read_text()
for needle in [
    'LEARN_NORMAL_SETTING: &str = "assistant_learn_normal"',
    'pub fn learn_normal_enabled',
    'bool_setting(db, LEARN_NORMAL_SETTING, true)',
]:
    if needle not in settings:
        failures.append(f'settings: missing {needle!r}')

store = Path('crates/snm-app/src/assistant/store.rs').read_text()
positions = []
for needle in [
    'delete_cache_size_excess',
    'delete_baseline_rows_size_excess',
    'delete_feedback_size_excess',
    'delete_coverage_size_excess',
]:
    pos = store.find(needle + ',')
    if pos < 0:
        failures.append(f'eviction order: missing call {needle}')
    positions.append(pos)
if len(positions) == 4 and positions != sorted(positions):
    failures.append('eviction order: cache, baseline, feedback, coverage calls are not in required source order')
for needle in [
    'expired_baseline_destination_rows',
    'expired_baseline_hourly_rows',
    'size_evicted_baseline_rows',
    'baseline_logical_size_bytes_conn',
]:
    if needle not in store:
        failures.append(f'store accounting/retention: missing {needle!r}')

ui = Path('crates/snm-app/src/ui.rs').read_text()
for needle in [
    'text: "Learn normal behaviour";',
    'root.assistant_learn_changed(value)',
    '"Clear learned data"',
    'root.assistant_clear_learned()',
    'assistant_clear_learned_confirm',
]:
    if needle not in ui:
        failures.append(f'settings UI: missing {needle!r}')

main = Path('crates/snm-app/src/main.rs').read_text()
for needle in [
    'assistant::baseline::ingest(',
    'assistant::baseline::flush_if_due(baseline_ingestor, db)',
    'assistant::baseline::flush_on_exit(',
    'app.on_assistant_learn_changed({',
    'app.on_assistant_clear_learned({',
    'assistant::baseline::clear_learned_data(&db)',
    'ingest_scorecard_activity(state, db, &connections, ts)',
]:
    if needle not in main:
        failures.append(f'main integration: missing {needle!r}')

docs = Path('docs/assistant.md').read_text()
for needle in [
    'Learn normal behaviour',
    '30 days',
    '14 days',
    'seven days and 200 connections',
    '10 MiB',
    'oldest baseline rows',
    'no telemetry or upload channel',
]:
    if needle not in docs:
        failures.append(f'privacy/docs: missing {needle!r}')

if failures:
    for failure in failures:
        print(failure)
    raise SystemExit(1)
print('DT12 assistant baseline source/privacy evidence: PASS')
PY
