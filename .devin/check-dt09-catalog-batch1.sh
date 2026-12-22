#!/usr/bin/env bash
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

if ! git diff --quiet HEAD -- \
    catalog-sources/core-entries.tsv \
    catalog-sources/core-identifiers.tsv \
    catalog-sources/core-process-aliases.tsv \
    catalog-sources/coverage-names.tsv; then
    echo 'dt09-batch1: FAIL base HF102/CB07 corpus TSV inputs changed' >&2
    exit 1
fi

python3 - <<'PY'
import collections
import csv
import re
import sqlite3
import sys
from pathlib import Path

errors = []

def fail(message):
    errors.append(message)

def rows(name):
    with (Path('catalog-sources') / name).open(newline='', encoding='utf-8') as handle:
        return list(csv.DictReader(handle, delimiter='\t'))

domains = rows('core-expected-domains.tsv')
hints = rows('core-location-hints.tsv')
profiles = rows('core-entry-profile.tsv')

expected_purposes = {
    'api': 61,
    'auth': 22,
    'cdn': 32,
    'crash-report': 1,
    'licence': 2,
    'sync': 23,
    'telemetry': 6,
    'update': 24,
}
expected_os = {'linux': 2, 'macos': 16, 'windows': 17}
expected_background = {
    'always-on': 29,
    'interactive': 104,
    'on-demand': 12,
    'scheduled': 3,
    'updater': 2,
}
expected_dual = {'anydesk', 'rustdesk', 'teamviewer-app', 'wireshark'}

if len(profiles) != 150:
    fail(f'profile rows={len(profiles)}, expected 150')
profile_entries = {row['entry_name'] for row in profiles}
if len(profile_entries) != len(profiles):
    fail('profile entries are not unique')
if any(not row['background_class'] for row in profiles):
    fail('not every DT09 target entry has background_class')
if sum(bool(row['if_blocked']) for row in profiles) != 108:
    fail(f"if_blocked rows={sum(bool(row['if_blocked']) for row in profiles)}, expected 108")
if {row['entry_name'] for row in profiles if row['dual_use'] == 'true'} != expected_dual:
    fail('dual-use entry set differs from the DT09 sourced set')
if any(row['dual_use'] not in {'', 'true'} for row in profiles):
    fail('unexpected explicit false or invalid dual_use value in DT09 batch')
if collections.Counter(row['background_class'] for row in profiles) != expected_background:
    fail(f"background-class distribution {collections.Counter(row['background_class'] for row in profiles)!r}")

if len(domains) != 171:
    fail(f'expected-domain rows={len(domains)}, expected 171')
if len({row['entry_name'] for row in domains}) != 41:
    fail('expected-domain rows do not cover exactly 41 entries')
if collections.Counter(row['purpose'] for row in domains) != expected_purposes:
    fail(f"purpose distribution {collections.Counter(row['purpose'] for row in domains)!r}")
if len(hints) != 35:
    fail(f'location-hint rows={len(hints)}, expected 35')
if len({row['entry_name'] for row in hints}) != 18:
    fail('location-hint rows do not cover exactly 18 entries')
if collections.Counter(row['os'] for row in hints) != expected_os:
    fail(f"location-hint OS distribution {collections.Counter(row['os'] for row in hints)!r}")

for label, fact_rows in (('expected domain', domains), ('location hint', hints)):
    for row in fact_rows:
        if row['entry_name'] not in profile_entries:
            fail(f'{label} references non-batch or missing profile entry {row["entry_name"]}')
        if row['source_type'] != 'official-doc' or not row['source_ref'].startswith('https://'):
            fail(f'{label} for {row["entry_name"]} is not HTTPS official-doc sourced')
for row in profiles:
    for fact, type_key, ref_key in (
        ('if_blocked', 'if_blocked_source_type', 'if_blocked_source_ref'),
        ('background_class', 'background_class_source_type', 'background_class_source_ref'),
    ):
        if row[fact] and (row[type_key] != 'official-doc' or not row[ref_key].startswith('https://')):
            fail(f'{fact} for {row["entry_name"]} is not HTTPS official-doc sourced')
    if row['dual_use'] and (row['dual_use_source_type'] != 'official-doc' or not row['dual_use_source_ref'].startswith('https://')):
        fail(f'dual_use for {row["entry_name"]} is not HTTPS official-doc sourced')

with open('catalog-sources/core-entries.tsv', newline='', encoding='utf-8') as handle:
    core_entries = {row['name'].strip().lower() for row in csv.DictReader(handle, delimiter='\t')}
missing = sorted(profile_entries - core_entries)
if missing:
    fail(f'DT09 profile entries missing from pre-existing core catalog: {missing}')

main_path = Path('crates/snm-app/assets/catalog.sqlite')
sa_path = Path('crates/snm-app/assets/catalog-ccbysa.sqlite')
for path in (main_path, sa_path):
    if not path.is_file():
        fail(f'{path} missing')
if main_path.is_file():
    conn = sqlite3.connect(f'file:{main_path}?mode=ro', uri=True)
    metadata = dict(conn.execute('SELECT key,value FROM meta'))
    counts = {
        table: conn.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]
        for table in ('entry_expected_domains', 'entry_location_hints', 'entry_profile')
    }
    if metadata.get('schema_version') != '3':
        fail(f"main schema_version={metadata.get('schema_version')!r}")
    if counts != {'entry_expected_domains': 171, 'entry_location_hints': 35, 'entry_profile': 150}:
        fail(f'main additive counts {counts!r}')
    base = (
        conn.execute('SELECT COUNT(*) FROM entry').fetchone()[0],
        conn.execute('SELECT COUNT(*) FROM identifier').fetchone()[0],
    )
    if base != (14464, 64144):
        fail(f'main base entry/identifier counts {base!r}, expected (14464, 64144)')
    conn.close()
if sa_path.is_file():
    conn = sqlite3.connect(f'file:{sa_path}?mode=ro', uri=True)
    metadata = dict(conn.execute('SELECT key,value FROM meta'))
    counts = {
        table: conn.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]
        for table in ('entry_expected_domains', 'entry_location_hints', 'entry_profile')
    }
    if metadata.get('schema_version') != '3':
        fail(f"CC BY-SA schema_version={metadata.get('schema_version')!r}")
    if any(counts.values()):
        fail(f'CC BY-SA additive tables should be empty for DT09, got {counts!r}')
    base = (
        conn.execute('SELECT COUNT(*) FROM entry').fetchone()[0],
        conn.execute('SELECT COUNT(*) FROM identifier').fetchone()[0],
    )
    if base != (36, 36):
        fail(f'CC BY-SA base entry/identifier counts {base!r}, expected (36, 36)')
    conn.close()

report_path = Path('docs/catalog-data-batch1-report.md')
if not report_path.is_file():
    fail('docs/catalog-data-batch1-report.md missing')
else:
    report = report_path.read_text(encoding='utf-8')
    for needle in (
        '| batch target entries | 150 |',
        '| factual `if_blocked` lines | 108 |',
        '| `dual_use=true` flags | 4 |',
        '| expected-domain facts | 171 |',
        '| entries with expected-domain facts | 41 |',
        '| install-location hints | 35 |',
        '| entries with install-location hints | 18 |',
        '| `api` | 61 |',
        '| `auth` | 22 |',
        '| `cdn` | 32 |',
        '| `crash-report` | 1 |',
        '| `licence` | 2 |',
        '| `sync` | 23 |',
        '| `telemetry` | 6 |',
        '| `update` | 24 |',
        '### Entries without expected-domain rows (109)',
        '### Entries without install-location hints (132)',
        '### Entries without an `if_blocked` line (42)',
        '### Entries without a sourced dual-use flag (146)',
        'No target application was skipped entirely',
        '14,464 entries and 64,144 identifiers',
        '751 core entries, 2,290 non-alias identifiers, 112 bounded process',
        'not signatures, trust',
        'firewall inputs, Scorecard decision inputs',
    ):
        if needle not in report:
            fail(f'DT09 report lacks required marker {needle!r}')

    def reported_entries(heading):
        start = report.find(heading)
        if start < 0:
            return None
        following = report[start + len(heading):]
        match = re.search(r'\n#{2,3} ', following)
        end = start + len(heading) + match.start() if match else len(report)
        section = report[start:end].strip()
        return set(re.findall(r'`([^`]+)`', section.split('\n\n')[-1]))

    domain_entries = {row['entry_name'] for row in domains}
    hint_entries = {row['entry_name'] for row in hints}
    effect_entries = {row['entry_name'] for row in profiles if row['if_blocked']}
    expectations = (
        ('### Entries without expected-domain rows (109)', profile_entries - domain_entries),
        ('### Entries without install-location hints (132)', profile_entries - hint_entries),
        ('### Entries without an `if_blocked` line (42)', profile_entries - effect_entries),
        ('### Entries without a sourced dual-use flag (146)', profile_entries - expected_dual),
    )
    for heading, expected_entries in expectations:
        actual_entries = reported_entries(heading)
        if actual_entries is None:
            fail(f'DT09 report section missing for {heading!r}')
        elif actual_entries != expected_entries:
            missing = sorted(expected_entries - actual_entries)
            extra = sorted(actual_entries - expected_entries)
            fail(f'DT09 report section {heading!r} mismatch missing={missing} extra={extra}')

    target_entries = reported_entries('## Batch evidence date and target entries')
    if target_entries != profile_entries:
        missing = sorted(profile_entries - (target_entries or set()))
        extra = sorted((target_entries or set()) - profile_entries)
        fail(f'DT09 target-entry report mismatch missing={missing} extra={extra}')

print('dt09-batch1: profiles=150 if_blocked=108 dual_use=4 expected_domains=171/41_entries location_hints=35/18_entries')
print('dt09-batch1: purposes=' + ','.join(f'{key}:{expected_purposes[key]}' for key in sorted(expected_purposes)))
print('dt09-batch1: base main entries/identifiers=14464/64144 ccbysa=36/36 additive_ccbysa=0')
print('dt09-batch1: source coverage official-doc=100% real-install=0; skipped report markers=exact')
if errors:
    print('dt09-batch1: FAIL')
    for error in errors:
        print('-', error)
    sys.exit(1)
print('dt09-batch1: PASS')
PY
