#!/usr/bin/env bash
# Read-only CB01j reconciliation gate. It validates that the released 1.0.2
# endpoint-security batch survived the HF102 merge byte-for-byte and that the
# restored authoritative inputs/report keep the batch boundaries explicit.
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

if ! git diff --quiet HEAD -- \
    catalog-sources/core-entries.tsv \
    catalog-sources/core-identifiers.tsv \
    catalog-sources/core-process-aliases.tsv \
    catalog-sources/coverage-names.tsv; then
    echo 'cb01j: FAIL base security/network corpus TSV inputs changed in this row' >&2
    exit 1
fi

python3 - <<'PY'
import collections
import csv
import hashlib
import re
import sqlite3
import sys
from pathlib import Path

errors = []

def fail(message):
    errors.append(message)

def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def raw_rows(path):
    lines = Path(path).read_text(encoding='utf-8').splitlines()
    if not lines:
        fail(f'{path} is empty')
        return '', []
    return lines[0], lines[1:]

def dict_rows(path):
    with Path(path).open(newline='', encoding='utf-8') as handle:
        return list(csv.DictReader(handle, delimiter='\t'))

def normalize_entry_name(value):
    return value.strip().lower()

def collapse_slashes(value):
    return re.sub(r'/+', '/', value)

def normalize_exe_path(platform, value):
    value = value.strip()
    if platform.lower() == 'windows':
        value = value.replace('\\', '/')
        for prefix in ('//?/', '//./'):
            if value.startswith(prefix):
                value = value[len(prefix):]
                break
        return collapse_slashes(value).lower()
    return collapse_slashes(value)

def normalize_identifier(kind, value, platform):
    if kind in {'exe_name', 'win_service', 'bundle_id', 'domain', 'domain_suffix'}:
        return value.strip().rstrip('.').lower()
    if kind == 'exe_path':
        return normalize_exe_path(platform, value)
    return value.strip()

required_hashes = {
    '.devin/task-inputs/catalog/01-CATALOG-REQUIREMENTS.md': '3aa5cd9cc88f70ee2b378fd4c86abbbc70fc1a252124fd0a844737536516ad23',
    '.devin/task-inputs/catalog/02-SECURITY-NETWORK-CATALOG-REQUIREMENTS.md': 'd97140aa6941217a077447a9d99232d0b0572ffda4c62672220c4229f830ed29',
    '.devin/task-inputs/catalog/cb01j/entries.expected.tsv': 'cee839e3972252d900a5774fd5fa34c1825fe9895d824c41fdb4b03b7517029b',
    '.devin/task-inputs/catalog/cb01j/identifiers.expected.tsv': '6778270ffc48b6fedce55d6cc3585ab2ba3628dd37c10c2770ed4f6c5b311fb0',
    '.devin/task-inputs/catalog/cb01j/coverage.expected.tsv': '6f439fa5d11a9be40ec62ee5d7de7ad1490bcdb76816668b1faa43ce336fb5cf',
}
for path, expected in required_hashes.items():
    if not Path(path).is_file():
        fail(f'{path} missing')
    elif sha256(path) != expected:
        fail(f'{path} SHA-256 is {sha256(path)}, expected immutable historical input {expected}')

for path, marker in (
    ('.devin/task-inputs/catalog/README.md', 'immutable 1.0.2 hotfix input documents'),
    ('.devin/task-inputs/catalog/cb01j/README.md', 'immutable reconciliation evidence'),
):
    if not Path(path).is_file():
        fail(f'{path} missing')
    elif marker not in Path(path).read_text(encoding='utf-8'):
        fail(f'{path} missing archive-boundary marker {marker!r}')

expected_new_entries = {
    'microsoft-defender-endpoint', 'cortex-xdr', 'carbon-black-cloud',
    'trend-micro-apex-one', 'trellix-endpoint-security', 'trellix-agent',
    'symantec-endpoint-protection', 'cisco-secure-endpoint', 'elastic-defend',
    'jamf-protect', 'kaspersky-network-agent', 'eset-management-agent',
    'webroot-endpoint-protection', 'gdata-total-security', 'gdata-security-client',
    'watchguard-endpoint-security', 'comodo-internet-security',
    'drweb-security-space', 'drweb-enterprise-agent', 'cylance-protect',
    'cylance-optics', 'withsecure-endpoint-protection', 'withsecure-linux-protection',
    'trend-micro-security', 'drweb-server-security', 'intego-virusbarrier',
    'intego-netupdate', 'avira-security',
}
expected_extended_entries = {
    'bitdefender', 'clamav', 'crowdstrike-falcon', 'eset', 'kaspersky',
    'malwarebytes', 'msmpeng', 'sophos-endpoint', 'windows-security',
}

entry_header, expected_entry_lines = raw_rows('.devin/task-inputs/catalog/cb01j/entries.expected.tsv')
identifier_header, expected_identifier_lines = raw_rows('.devin/task-inputs/catalog/cb01j/identifiers.expected.tsv')
coverage_header, expected_coverage_lines = raw_rows('.devin/task-inputs/catalog/cb01j/coverage.expected.tsv')
if entry_header != 'kind\tplatform\tname\tdisplay_name\tsummary\tdescription\tpublisher\tcategory\thomepage_url\tsource_id\tlicence\tattribution\ticon':
    fail('CB01j entry manifest header changed')
if identifier_header != 'entry_name\tid_type\tvalue\tprotocol\tplatform':
    fail('CB01j identifier manifest header changed')
if coverage_header != 'platform\tapp_name\texe_name_or_bundle_id\texpected_display_name':
    fail('CB01j coverage manifest header changed')

if len(expected_entry_lines) != 28:
    fail(f'CB01j manifest entries={len(expected_entry_lines)}, expected 28')
if len(expected_identifier_lines) != 212:
    fail(f'CB01j manifest identifiers={len(expected_identifier_lines)}, expected 212')
if len(expected_coverage_lines) != 49:
    fail(f'CB01j manifest coverage rows={len(expected_coverage_lines)}, expected 49')
if len(set(expected_entry_lines)) != len(expected_entry_lines):
    fail('CB01j entry manifest contains duplicate exact rows')
if len(set(expected_identifier_lines)) != len(expected_identifier_lines):
    fail('CB01j identifier manifest contains duplicate exact rows')
if len(set(expected_coverage_lines)) != len(expected_coverage_lines):
    fail('CB01j coverage manifest contains duplicate exact rows')

live_source_files = {
    'entries': 'catalog-sources/core-entries.tsv',
    'identifiers': 'catalog-sources/core-identifiers.tsv',
    'coverage': 'catalog-sources/coverage-names.tsv',
}
live_lines = {}
for label, path in live_source_files.items():
    _, lines = raw_rows(path)
    live_lines[label] = collections.Counter(lines)
for label, expected_lines in (
    ('entries', expected_entry_lines),
    ('identifiers', expected_identifier_lines),
    ('coverage', expected_coverage_lines),
):
    missing = [row for row in expected_lines if live_lines[label][row] < 1]
    if missing:
        fail(f'{len(missing)} historical CB01j {label} rows are missing or altered; first: {missing[0][:180]}')

source_counts = {
    'entries': len(dict_rows('catalog-sources/core-entries.tsv')),
    'identifiers': len(dict_rows('catalog-sources/core-identifiers.tsv')),
    'aliases': len(dict_rows('catalog-sources/core-process-aliases.tsv')),
    'coverage': len(dict_rows('catalog-sources/coverage-names.tsv')),
}
if source_counts != {'entries': 751, 'identifiers': 2290, 'aliases': 112, 'coverage': 1131}:
    fail(f'curated source counts {source_counts!r}, expected final merged security/network corpus counts')

manifest_entries = dict_rows('.devin/task-inputs/catalog/cb01j/entries.expected.tsv')
manifest_identifiers = dict_rows('.devin/task-inputs/catalog/cb01j/identifiers.expected.tsv')
manifest_coverage = dict_rows('.devin/task-inputs/catalog/cb01j/coverage.expected.tsv')
live_entries = dict_rows('catalog-sources/core-entries.tsv')
live_identifiers = dict_rows('catalog-sources/core-identifiers.tsv')
live_entry_by_name = {normalize_entry_name(row['name']): row for row in live_entries}
if len(live_entry_by_name) != len(live_entries):
    fail('live core entries contain duplicate normalized entry names')

manifest_entry_names = {row['name'] for row in manifest_entries}
if manifest_entry_names != expected_new_entries:
    fail('CB01j manifest entry-name set differs from the historical 28-product set')
if any(row['kind'] != 'process' for row in manifest_entries):
    fail('CB01j new product rows must all be process entries')
if collections.Counter(row['platform'] for row in manifest_entries) != collections.Counter({'any': 12, 'windows': 10, 'macos': 3, 'linux': 3}):
    fail(f"CB01j entry platform distribution {collections.Counter(row['platform'] for row in manifest_entries)!r}")
if collections.Counter(row['category'] for row in manifest_entries) != collections.Counter({'security': 27, 'update': 1}):
    fail(f"CB01j entry category distribution {collections.Counter(row['category'] for row in manifest_entries)!r}")
if any(row['source_id'] != 'SRC-PROJECT' or row['licence'] != 'CC0' for row in manifest_entries):
    fail('not every CB01j new entry is project-curated CC0/SRC-PROJECT metadata')
if any(not row['homepage_url'].startswith('https://') for row in manifest_entries):
    fail('not every CB01j new entry has an HTTPS homepage')
if any(row['icon'] for row in manifest_entries):
    fail('CB01j unexpectedly uses icon identifiers; the batch had no new icons')

forbidden = re.compile(r'(?<![A-Za-z])(?:safe|secure|malware|recommended|dangerous|hacking tool|trusted)(?![A-Za-z])', re.IGNORECASE)
for row in manifest_entries:
    text = row['summary'] + ' ' + row['description']
    if forbidden.search(text):
        fail(f'forbidden verdict/marketing word in CB01j entry text for {row["name"]}')
    if 'http://' in text.lower() or 'https://' in text.lower():
        fail(f'vendor URL embedded in CB01j prose for {row["name"]}; homepages belong in homepage_url')

for name in sorted(expected_extended_entries):
    if name not in live_entry_by_name:
        fail(f'existing entry {name} required for CB01j extension is missing')

type_counts = collections.Counter(row['id_type'] for row in manifest_identifiers)
if type_counts != collections.Counter({'exe_name': 146, 'systemd_unit': 36, 'win_service': 14, 'bundle_id': 10, 'launchd_label': 6}):
    fail(f'CB01j identifier type distribution {type_counts!r}')
platform_counts = collections.Counter(row['platform'] for row in manifest_identifiers)
if platform_counts != collections.Counter({'windows': 105, 'linux': 54, 'macos': 44, 'any': 9}):
    fail(f'CB01j identifier platform distribution {platform_counts!r}')
assignment_counts = collections.Counter('new' if row['entry_name'] in expected_new_entries else 'extended' if row['entry_name'] in expected_extended_entries else 'unexpected' for row in manifest_identifiers)
if assignment_counts != collections.Counter({'new': 156, 'extended': 56}):
    fail(f'CB01j new/existing identifier assignment {assignment_counts!r}')
if any(row['id_type'] == 'exe_path' for row in manifest_identifiers):
    fail('CB01j contains an exe_path identifier even though security products must not use protected-path convenience identifiers')
if any(row['platform'] == 'windows' and row['id_type'] == 'exe_name' and not row['value'].lower().endswith('.exe') for row in manifest_identifiers):
    fail('CB01j has a Windows exe_name without .exe')
if any(row['id_type'] == 'systemd_unit' and row['platform'] != 'linux' for row in manifest_identifiers):
    fail('CB01j has a non-Linux systemd_unit')
if any(row['id_type'] in {'launchd_label', 'bundle_id'} and row['platform'] != 'macos' for row in manifest_identifiers):
    fail('CB01j has a non-macOS launchd/bundle identifier')
if any(row['id_type'] == 'win_service' and row['platform'] != 'windows' for row in manifest_identifiers):
    fail('CB01j has a non-Windows win_service')

owners = {}
duplicate_keys = []
for row in live_identifiers:
    normalized_entry = normalize_entry_name(row['entry_name'])
    normalized_value = normalize_identifier(row['id_type'], row['value'], row['platform'])
    key = (row['id_type'], normalized_value)
    if key in owners:
        duplicate_keys.append((key, owners[key], normalized_entry))
    else:
        owners[key] = normalized_entry
if duplicate_keys:
    fail(f'live core identifiers contain normalized duplicate keys; first {duplicate_keys[0]!r}')

positive_coverage = [row for row in manifest_coverage if row['expected_display_name'] != '<no protected-path match>']
negative_coverage = [row for row in manifest_coverage if row['expected_display_name'] == '<no protected-path match>']
if len(positive_coverage) != 48 or len(negative_coverage) != 1:
    fail(f'CB01j coverage positive/negative counts {(len(positive_coverage), len(negative_coverage))!r}, expected (48, 1)')
if collections.Counter(row['platform'] for row in positive_coverage) != collections.Counter({'windows': 23, 'macos': 13, 'linux': 12}):
    fail(f"CB01j positive coverage platform distribution {collections.Counter(row['platform'] for row in positive_coverage)!r}")
if len(negative_coverage) == 1 and (
    negative_coverage[0]['platform'] != 'windows'
    or negative_coverage[0]['app_name'] != 'microsoft-defender-endpoint'
    or negative_coverage[0]['exe_name_or_bundle_id'] != r'C:\Users\coverage-user\MsSense.exe'
):
    fail(f'CB01j negative coverage sentinel changed: {negative_coverage[0]!r}')

coverage_identifier_index = collections.defaultdict(list)
for row in manifest_identifiers:
    normalized_value = normalize_identifier(row['id_type'], row['value'], row['platform'])
    coverage_identifier_index[(row['entry_name'], row['platform'], normalized_value)].append(row)
for row in positive_coverage:
    owner = live_entry_by_name.get(normalize_entry_name(row['app_name']))
    if owner is None:
        fail(f'coverage row owner {row["app_name"]} missing')
        continue
    if owner['display_name'] != row['expected_display_name']:
        fail(f'coverage display mismatch for {row["app_name"]}: {row["expected_display_name"]!r} != {owner["display_name"]!r}')
    candidates = []
    for platform in {row['platform'], 'any'}:
        for id_type in ('exe_name', 'bundle_id', 'launchd_label', 'win_service', 'systemd_unit'):
            normalized_candidate = normalize_identifier(id_type, row['exe_name_or_bundle_id'], row['platform'])
            candidates.extend(coverage_identifier_index.get((row['app_name'], platform, normalized_candidate), []))
    if not candidates:
        fail(f'positive CB01j coverage row {row!r} does not correspond to a batch identifier owned by the same entry')

main_path = Path('crates/snm-app/assets/catalog.sqlite')
if not main_path.is_file():
    fail('crates/snm-app/assets/catalog.sqlite missing')
else:
    conn = sqlite3.connect(f'file:{main_path}?mode=ro', uri=True)
    metadata = dict(conn.execute('SELECT key,value FROM meta'))
    if metadata.get('schema_version') != '4':
        fail(f'main catalog schema_version={metadata.get("schema_version")!r}, expected 4 after DT10')
    base_counts = (
        conn.execute('SELECT COUNT(*) FROM entry').fetchone()[0],
        conn.execute('SELECT COUNT(*) FROM identifier').fetchone()[0],
    )
    if base_counts != (14464, 64144):
        fail(f'main generated base counts {base_counts!r}, expected (14464, 64144)')
    additive_counts = {
        table: conn.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]
        for table in ('entry_expected_domains', 'entry_location_hints', 'entry_profile', 'domain_purpose_tags')
    }
    if additive_counts != {
        'entry_expected_domains': 235,
        'entry_location_hints': 49,
        'entry_profile': 300,
        'domain_purpose_tags': 300,
    }:
        fail(f'unexpected schema-4 additive counts during CB01j reconciliation: {additive_counts!r}')

    sqlite_entries = {}
    for row in conn.execute('SELECT kind,platform,name,display_name,summary,description,publisher,category,homepage_url,source_id,licence,attribution,icon FROM entry'):
        key = tuple(row)
        sqlite_entries[key] = sqlite_entries.get(key, 0) + 1
    missing_sqlite_entries = []
    for line in expected_entry_lines:
        c = line.split('\t')
        key = (c[0], c[1], normalize_entry_name(c[2]), c[3], c[4], c[5], c[6], c[7], c[8], c[9], c[10], c[11], c[12])
        if key not in sqlite_entries:
            missing_sqlite_entries.append(c[2])
    if missing_sqlite_entries:
        fail(f'CB01j entries missing/normalized differently in generated SQLite: {missing_sqlite_entries[:5]!r}')

    sqlite_identifiers = set()
    for name, id_type, value, protocol, platform in conn.execute('''
        SELECT e.name,i.id_type,i.value,COALESCE(i.protocol,''),COALESCE(i.platform,'')
        FROM identifier i JOIN entry e ON e.id=i.entry_id
    '''):
        sqlite_identifiers.add((name, id_type, value, protocol or '', platform or ''))
    missing_sqlite_identifiers = []
    for row in manifest_identifiers:
        value = normalize_identifier(row['id_type'], row['value'], row['platform'])
        key = (normalize_entry_name(row['entry_name']), row['id_type'], value, row['protocol'], row['platform'])
        if key not in sqlite_identifiers:
            missing_sqlite_identifiers.append(key)
    if missing_sqlite_identifiers:
        fail(f'{len(missing_sqlite_identifiers)} CB01j identifiers missing/normalized differently in generated SQLite; first {missing_sqlite_identifiers[0]!r}')
    conn.close()

report_path = Path('docs/catalog-cb01j-reconciliation.md')
if not report_path.is_file():
    fail('docs/catalog-cb01j-reconciliation.md missing')
else:
    report = report_path.read_text(encoding='utf-8')
    for needle in (
        'The released 1.0.2 batch is already present in `feature/2.0.0`',
        '**no duplicate product entries and no replacement catalog data**',
        '| new product-level entries | 28 |',
        '| existing entries extended | 9 |',
        '| identifier rows added by the original batch | 212 |',
        '146 `exe_name`, 36 `systemd_unit`, 14',
        'SEC-09\'s original shorthand',
        'generic catalog identity-confidence',
        'Cybereason was wholly skipped',
        'F-Secure consumer was wholly skipped',
        'McAfee consumer was wholly skipped',
        'afwServ.exe',
        'sfc.exe',
        'CrowdStrike Falcon macOS `falcond` was not added',
        'ESET Linux `esets_daemon` was not added',
        'no endpoint product was runtime-tested on Windows, macOS, or Linux',
        '## Feature/2.0.0 implementation-phase validation',
        'No catalog-builder execution, `snm-app`/`snm-app-ui` compilation',
    ):
        if needle not in report:
            fail(f'reconciliation report missing required evidence marker: {needle}')
    missing_names = sorted(name for name in expected_new_entries if f'`{name}`' not in report)
    if missing_names:
        fail(f'reconciliation report does not enumerate all new entries; missing {missing_names!r}')
    missing_extended = sorted(name for name in expected_extended_entries if f'`{name}`' not in report)
    if missing_extended:
        fail(f'reconciliation report does not enumerate all extended entries; missing {missing_extended!r}')

if errors:
    for error in errors:
        print(f'cb01j: FAIL {error}', file=sys.stderr)
    raise SystemExit(1)
print('cb01j: PASS restored inputs, byte-identical merged rows, exact counts, coverage shape, generated artifact rows, source evidence, and decision-boundary documentation')
PY
