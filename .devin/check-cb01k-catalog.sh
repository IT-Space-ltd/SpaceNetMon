#!/usr/bin/env bash
# Read-only CB01k reconciliation gate. It validates that the released 1.0.2
# monitoring/logging batch survived the HF102 merge byte-for-byte and that the
# restored authoritative inputs/report keep the batch boundaries explicit.
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

if ! git diff --quiet HEAD -- \
    catalog-sources/core-entries.tsv \
    catalog-sources/core-identifiers.tsv \
    catalog-sources/core-process-aliases.tsv \
    catalog-sources/coverage-names.tsv; then
    echo 'cb01k: FAIL base security/network corpus TSV inputs changed in this row' >&2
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
    '.devin/task-inputs/catalog/cb01k/entries.expected.tsv': '1e9e9d3f627da4a3da1ce1c58904fc1548058662e465d76d5f347f2ccc2695bc',
    '.devin/task-inputs/catalog/cb01k/identifiers.expected.tsv': '0f0d8ab87f23563309dff2c8543ce6f851f805c097b77a6e4e561f8d46992633',
    '.devin/task-inputs/catalog/cb01k/coverage.expected.tsv': '3183742f4a7398b5e317a54505aca88091a47caf32e732e380c6dbdfdfcf294b',
}
for path, expected in required_hashes.items():
    if not Path(path).is_file():
        fail(f'{path} missing')
    elif sha256(path) != expected:
        fail(f'{path} SHA-256 is {sha256(path)}, expected immutable historical input {expected}')

for path, marker in (
    ('.devin/task-inputs/catalog/README.md', 'immutable 1.0.2 hotfix input documents'),
    ('.devin/task-inputs/catalog/cb01k/README.md', 'immutable reconciliation evidence'),
):
    if not Path(path).is_file():
        fail(f'{path} missing')
    elif marker not in Path(path).read_text(encoding='utf-8'):
        fail(f'{path} missing archive-boundary marker {marker!r}')

expected_new_entries = {
    'sysmon', 'wazuh-agent', 'ossec-hids', 'osquery', 'velociraptor', 'falco',
    'tetragon', 'aide', 'tripwire', 'auditd', 'suricata', 'snort', 'zeek',
    'ntopng', 'darkstat', 'vnstat', 'elastic-agent', 'filebeat', 'winlogbeat',
    'metricbeat', 'packetbeat', 'auditbeat', 'splunk', 'graylog-sidecar',
    'fluent-bit', 'syslog-ng', 'telegraf', 'grafana-alloy', 'datadog-agent',
    'zabbix-agent', 'zabbix-agent-2', 'nagios-nrpe', 'prometheus',
    'node-exporter', 'netdata', 'net-snmp-agent', 'net-snmp-trap-receiver',
    'microsoft-monitoring-agent', 'azure-monitor-agent', 'crowdsec', 'nessus',
    'greenbone-vulnerability-manager', 'openvas-scanner', 'openvasd',
    'grafana-agent',
}
expected_extended_entries = set()

entry_header, expected_entry_lines = raw_rows('.devin/task-inputs/catalog/cb01k/entries.expected.tsv')
identifier_header, expected_identifier_lines = raw_rows('.devin/task-inputs/catalog/cb01k/identifiers.expected.tsv')
coverage_header, expected_coverage_lines = raw_rows('.devin/task-inputs/catalog/cb01k/coverage.expected.tsv')
if entry_header != 'kind\tplatform\tname\tdisplay_name\tsummary\tdescription\tpublisher\tcategory\thomepage_url\tsource_id\tlicence\tattribution\ticon':
    fail('CB01k entry manifest header changed')
if identifier_header != 'entry_name\tid_type\tvalue\tprotocol\tplatform':
    fail('CB01k identifier manifest header changed')
if coverage_header != 'platform\tapp_name\texe_name_or_bundle_id\texpected_display_name':
    fail('CB01k coverage manifest header changed')

if len(expected_entry_lines) != 45:
    fail(f'CB01k manifest entries={len(expected_entry_lines)}, expected 45')
if len(expected_identifier_lines) != 219:
    fail(f'CB01k manifest identifiers={len(expected_identifier_lines)}, expected 219')
if len(expected_coverage_lines) != 62:
    fail(f'CB01k manifest coverage rows={len(expected_coverage_lines)}, expected 62')
if len(set(expected_entry_lines)) != len(expected_entry_lines):
    fail('CB01k entry manifest contains duplicate exact rows')
if len(set(expected_identifier_lines)) != len(expected_identifier_lines):
    fail('CB01k identifier manifest contains duplicate exact rows')
if len(set(expected_coverage_lines)) != len(expected_coverage_lines):
    fail('CB01k coverage manifest contains duplicate exact rows')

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
        fail(f'{len(missing)} historical CB01k {label} rows are missing or altered; first: {missing[0][:180]}')

source_counts = {
    'entries': len(dict_rows('catalog-sources/core-entries.tsv')),
    'identifiers': len(dict_rows('catalog-sources/core-identifiers.tsv')),
    'aliases': len(dict_rows('catalog-sources/core-process-aliases.tsv')),
    'coverage': len(dict_rows('catalog-sources/coverage-names.tsv')),
}
if source_counts != {'entries': 751, 'identifiers': 2290, 'aliases': 112, 'coverage': 1131}:
    fail(f'curated source counts {source_counts!r}, expected final merged security/network corpus counts')

manifest_entries = dict_rows('.devin/task-inputs/catalog/cb01k/entries.expected.tsv')
manifest_identifiers = dict_rows('.devin/task-inputs/catalog/cb01k/identifiers.expected.tsv')
manifest_coverage = dict_rows('.devin/task-inputs/catalog/cb01k/coverage.expected.tsv')
live_entries = dict_rows('catalog-sources/core-entries.tsv')
live_identifiers = dict_rows('catalog-sources/core-identifiers.tsv')
live_entry_by_name = {normalize_entry_name(row['name']): row for row in live_entries}
if len(live_entry_by_name) != len(live_entries):
    fail('live core entries contain duplicate normalized entry names')

manifest_entry_names = {row['name'] for row in manifest_entries}
if manifest_entry_names != expected_new_entries:
    fail('CB01k manifest entry-name set differs from the historical 45-product set')
if any(row['kind'] != 'process' for row in manifest_entries):
    fail('CB01k new product rows must all be process entries')
if collections.Counter(row['platform'] for row in manifest_entries) != collections.Counter({'any': 35, 'linux': 8, 'windows': 2}):
    fail(f"CB01k entry platform distribution {collections.Counter(row['platform'] for row in manifest_entries)!r}")
if collections.Counter(row['category'] for row in manifest_entries) != collections.Counter({'system-management': 19, 'security': 16, 'logging': 10}):
    fail(f"CB01k entry category distribution {collections.Counter(row['category'] for row in manifest_entries)!r}")
if any(row['source_id'] != 'SRC-PROJECT' or row['licence'] != 'CC0' for row in manifest_entries):
    fail('not every CB01k new entry is project-curated CC0/SRC-PROJECT metadata')
if any(not row['homepage_url'].startswith('https://') for row in manifest_entries):
    fail('not every CB01k new entry has an HTTPS homepage')
if any(row['icon'] for row in manifest_entries):
    fail('CB01k unexpectedly uses icon identifiers; the batch had no new icons')

forbidden = re.compile(r'(?<![A-Za-z])(?:safe|secure|malware|recommended|dangerous|hacking tool|trusted)(?![A-Za-z])', re.IGNORECASE)
for row in manifest_entries:
    text = row['summary'] + ' ' + row['description']
    if forbidden.search(text):
        fail(f'forbidden verdict/marketing word in CB01k entry text for {row["name"]}')
    if 'http://' in text.lower() or 'https://' in text.lower():
        fail(f'vendor URL embedded in CB01k prose for {row["name"]}; homepages belong in homepage_url')

for name in sorted(expected_extended_entries):
    if name not in live_entry_by_name:
        fail(f'existing entry {name} required for CB01k extension is missing')

type_counts = collections.Counter(row['id_type'] for row in manifest_identifiers)
if type_counts != collections.Counter({'exe_name': 104, 'systemd_unit': 60, 'win_service': 36, 'launchd_label': 16, 'bundle_id': 3}):
    fail(f'CB01k identifier type distribution {type_counts!r}')
platform_counts = collections.Counter(row['platform'] for row in manifest_identifiers)
if platform_counts != collections.Counter({'windows': 79, 'linux': 76, 'any': 43, 'macos': 21}):
    fail(f'CB01k identifier platform distribution {platform_counts!r}')
assignment_counts = collections.Counter('new' if row['entry_name'] in expected_new_entries else 'extended' if row['entry_name'] in expected_extended_entries else 'unexpected' for row in manifest_identifiers)
if assignment_counts != collections.Counter({'new': 219}):
    fail(f'CB01k new/existing identifier assignment {assignment_counts!r}')
if any(row['id_type'] == 'exe_path' for row in manifest_identifiers):
    fail('CB01k contains an exe_path identifier even though monitoring/logging products must not use protected-path convenience identifiers')
if any(row['platform'] == 'windows' and row['id_type'] == 'exe_name' and not row['value'].lower().endswith('.exe') for row in manifest_identifiers):
    fail('CB01k has a Windows exe_name without .exe')
if any(row['id_type'] == 'systemd_unit' and row['platform'] != 'linux' for row in manifest_identifiers):
    fail('CB01k has a non-Linux systemd_unit')
if any(row['id_type'] in {'launchd_label', 'bundle_id'} and row['platform'] != 'macos' for row in manifest_identifiers):
    fail('CB01k has a non-macOS launchd/bundle identifier')
if any(row['id_type'] == 'win_service' and row['platform'] != 'windows' for row in manifest_identifiers):
    fail('CB01k has a non-Windows win_service')

splunk_units = collections.Counter(
    row['value'] for row in manifest_identifiers
    if row['entry_name'] == 'splunk' and row['id_type'] == 'systemd_unit'
)
if splunk_units != collections.Counter({'Splunkd.service': 1, 'splunkd.service': 1}):
    fail(f'CB01k Splunk systemd case-sensitive pair changed: {splunk_units!r}')

overlap_types = collections.defaultdict(set)
for row in manifest_identifiers:
    if row['platform'] == 'macos' and row['id_type'] in {'bundle_id', 'launchd_label'}:
        overlap_types[(row['entry_name'], row['value'])].add(row['id_type'])
for key in (('osquery', 'io.osquery.agent'), ('elastic-agent', 'co.elastic.elastic-agent')):
    if overlap_types.get(key) != {'bundle_id', 'launchd_label'}:
        fail(f'CB01k overlapping bundle/launchd evidence changed for {key}: {overlap_types.get(key)!r}')

catalog_rs_path = Path('crates/snm-app/src/catalog.rs')
if not catalog_rs_path.is_file():
    fail('crates/snm-app/src/catalog.rs missing')
else:
    catalog_rs = catalog_rs_path.read_text(encoding='utf-8')
    if 'matches!(id_type, "launchd_label" | "systemd_unit")' not in catalog_rs or 'value.trim().to_string()' not in catalog_rs:
        fail('catalog service-identifier lookup no longer visibly preserves launchd/systemd case')
    production_bundle = catalog_rs.find('found = catalog.lookup_bundle_id_name_only(bundle_id);')
    production_service = catalog_rs.find('found = catalog.lookup_service_identifier(kind, value);')
    if production_bundle < 0 or production_service < 0 or production_bundle > production_service:
        fail('production catalog lookup no longer visibly tries bundle identity before service identity')
    coverage_bundle = catalog_rs.find('} else if is_bundle_row {')
    coverage_launchd = catalog_rs.find('} else if is_launchd_row {')
    if coverage_bundle < 0 or coverage_launchd < 0 or coverage_bundle > coverage_launchd:
        fail('coverage harness no longer tries overlapping bundle identity before launchd identity')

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
if len(positive_coverage) != 61 or len(negative_coverage) != 1:
    fail(f'CB01k coverage positive/negative counts {(len(positive_coverage), len(negative_coverage))!r}, expected (61, 1)')
if collections.Counter(row['platform'] for row in positive_coverage) != collections.Counter({'windows': 25, 'linux': 21, 'macos': 15}):
    fail(f"CB01k positive coverage platform distribution {collections.Counter(row['platform'] for row in positive_coverage)!r}")
if len(negative_coverage) == 1 and (
    negative_coverage[0]['platform'] != 'windows'
    or negative_coverage[0]['app_name'] != 'sysmon'
    or negative_coverage[0]['exe_name_or_bundle_id'] != r'C:\Users\coverage-user\Sysmon64.exe'
):
    fail(f'CB01k negative coverage sentinel changed: {negative_coverage[0]!r}')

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
        fail(f'positive CB01k coverage row {row!r} does not correspond to a batch identifier owned by the same entry')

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
        fail(f'unexpected schema-4 additive counts during CB01k reconciliation: {additive_counts!r}')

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
        fail(f'CB01k entries missing/normalized differently in generated SQLite: {missing_sqlite_entries[:5]!r}')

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
        fail(f'{len(missing_sqlite_identifiers)} CB01k identifiers missing/normalized differently in generated SQLite; first {missing_sqlite_identifiers[0]!r}')
    conn.close()

report_path = Path('docs/catalog-cb01k-reconciliation.md')
if not report_path.is_file():
    fail('docs/catalog-cb01k-reconciliation.md missing')
else:
    report = report_path.read_text(encoding='utf-8')
    for needle in (
        'The released 1.0.2 batch is already present in `feature/2.0.0`',
        '**no duplicate product entries and no replacement catalog data**',
        '| new product-level entries | 45 |',
        '| existing entries extended | 0 |',
        '| identifier rows added by the original batch | 219 |',
        '104 `exe_name`, 60 `systemd_unit`, 36',
        'SEC-09\'s original shorthand',
        'generic catalog identity-confidence',
        'fail2ban was wholly skipped',
        'Fluentd was wholly skipped',
        '`ospd-openvas` was wholly skipped',
        'Lynis was wholly skipped',
        'Security Onion was not given a separate entry',
        'Grafana Alloy has no bare `alloy` executable identifier',
        'Telegraf has no direct `telegraf` process-name identifier',
        'Datadog has no direct generic executable-name identifiers',
        '`Splunkd.service` and `splunkd.service` are both deliberate',
        'systemd unit names are case-sensitive',
        'bundle identity before launchd service identity',
        'no monitoring or logging product was runtime-tested on Windows, macOS, or Linux',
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
        print(f'cb01k: FAIL {error}', file=sys.stderr)
    raise SystemExit(1)
print('cb01k: PASS restored inputs, byte-identical merged rows, exact counts, coverage shape, generated artifact rows, source evidence, and decision-boundary documentation')
PY
