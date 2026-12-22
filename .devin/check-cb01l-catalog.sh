#!/usr/bin/env bash
# Read-only CB01l reconciliation gate. It validates that the released 1.0.2
# network/security-testing batch survived the HF102 merge byte-for-byte and that the
# restored authoritative inputs/report keep the batch boundaries explicit.
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

if ! git diff --quiet HEAD -- \
    catalog-sources/core-entries.tsv \
    catalog-sources/core-identifiers.tsv \
    catalog-sources/core-process-aliases.tsv \
    catalog-sources/coverage-names.tsv; then
    echo 'cb01l: FAIL base security/network corpus TSV inputs changed in this row' >&2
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
    '.devin/task-inputs/catalog/cb01l/entries.expected.tsv': '48e402a6e20dc2b846f9c4efc134fa2fc6f82f0b1ce35304f4f17e8639ac3c16',
    '.devin/task-inputs/catalog/cb01l/identifiers.expected.tsv': 'fb707433ef0cfffaab0854b273d181b3f19d25825e1c56ef9ac7ccc049be091d',
    '.devin/task-inputs/catalog/cb01l/coverage.expected.tsv': '8342cfe49ab7783187645327667874565a5bf8c736b397d7838360c7f34c3e46',
}
for path, expected in required_hashes.items():
    if not Path(path).is_file():
        fail(f'{path} missing')
    elif sha256(path) != expected:
        fail(f'{path} SHA-256 is {sha256(path)}, expected immutable historical input {expected}')

for path, marker in (
    ('.devin/task-inputs/catalog/README.md', 'immutable 1.0.2 hotfix input documents'),
    ('.devin/task-inputs/catalog/cb01l/README.md', 'immutable reconciliation evidence'),
):
    if not Path(path).is_file():
        fail(f'{path} missing')
    elif marker not in Path(path).read_text(encoding='utf-8'):
        fail(f'{path} missing archive-boundary marker {marker!r}')

expected_new_entries = {
    'masscan', 'zmap', 'rustscan', 'hping3', 'arp-scan', 'nbtscan', 'fping',
    'advanced-ip-scanner', 'angry-ip-scanner', 'nuclei', 'gobuster', 'ffuf',
    'feroxbuster', 'amass', 'burp-suite', 'owasp-zap', 'mitmproxy',
    'charles-proxy', 'fiddler-everywhere', 'proxyman', 'john-the-ripper',
    'hashcat', 'aircrack-ng', 'kismet', 'bettercap', 'ettercap', 'netcat',
    'socat', 'dig', 'host', 'whois', 'openssl', 'smbclient', 'iperf2',
    'nuttcp', 'ngrep', 'tcpflow', 'termshark', 'trippy', 'gping', 'nethogs',
    'iftop', 'bmon', 'psexec', 'npcap', 'cloudflared',
}
expected_extended_entries = {'wireshark'}

entry_header, expected_entry_lines = raw_rows('.devin/task-inputs/catalog/cb01l/entries.expected.tsv')
identifier_header, expected_identifier_lines = raw_rows('.devin/task-inputs/catalog/cb01l/identifiers.expected.tsv')
coverage_header, expected_coverage_lines = raw_rows('.devin/task-inputs/catalog/cb01l/coverage.expected.tsv')
if entry_header != 'kind\tplatform\tname\tdisplay_name\tsummary\tdescription\tpublisher\tcategory\thomepage_url\tsource_id\tlicence\tattribution\ticon':
    fail('CB01l entry manifest header changed')
if identifier_header != 'entry_name\tid_type\tvalue\tprotocol\tplatform':
    fail('CB01l identifier manifest header changed')
if coverage_header != 'platform\tapp_name\texe_name_or_bundle_id\texpected_display_name':
    fail('CB01l coverage manifest header changed')

if len(expected_entry_lines) != 46:
    fail(f'CB01l manifest entries={len(expected_entry_lines)}, expected 46')
if len(expected_identifier_lines) != 184:
    fail(f'CB01l manifest identifiers={len(expected_identifier_lines)}, expected 184')
if len(expected_coverage_lines) != 71:
    fail(f'CB01l manifest coverage rows={len(expected_coverage_lines)}, expected 71')
if len(set(expected_entry_lines)) != len(expected_entry_lines):
    fail('CB01l entry manifest contains duplicate exact rows')
if len(set(expected_identifier_lines)) != len(expected_identifier_lines):
    fail('CB01l identifier manifest contains duplicate exact rows')
if len(set(expected_coverage_lines)) != len(expected_coverage_lines):
    fail('CB01l coverage manifest contains duplicate exact rows')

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
        fail(f'{len(missing)} historical CB01l {label} rows are missing or altered; first: {missing[0][:180]}')

source_counts = {
    'entries': len(dict_rows('catalog-sources/core-entries.tsv')),
    'identifiers': len(dict_rows('catalog-sources/core-identifiers.tsv')),
    'aliases': len(dict_rows('catalog-sources/core-process-aliases.tsv')),
    'coverage': len(dict_rows('catalog-sources/coverage-names.tsv')),
}
if source_counts != {'entries': 751, 'identifiers': 2290, 'aliases': 112, 'coverage': 1131}:
    fail(f'curated source counts {source_counts!r}, expected final merged security/network corpus counts')

manifest_entries = dict_rows('.devin/task-inputs/catalog/cb01l/entries.expected.tsv')
manifest_identifiers = dict_rows('.devin/task-inputs/catalog/cb01l/identifiers.expected.tsv')
manifest_coverage = dict_rows('.devin/task-inputs/catalog/cb01l/coverage.expected.tsv')
live_entries = dict_rows('catalog-sources/core-entries.tsv')
live_identifiers = dict_rows('catalog-sources/core-identifiers.tsv')
live_entry_by_name = {normalize_entry_name(row['name']): row for row in live_entries}
if len(live_entry_by_name) != len(live_entries):
    fail('live core entries contain duplicate normalized entry names')

manifest_entry_names = {row['name'] for row in manifest_entries}
if manifest_entry_names != expected_new_entries:
    fail('CB01l manifest entry-name set differs from the historical 46-product set')
if any(row['kind'] != 'process' for row in manifest_entries):
    fail('CB01l new product rows must all be process entries')
if collections.Counter(row['platform'] for row in manifest_entries) != collections.Counter({'any': 27, 'linux': 13, 'windows': 5, 'macos': 1}):
    fail(f"CB01l entry platform distribution {collections.Counter(row['platform'] for row in manifest_entries)!r}")
if collections.Counter(row['category'] for row in manifest_entries) != collections.Counter({'network-tools': 46}):
    fail(f"CB01l entry category distribution {collections.Counter(row['category'] for row in manifest_entries)!r}")
if any(row['source_id'] != 'SRC-PROJECT' or row['licence'] != 'CC0' for row in manifest_entries):
    fail('not every CB01l new entry is project-curated CC0/SRC-PROJECT metadata')
if any(not row['homepage_url'].startswith('https://') for row in manifest_entries):
    fail('not every CB01l new entry has an HTTPS homepage')
if any(row['icon'] for row in manifest_entries):
    fail('CB01l unexpectedly uses icon identifiers; the batch had no new icons')

forbidden = re.compile(r'(?<![A-Za-z])(?:safe|secure|malware|recommended|dangerous|hacking tool|trusted)(?![A-Za-z])', re.IGNORECASE)
for row in manifest_entries:
    text = row['summary'] + ' ' + row['description']
    if forbidden.search(text):
        fail(f'forbidden verdict/marketing word in CB01l entry text for {row["name"]}')
    if 'http://' in text.lower() or 'https://' in text.lower():
        fail(f'vendor URL embedded in CB01l prose for {row["name"]}; homepages belong in homepage_url')

for name in sorted(expected_extended_entries):
    if name not in live_entry_by_name:
        fail(f'existing entry {name} required for CB01l extension is missing')

type_counts = collections.Counter(row['id_type'] for row in manifest_identifiers)
if type_counts != collections.Counter({'exe_name': 172, 'bundle_id': 5, 'win_service': 2, 'exe_path': 2, 'systemd_unit': 2, 'launchd_label': 1}):
    fail(f'CB01l identifier type distribution {type_counts!r}')
platform_counts = collections.Counter(row['platform'] for row in manifest_identifiers)
if platform_counts != collections.Counter({'linux': 67, 'windows': 60, 'any': 39, 'macos': 18}):
    fail(f'CB01l identifier platform distribution {platform_counts!r}')
assignment_counts = collections.Counter('new' if row['entry_name'] in expected_new_entries else 'extended' if row['entry_name'] in expected_extended_entries else 'unexpected' for row in manifest_identifiers)
if assignment_counts != collections.Counter({'new': 149, 'extended': 35}):
    fail(f'CB01l new/existing identifier assignment {assignment_counts!r}')
batch_paths = sorted(
    row['value'] for row in manifest_identifiers if row['id_type'] == 'exe_path'
)
if batch_paths != sorted([
    r'C:\Windows\System32\Npcap\NpcapHelper.exe',
    r'C:\Windows\System32\Npcap\WlanHelper.exe',
]):
    fail(f'CB01l protected exe_path rows changed: {batch_paths!r}')
if any(
    row['id_type'] == 'exe_path' and (
        row['entry_name'] != 'npcap'
        or row['platform'] != 'windows'
        or not normalize_exe_path('windows', row['value']).startswith('c:/windows/system32/npcap/')
    )
    for row in manifest_identifiers
):
    fail('CB01l has an exe_path outside the protected Windows System32 Npcap boundary')
if any(row['platform'] == 'windows' and row['id_type'] == 'exe_name' and not row['value'].lower().endswith('.exe') for row in manifest_identifiers):
    fail('CB01l has a Windows exe_name without .exe')
if any(row['id_type'] == 'systemd_unit' and row['platform'] != 'linux' for row in manifest_identifiers):
    fail('CB01l has a non-Linux systemd_unit')
if any(row['id_type'] in {'launchd_label', 'bundle_id'} and row['platform'] != 'macos' for row in manifest_identifiers):
    fail('CB01l has a non-macOS launchd/bundle identifier')
if any(row['id_type'] == 'win_service' and row['platform'] != 'windows' for row in manifest_identifiers):
    fail('CB01l has a non-Windows win_service')

dual_use_entries = {
    'masscan', 'zmap', 'rustscan', 'hping3', 'arp-scan', 'nbtscan', 'fping',
    'advanced-ip-scanner', 'angry-ip-scanner', 'nuclei', 'gobuster', 'ffuf',
    'feroxbuster', 'amass', 'burp-suite', 'owasp-zap', 'mitmproxy',
    'charles-proxy', 'fiddler-everywhere', 'proxyman', 'john-the-ripper',
    'hashcat', 'aircrack-ng', 'kismet', 'bettercap', 'ettercap',
}
for row in manifest_entries:
    if row['name'] in dual_use_entries and 'It is also used by attackers.' not in row['description']:
        fail(f'CB01l dual-use entry lacks the required factual attacker-use sentence: {row["name"]}')

psexec = next((row for row in manifest_entries if row['name'] == 'psexec'), None)
if psexec is None or psexec['description'] != 'A Microsoft Sysinternals tool for running programs on other Windows computers over the network. Administrators use it; it is also used by attackers.':
    fail('CB01l PsExec wording differs from the exact SEC-31 sentence')

wireshark_rows = [row for row in manifest_identifiers if row['entry_name'] == 'wireshark']
if len(wireshark_rows) != 35 or any(row['id_type'] != 'exe_name' for row in wireshark_rows):
    fail(f'CB01l Wireshark extension shape changed: {len(wireshark_rows)} rows')
if sum(1 for row in live_entries if normalize_entry_name(row['name']) == 'wireshark') != 1:
    fail('CB01l no longer has exactly one curated Wireshark entry')

forbidden_batch_values = {
    'zap', 'java', 'javaapplicationstub', 'msfconsole', 'sqlmap', 'nikto',
    'enum4linux', 'responder', 'speedtest-cli', 'mimikatz', 'lazagne',
    'rubeus', 'chisel', 'ligolo', 'cobaltstrike', 'sliver', 'empire', 'frp',
}
normalized_batch_values = {
    normalize_identifier(row['id_type'], row['value'], row['platform'])
    for row in manifest_identifiers
    if row['id_type'] == 'exe_name'
}
if normalized_batch_values & forbidden_batch_values:
    fail(f'CB01l contains excluded script/Java/generic tool identities: {sorted(normalized_batch_values & forbidden_batch_values)!r}')
if any(row['entry_name'] == 'ngrok' for row in manifest_identifiers):
    fail('CB01l incorrectly attached process identifiers to the generated ngrok cloud entry')

cloudflared_units = sorted(
    row['value'] for row in manifest_identifiers
    if row['entry_name'] == 'cloudflared' and row['id_type'] == 'systemd_unit'
)
if cloudflared_units != ['cloudflared-update.service', 'cloudflared.service']:
    fail(f'CB01l cloudflared systemd evidence changed: {cloudflared_units!r}')
psexec_service = [
    row for row in manifest_identifiers
    if row['entry_name'] == 'psexec' and row['id_type'] == 'win_service'
]
if len(psexec_service) != 1 or psexec_service[0]['value'] != 'PSEXESVC':
    fail(f'CB01l transient PsExec service evidence changed: {psexec_service!r}')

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
if len(positive_coverage) != 70 or len(negative_coverage) != 1:
    fail(f'CB01l coverage positive/negative counts {(len(positive_coverage), len(negative_coverage))!r}, expected (70, 1)')
if collections.Counter(row['platform'] for row in positive_coverage) != collections.Counter({'linux': 32, 'windows': 26, 'macos': 12}):
    fail(f"CB01l positive coverage platform distribution {collections.Counter(row['platform'] for row in positive_coverage)!r}")
if len(negative_coverage) == 1 and (
    negative_coverage[0]['platform'] != 'windows'
    or negative_coverage[0]['app_name'] != 'npcap'
    or negative_coverage[0]['exe_name_or_bundle_id'] != r'C:\Users\coverage-user\NpcapHelper.exe'
):
    fail(f'CB01l negative coverage sentinel changed: {negative_coverage[0]!r}')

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
        fail(f'positive CB01l coverage row {row!r} does not correspond to a batch identifier owned by the same entry')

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
        fail(f'unexpected schema-4 additive counts during CB01l reconciliation: {additive_counts!r}')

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
        fail(f'CB01l entries missing/normalized differently in generated SQLite: {missing_sqlite_entries[:5]!r}')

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
        fail(f'{len(missing_sqlite_identifiers)} CB01l identifiers missing/normalized differently in generated SQLite; first {missing_sqlite_identifiers[0]!r}')
    conn.close()

report_path = Path('docs/catalog-cb01l-reconciliation.md')
if not report_path.is_file():
    fail('docs/catalog-cb01l-reconciliation.md missing')
else:
    report = report_path.read_text(encoding='utf-8')
    for needle in (
        'The released 1.0.2 batch is already present in `feature/2.0.0`',
        '**no duplicate product entries and no replacement catalog data**',
        '| new product-level entries | 46 |',
        '| existing entries extended | 1 |',
        '| identifier rows added by the original batch | 184 |',
        '172 `exe_name`, 5 `bundle_id`, 2 `win_service`',
        "SEC-09's original shorthand",
        'generic catalog identity-confidence',
        'Zenmap was wholly skipped',
        '`ndiff` was wholly skipped',
        'speedtest-cli was wholly skipped',
        'No bare `zap` identifier was added',
        'no `java` or script-interpreter identifier',
        'generated ngrok cloud entry',
        'exact SEC-31',
        'protected `C:\\Windows\\System32\\Npcap`',
        'No network or security-testing product was runtime-tested on Windows, macOS, or Linux',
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
        print(f'cb01l: FAIL {error}', file=sys.stderr)
    raise SystemExit(1)
print('cb01l: PASS restored inputs, byte-identical merged rows, exact counts, coverage shape, generated artifact rows, source evidence, and decision-boundary documentation')
PY
