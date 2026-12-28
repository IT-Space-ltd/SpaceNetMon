#!/usr/bin/env bash
# CB07 security/network catalog closeout audit. This gate composes the
# cumulative catalog consistency evidence with the immutable CB01j/k/l batch
# reconciliation gates, then audits cross-batch licensing, packaging,
# duplicate/conflict behavior, semantic reproducibility evidence, skipped-item
# documentation, and threat-feed research consistency. It is read-only apart
# from Python/SQLite ephemeral state and never rebuilds catalog inputs.
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

if ! git diff --quiet HEAD -- catalog-sources .devin/task-inputs/catalog docs/threat-feed-research.md; then
    echo 'cb07: FAIL catalog inputs, immutable batch manifests, or threat-feed research changed in this closeout row' >&2
    exit 1
fi
if [ -n "$(git ls-files --others --exclude-standard -- catalog-sources .devin/task-inputs/catalog docs/threat-feed-research.md)" ]; then
    echo 'cb07: FAIL untracked file appeared in catalog inputs, immutable batch manifests, or threat-feed research' >&2
    exit 1
fi

./.devin/check-catalog-final.sh
./.devin/check-cb01j-catalog.sh
./.devin/check-cb01k-catalog.sh
./.devin/check-cb01l-catalog.sh

python3 - <<'PY'
import collections
import csv
import importlib.util
import re
import sqlite3
import sys
from pathlib import Path

sys.dont_write_bytecode = True

errors = []

def fail(message):
    errors.append(message)

def require(condition, message):
    if not condition:
        fail(message)

def rows(path):
    with Path(path).open(newline='', encoding='utf-8') as handle:
        return list(csv.DictReader(handle, delimiter='\t'))

def counter(iterable):
    return collections.Counter(iterable)

def normalized_entry_name(value):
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

# Exact final curated and additive source counts. The CB01j/k/l gates already
# prove immutable batch membership byte-for-byte; this is the cross-batch total.
core_counts = {
    'entries': len(rows('catalog-sources/core-entries.tsv')),
    'identifiers': len(rows('catalog-sources/core-identifiers.tsv')),
    'aliases': len(rows('catalog-sources/core-process-aliases.tsv')),
    'coverage': len(rows('catalog-sources/coverage-names.tsv')),
}
require(core_counts == {'entries': 751, 'identifiers': 2290, 'aliases': 112, 'coverage': 1131},
        f'final curated core counts {core_counts!r}, expected entries/identifiers/aliases/coverage 751/2290/112/1131')
additive_counts = {
    'entry_expected_domains': len(rows('catalog-sources/core-expected-domains.tsv')),
    'entry_location_hints': len(rows('catalog-sources/core-location-hints.tsv')),
    'entry_profile': len(rows('catalog-sources/core-entry-profile.tsv')),
    'domain_purpose_tags': len(rows('catalog-sources/domain-purpose-tags.tsv')),
}
require(additive_counts == {
    'entry_expected_domains': 235,
    'entry_location_hints': 49,
    'entry_profile': 300,
    'domain_purpose_tags': 300,
}, f'final schema-4 additive source counts {additive_counts!r}, expected 235/49/300/300')
expected_domain_rows = rows('catalog-sources/core-expected-domains.tsv')
location_rows = rows('catalog-sources/core-location-hints.tsv')
profile_rows = rows('catalog-sources/core-entry-profile.tsv')
domain_tag_rows = rows('catalog-sources/domain-purpose-tags.tsv')
require(all(row['source_type'] == 'official-doc' for row in expected_domain_rows),
        'not every expected-domain additive row uses official-doc evidence')
require(all(row['source_type'] == 'official-doc' for row in location_rows),
        'not every install-location additive row uses official-doc evidence')
require(all(not row['if_blocked'] or row['if_blocked_source_type'] == 'official-doc' for row in profile_rows),
        'a populated if_blocked fact lacks official-doc evidence')
require(all(not row['background_class'] or row['background_class_source_type'] == 'official-doc' for row in profile_rows),
        'a populated background_class fact lacks official-doc evidence')
require(all(not row['dual_use'] or row['dual_use_source_type'] == 'official-doc' for row in profile_rows),
        'a populated dual_use fact lacks official-doc evidence')
require(all(row['source_type'] == 'official-doc' for row in domain_tag_rows),
        'not every domain-purpose tag uses official-doc evidence')
require(len({row['entry_name'] for row in expected_domain_rows}) == 58,
        'expected-domain rows do not cover exactly 58 entries')
require(len({row['domain_suffix'] for row in domain_tag_rows}) == 298,
        'domain-purpose rows do not cover exactly 298 suffixes')
profile_fact_counts = {
    'if_blocked': sum(1 for row in profile_rows if row['if_blocked']),
    'background_class': sum(1 for row in profile_rows if row['background_class']),
    'dual_use': sum(1 for row in profile_rows if row['dual_use']),
}
require(profile_fact_counts == {'if_blocked': 219, 'background_class': 300, 'dual_use': 8},
        f'entry-profile populated fact counts {profile_fact_counts!r}, expected 219/300/8')

# The documented wholly skipped/excluded tool identities must remain absent
# rather than being reintroduced under a differently qualified process key.
process_identity_types = (
    'exe_name', 'exe_path', 'bundle_id', 'launchd_label', 'systemd_unit',
    'process_alias', 'win_service',
)
forbidden_skipped_identity_names = {
    'afwserv.exe', 'sfc.exe',
    'fail2ban', 'fluentd', 'ospd-openvas', 'lynis', 'rkhunter', 'chkrootkit',
    'zenmap', 'ndiff', 'speedtest-cli',
    'sqlmap', 'nikto', 'enum4linux', 'msfconsole', 'responder',
    'mimikatz', 'mimikatz.exe', 'lazagne', 'lazagne.exe', 'rubeus', 'rubeus.exe',
    'chisel', 'chisel.exe', 'ligolo', 'ligolo.exe', 'sliver', 'sliver.exe',
    'empire', 'empire.exe', 'frp', 'frp.exe', 'frpc', 'frpc.exe', 'frps', 'frps.exe',
    'teamserver',
}
conn = sqlite3.connect('file:crates/snm-app/assets/catalog.sqlite?mode=ro', uri=True)
identity_hits = []
for id_type, value in conn.execute(
        'SELECT id_type,value FROM identifier WHERE id_type IN (%s)' %
        ','.join('?' * len(process_identity_types)), process_identity_types):
    basename = value.replace('\\', '/').rsplit('/', 1)[-1].lower()
    if basename in forbidden_skipped_identity_names or value.lower() in forbidden_skipped_identity_names:
        identity_hits.append((id_type, value))
conn.close()
require(not identity_hits,
        f'documented skipped/excluded process identities reappeared: {identity_hits!r}')

# Frozen batch manifests retain the exact count and new/extended assignment
# evidence required by the closeout.
batch_expectations = {
    'cb01j': {'entries': 28, 'identifiers': 212, 'coverage': 49, 'new_ids': 156, 'extended_ids': 56},
    'cb01k': {'entries': 45, 'identifiers': 219, 'coverage': 62, 'new_ids': 219, 'extended_ids': 0},
    'cb01l': {'entries': 46, 'identifiers': 184, 'coverage': 71, 'new_ids': 149, 'extended_ids': 35},
}
extended_entries = {
    'cb01j': {'bitdefender', 'clamav', 'crowdstrike-falcon', 'eset', 'kaspersky', 'malwarebytes', 'msmpeng', 'sophos-endpoint', 'windows-security'},
    'cb01k': set(),
    'cb01l': {'wireshark'},
}
for batch, expected in batch_expectations.items():
    base = Path('.devin/task-inputs/catalog') / batch
    entries = rows(base / 'entries.expected.tsv')
    identifiers = rows(base / 'identifiers.expected.tsv')
    coverage = rows(base / 'coverage.expected.tsv')
    entry_names = {row['name'] for row in entries}
    actual = {
        'entries': len(entries),
        'identifiers': len(identifiers),
        'coverage': len(coverage),
        'new_ids': sum(1 for row in identifiers if row['entry_name'] in entry_names),
        'extended_ids': sum(1 for row in identifiers if row['entry_name'] in extended_entries[batch]),
    }
    require(actual == expected, f'{batch} manifest count/assignment evidence {actual!r}, expected {expected!r}')
    require(all(row['source_id'] == 'SRC-PROJECT' and row['licence'] == 'CC0' for row in entries),
            f'{batch} contains a non-project/non-CC0 product entry')
    require(not any(row['icon'] for row in entries), f'{batch} unexpectedly contains icon references')

# Curated process identity keys remain collision-free. Generated database
# overlap is separately audited because it is reference-data overlap rather
# than unresolved curated ownership.
core_identifiers = rows('catalog-sources/core-identifiers.tsv')
owners = {}
core_collisions = []
for row in core_identifiers:
    key = (row['id_type'], normalize_identifier(row['id_type'], row['value'], row['platform']))
    owner = normalized_entry_name(row['entry_name'])
    if key in owners and owners[key] != owner:
        core_collisions.append((key, owners[key], owner))
    owners.setdefault(key, owner)
require(not core_collisions, f'curated core normalized process identifier collisions remain: {core_collisions[:3]!r}')

main_path = Path('crates/snm-app/assets/catalog.sqlite')
cc_path = Path('crates/snm-app/assets/catalog-ccbysa.sqlite')
require(main_path.is_file(), 'main catalog.sqlite missing')
require(cc_path.is_file(), 'catalog-ccbysa.sqlite missing')
if main_path.is_file():
    conn = sqlite3.connect(f'file:{main_path}?mode=ro', uri=True)
    metadata = dict(conn.execute('SELECT key,value FROM meta'))
    require(metadata.get('schema_version') == '4', f'main schema_version {metadata.get("schema_version")!r}, expected 4')
    require(re.fullmatch(r'\d{4}-\d{2}-\d{2}', metadata.get('catalog_version', '')) is not None,
            f'main catalog_version {metadata.get("catalog_version")!r} is not a UTC date label')
    require(re.fullmatch(r'[0-9a-f]{64}', metadata.get('sha256', '')) is not None,
            'main embedded content checksum is missing or not a lowercase SHA-256 hex value')
    require((conn.execute('SELECT COUNT(*) FROM entry').fetchone()[0],
             conn.execute('SELECT COUNT(*) FROM identifier').fetchone()[0]) == (14464, 64144),
            'main generated SQLite entry/identifier counts differ from 14,464/64,144')
    db_additive = {table: conn.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]
                   for table in ('entry_expected_domains', 'entry_location_hints', 'entry_profile', 'domain_purpose_tags')}
    require(db_additive == additive_counts, f'main database additive counts {db_additive!r} differ from TSV counts {additive_counts!r}')
    entry_license = counter(conn.execute('SELECT source_id,licence FROM entry'))
    require(entry_license == collections.Counter({
        ('SRC-IANA', 'CC0 / public domain'): 11724,
        ('SRC-V2FLY', 'MIT'): 1554,
        ('SRC-PROJECT', 'CC0'): 751,
        ('SRC-MSDOCS', 'CC BY 4.0'): 435,
    }), f'main source/license distribution changed: {entry_license!r}')
    identifier_source = counter(row[0] for row in conn.execute('SELECT e.source_id FROM identifier i JOIN entry e ON e.id=i.entry_id'))
    require(identifier_source == collections.Counter({
        'SRC-V2FLY': 49583,
        'SRC-IANA': 11724,
        'SRC-PROJECT': 2402,
        'SRC-MSDOCS': 435,
    }), f'main identifier source distribution changed: {identifier_source!r}')
    attribution_rows = counter(conn.execute('SELECT source_id,attribution,source_url FROM entry'))
    require(attribution_rows == collections.Counter({
        ('SRC-IANA', 'IANA Service Name and Port Number Registry', 'https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv'): 11724,
        ('SRC-MSDOCS', 'Microsoft Learn / Microsoft', 'https://learn.microsoft.com/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server'): 186,
        ('SRC-MSDOCS', 'Microsoft Learn / Microsoft', 'https://learn.microsoft.com/windows/iot/iot-enterprise/optimize/services'): 249,
        ('SRC-PROJECT', 'Space Net Monitor project-curated factual summary', 'catalog-sources/core-entries.tsv'): 751,
        ('SRC-V2FLY', 'v2fly domain-list-community contributors', 'https://github.com/v2fly/domain-list-community'): 1554,
    }), f'main source attribution/url distribution changed: {attribution_rows!r}')
    conn.close()
if cc_path.is_file():
    conn = sqlite3.connect(f'file:{cc_path}?mode=ro', uri=True)
    metadata = dict(conn.execute('SELECT key,value FROM meta'))
    require(metadata.get('schema_version') == '4', f'CC BY-SA schema_version {metadata.get("schema_version")!r}, expected 4')
    require(re.fullmatch(r'\d{4}-\d{2}-\d{2}', metadata.get('catalog_version', '')) is not None,
            f'CC BY-SA catalog_version {metadata.get("catalog_version")!r} is not a UTC date label')
    require(re.fullmatch(r'[0-9a-f]{64}', metadata.get('sha256', '')) is not None,
            'CC BY-SA embedded content checksum is missing or not a lowercase SHA-256 hex value')
    require((conn.execute('SELECT COUNT(*) FROM entry').fetchone()[0],
             conn.execute('SELECT COUNT(*) FROM identifier').fetchone()[0]) == (36, 36),
            'CC BY-SA SQLite entry/identifier counts differ from 36/36')
    require(counter(conn.execute('SELECT source_id,licence FROM entry')) == collections.Counter({('SRC-WIKI', 'CC BY-SA 4.0'): 36}),
            'CC BY-SA database source/license distribution changed')
    require(counter(conn.execute('SELECT source_id,attribution,source_url FROM entry')) == collections.Counter({
        ('SRC-WIKI', 'Wikipedia contributors, List of Microsoft Windows components', 'https://en.wikipedia.org/wiki/List_of_Microsoft_Windows_components'): 36,
    }), 'CC BY-SA source attribution/url distribution changed')
    conn.close()

# Exact semantic content fingerprints. These are order-independent logical-row
# hashes, unlike the embedded artifact checksum, whose row-id/insertion-order
# sensitivity is explicitly documented rather than hidden.
spec = importlib.util.spec_from_file_location('catalog_semantic_hash', '.devin/catalog-semantic-hash.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
semantic = {item['path']: item for item in module.inspect_catalogs()['databases']}
expected_semantic = {
    'crates/snm-app/assets/catalog.sqlite': 'd02d81b551d68ee2f757c75ad8ff520d37d437fc8090b343c2585bf5afb87a5a',
    'crates/snm-app/assets/catalog-ccbysa.sqlite': '8625fd0b6eb2552c7cb39109acf16bce82cf1a68fa8b789634e7eab8bbbe87e9',
}
for path, expected_hash in expected_semantic.items():
    require(path in semantic, f'semantic audit did not inspect {path}')
    if path in semantic:
        require(semantic[path]['semantic_sha256'] == expected_hash,
                f'{path} semantic hash {semantic[path]["semantic_sha256"]}, expected closeout fingerprint {expected_hash}')

# Process-identifier conflict behavior across both databases. Non-service
# process identifier types have no cross-entry normalized collisions. Windows
# service names can overlap because generated Microsoft Server/IoT
# entries, Wikipedia reference rows, and curated product rows describe the same
# service-facing names. The exact overlap classes are frozen here so future
# catalog growth cannot silently broaden them.
key_entries = collections.defaultdict(set)
for database in ('crates/snm-app/assets/catalog.sqlite', 'crates/snm-app/assets/catalog-ccbysa.sqlite'):
    conn = sqlite3.connect(f'file:{database}?mode=ro', uri=True)
    for entry_id, id_type, value, platform in conn.execute(
        "SELECT e.id,i.id_type,i.value,COALESCE(i.platform,'') FROM identifier i JOIN entry e ON e.id=i.entry_id"
    ):
        normalized = normalize_identifier(id_type, value, platform)
        key_entries[(id_type, normalized)].add((database, entry_id))
    conn.close()
for id_type in ('exe_name', 'exe_path', 'bundle_id', 'launchd_label', 'systemd_unit', 'process_alias'):
    overlaps = sorted(key for key, entries in key_entries.items() if key[0] == id_type and len(entries) > 1)
    require(not overlaps, f'unexpected cross-entry {id_type} collisions: {overlaps[:5]!r}')

service_owners = collections.defaultdict(set)
for database in ('crates/snm-app/assets/catalog.sqlite', 'crates/snm-app/assets/catalog-ccbysa.sqlite'):
    conn = sqlite3.connect(f'file:{database}?mode=ro', uri=True)
    for value, entry_id, source in conn.execute(
        "SELECT lower(i.value),e.id,e.source_id FROM identifier i JOIN entry e ON e.id=i.entry_id WHERE i.id_type='win_service'"
    ):
        service_owners[value].add((database, entry_id, source))
    conn.close()
service_overlap = {key: entries for key, entries in service_owners.items() if len(entries) > 1}
project_overlap = sorted(key for key, entries in service_overlap.items() if any(source == 'SRC-PROJECT' for _, _, source in entries))
expected_project_overlap = ['dnscache', 'edgeupdate', 'edgeupdatem', 'msdtc', 'msiserver', 'securityhealthservice', 'sgrmbroker', 'spooler', 'sppsvc', 'trustedinstaller']
require(len(service_owners) == 344, f'distinct normalized win_service keys {len(service_owners)}, expected 344')
require(len(service_overlap) == 183, f'multi-entry win_service keys {len(service_overlap)}, expected 183')
require(project_overlap == expected_project_overlap, f'project service overlap keys changed: {project_overlap!r}')
msdocs_only = sum(1 for entries in service_overlap.values() if {source for _, _, source in entries} == {'SRC-MSDOCS'})
msdocs_wiki = sum(1 for entries in service_overlap.values() if {source for _, _, source in entries} == {'SRC-MSDOCS', 'SRC-WIKI'})
require(msdocs_only == 150, f'Microsoft generated self-overlap service keys {msdocs_only}, expected 150')
require(msdocs_wiki == 23, f'Microsoft/Wikipedia generated overlap service keys {msdocs_wiki}, expected 23')
require(msdocs_only + msdocs_wiki + len(project_overlap) == len(service_overlap),
        'win_service overlap classes are not exactly 150 generated-self + 23 generated-cross-source + 10 project overlaps')

# Source retrieval and redistribution/license evidence. Project-authored TSV
# rows are not external snapshots, but all pinned third-party inputs must carry
# retrieval dates and matching redistributable license notices.
retrieval = {row['file']: row['retrieved'] for row in rows('catalog-sources/source-retrieval.tsv')}
expected_retrieval = {
    'core-entries.tsv': '2026-12-19',
    'core-identifiers.tsv': '2026-12-19',
    'core-process-aliases.tsv': '2026-12-19',
    'service-names-port-numbers.csv': '2026-12-08',
    'microsoft-windows-server-services.md': '2026-12-08',
    'microsoft-windows-iot-services.md': '2026-12-08',
    'v2fly-domain-list-community-master.zip': '2026-12-08',
    'wikipedia-windows-components.html': '2026-12-08',
}
require(retrieval == expected_retrieval, f'source retrieval snapshot table changed: {retrieval!r}')
license_dir = Path('crates/snm-app/assets/catalog-licenses')
license_names = sorted(path.name for path in license_dir.iterdir()) if license_dir.is_dir() else []
require(license_names == [
    'iana-CC0.txt',
    'microsoft-docs-CC-BY-4.0.txt',
    'v2fly-domain-list-community-MIT.txt',
    'wikipedia-CC-BY-SA-4.0-attribution.txt',
], f'catalog license payload changed: {license_names!r}')
license_markers = {
    'iana-CC0.txt': ['public domain under CC0', 'iana.org/assignments/service-names-port-numbers'],
    'microsoft-docs-CC-BY-4.0.txt': ['Attribution 4.0 International', 'Creative Commons'],
    'v2fly-domain-list-community-MIT.txt': ['MIT License', 'Permission is hereby granted'],
    'wikipedia-CC-BY-SA-4.0-attribution.txt': ['Wikipedia contributors', 'Attribution-ShareAlike 4.0 International'],
}
for filename, markers in license_markers.items():
    path = license_dir / filename
    if path.is_file():
        text = path.read_text(encoding='utf-8-sig')
        for marker in markers:
            require(marker in text, f'{filename} missing license/attribution marker {marker!r}')

release = Path('.github/workflows/release.yml').read_text(encoding='utf-8')
for marker in (
    'crates/snm-app/assets/catalog.sqlite',
    'crates/snm-app/assets/catalog-ccbysa.sqlite',
    'crates/snm-app/assets/catalog-licenses/*',
    'catalog/catalog.sqlite',
    'catalog/catalog-ccbysa.sqlite',
    'catalog-licenses',
):
    require(marker in release, f'release workflow missing catalog payload marker {marker!r}')
for package_script in ('packaging/linux/install.sh', 'packaging/freebsd/install.sh'):
    text = Path(package_script).read_text(encoding='utf-8')
    require('catalog/catalog.sqlite' in text and 'catalog/catalog-ccbysa.sqlite' in text and 'catalog-licenses' in text,
            f'{package_script} no longer installs both catalogs and license payload')

# Threat-feed research is a documentation audit only: runtime recommendations
# must remain unchanged and the open owner decisions must remain explicit.
main_rs = Path('crates/snm-app/src/main.rs').read_text(encoding='utf-8')
def rust_string_array(const_name):
    match = re.search(rf'const {re.escape(const_name)}: &\[&str\] = &\[(.*?)\];', main_rs, re.S)
    return re.findall(r'"([^"]+)"', match.group(1)) if match else None
permissive = rust_string_array('PERMISSIVE_FEED_LICENSES')
restricted = rust_string_array('RESTRICTED_FEED_MARKERS')
require(permissive == ['MIT', 'Apache-2.0', 'BSD', 'ISC', 'Zlib', 'CC0', 'public domain'],
        f'automatic feed license allowlist changed: {permissive!r}')
require(restricted == ['feodo', 'abuse.ch', 'openphish', 'phishunt', 'malware-filter', 'botnet-filter', 'phishing-filter', 'curbengh'],
        f'restricted feed marker list changed: {restricted!r}')
recommended_block = re.search(r'const RECOMMENDED_BLOCKLISTS: &\[RecommendedFeed\] = &\[(.*?)\];', main_rs, re.S)
require(recommended_block is not None, 'RECOMMENDED_BLOCKLISTS constant missing')
if recommended_block:
    block = recommended_block.group(1)
    require(block.count('RecommendedFeed {') == 1, 'more than the single approved automatic threat feed is recommended')
    for marker in (
        'Phishing.Database active domains',
        'license: "MIT"',
        'phishing-domains-ACTIVE.txt',
        'bundled: Some(PHISHING_DATABASE_SNAPSHOT)',
    ):
        require(marker in block, f'automatic threat-feed recommendation missing marker {marker!r}')

report_path = Path('docs/threat-feed-research.md')
report = report_path.read_text(encoding='utf-8')
for marker in (
    'This document is a report only. It is not legal advice, does not add any feed, and does not change application behaviour.',
    '## Owner open questions required by SEC-43',
    'Feodo Tracker now has an upstream CC0 statement but is currently stale',
    'Phishunt now has an explicit upstream CC0 data licence but is heuristic suspicion data',
    'URLhaus/ThreatFox remain non-permissive',
    'OpenPhish remains non-commercial/personal',
    '## Cross-candidate retrieval failures and network-limit notes',
):
    require(marker in report, f'threat-feed research missing required consistency marker {marker!r}')
require('## Summary table' in report and '## Per-candidate evidence' in report,
        'threat-feed research missing summary/per-candidate section headings')
if '## Summary table' in report and '## Per-candidate evidence' in report:
    summary = report.split('## Summary table', 1)[1].split('## Per-candidate evidence', 1)[0]
    summary_rows = [line for line in summary.splitlines() if line.startswith('| ')][1:]
    summary_classes = counter(line.split('|')[2].strip() for line in summary_rows)
    section_classes = counter(re.findall(r'\*\*Class:\s*([ABC])', report))
    require(len(summary_rows) == 24, f'threat-feed summary rows {len(summary_rows)}, expected 24')
    require(len(re.findall(r'^### \d+\. ', report, re.M)) == 24, 'threat-feed per-candidate section count differs from 24')
    require(summary_classes == collections.Counter({'C': 11, 'A': 7, 'B': 6}),
            f'threat-feed summary class distribution {summary_classes!r}, expected A7/B6/C11')
    require(section_classes == summary_classes,
            f'threat-feed section class distribution {section_classes!r} differs from summary {summary_classes!r}')
require(report.count('retrieved 2026-12-19') >= 50,
        'threat-feed research no longer carries dense retrieved-date evidence')

# Closeout documentation must retain the required audit boundaries and exact
# evidence rather than degrading into a pointer-only file.
closeout_path = Path('docs/catalog-cb07-closeout.md')
require(closeout_path.is_file(), 'docs/catalog-cb07-closeout.md missing')
if closeout_path.is_file():
    closeout = closeout_path.read_text(encoding='utf-8')
    for marker in (
        'semantic multiset reproducibility',
        'not byte-for-byte reproducible',
        '751 / 2,290 / 112 / 1,131',
        '14,464 / 64,144',
        '235 / 49 / 300 / 300',
        '150 Microsoft generated self-overlap keys',
        '23 Microsoft/Wikipedia overlap keys',
        '10 project-curated overlap keys',
        'No trust verdicts or enforcement-input expansion',
        'Owner open questions remain open',
        'Cybereason was wholly skipped',
        'F-Secure consumer was wholly skipped',
        'McAfee consumer was wholly skipped',
        'Avast/AVG `afwServ.exe` was omitted',
        'Cisco `sfc.exe` was omitted',
        'Symantec macOS, Kaspersky Network Agent macOS, WatchGuard Linux',
        'Transient installers, kernel drivers, scripts, browser extensions',
        'SentinelOne/Norton extensions and vendor-specific platform/helper names',
        '`fail2ban` was wholly skipped',
        'Fluentd was wholly skipped',
        '`ospd-openvas` was wholly skipped',
        'Lynis, rkhunter, and chkrootkit were wholly skipped',
        'Security Onion has no separate native orchestration identity',
        'Telegraf and Datadog direct process names were omitted',
        'Grafana Alloy bare `alloy` was omitted',
        'Several products remain Linux-only or lack verified Windows/macOS service',
        'Zenmap was skipped',
        '`ndiff` was skipped',
        'speedtest-cli was skipped',
        'sqlmap, nikto, enum4linux, Metasploit/`msfconsole`, and Responder remain',
        'Mimikatz, LaZagne, Rubeus, Chisel, Ligolo, Cobalt Strike, Sliver, Empire',
        'Burp Linux/Windows, ZAP macOS/Linux, Charles Linux',
        'Unverified John SSE2/AVX512F names, generic `iperf.exe`',
        'The generated ngrok cloud-entry mismatch remains a structural catalog-source',
    ):
        require(marker in closeout, f'CB07 closeout document missing marker {marker!r}')

if errors:
    for error in errors:
        print(f'cb07 closeout: FAIL {error}', file=sys.stderr)
    raise SystemExit(1)
print('cb07 closeout: PASS curated/additive counts, source coverage, licenses, packaging, semantic fingerprints, conflict behavior, skipped-item documentation, and threat-feed consistency audited')
PY
