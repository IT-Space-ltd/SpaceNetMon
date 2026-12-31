#!/usr/bin/env bash
# Read-only cumulative catalog consistency gate for CB06/CB07 and later catalog
# schema/data rows. This does not rebuild or mutate catalog data; it checks final
# source/artifact consistency, including exact project TSV/SQLite multisets and
# schema-6 additive fact tables, and prints stable summary lines for the
# verification report.
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
python3 - <<'PY'
import csv
import hashlib
from collections import Counter
import os
import sqlite3
import sys
import unicodedata
from pathlib import Path

errors = []

def fail(message):
    errors.append(message)

def read_tsv(name):
    path = Path('catalog-sources') / name
    data = path.read_bytes()
    if b'\r' in data:
        fail(f'{name}: contains CR bytes; LF-only input is required')
    with path.open(newline='', encoding='utf-8') as handle:
        rows = list(csv.reader(handle, delimiter='\t'))
    return rows[0], rows[1:]

def collapse_slashes(path):
    out = []
    last = False
    for ch in path:
        if ch == '/':
            if not last:
                out.append(ch)
            last = True
        else:
            out.append(ch)
            last = False
    return ''.join(out)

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
    if kind in ('exe_name', 'win_service', 'bundle_id', 'domain', 'domain_suffix'):
        return value.strip().rstrip('.').lower()
    if kind == 'exe_path':
        return normalize_exe_path(platform, value)
    return value.strip()

def protected_path(platform, value):
    parts = value.split('/')
    if any(part in ('.', '..') for part in parts) or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return False
    if platform.lower() == 'macos':
        if not value.startswith('/'):
            return False
        return any(value.startswith(directory + '/') and len(value) > len(directory) + 1 for directory in (
            '/System', '/usr/libexec', '/usr/sbin', '/usr/bin', '/sbin', '/bin'))
    if platform.lower() == 'windows':
        for directory in ('c:/windows/system32/', 'c:/windows/syswow64/'):
            if value.startswith(directory):
                rest = value[len(directory):]
                return bool(rest) and not rest.startswith('/')
        if value.startswith('c:/windows/'):
            rest = value[len('c:/windows/'):]
            return bool(rest) and '/' not in rest
    if platform.lower() == 'linux':
        if not value.startswith('/'):
            return False
        return any(value.startswith(directory + '/') and len(value) > len(directory) + 1 for directory in (
            '/usr/bin', '/usr/sbin', '/usr/libexec', '/usr/lib', '/usr/games',
            '/bin', '/sbin', '/lib', '/lib64', '/libexec'))
    return False

def rows_checksum(conn):
    entry_cols = 'kind,platform,name,display_name,summary,description,publisher,category,homepage_url,os_versions,default_startup,recommendation,source_id,source_url,source_version,licence,attribution,COALESCE(icon,\'\')'
    queries = [
        f'SELECT {entry_cols} FROM entry ORDER BY id',
        "SELECT CAST(entry_id AS TEXT),id_type,value,COALESCE(protocol,''),COALESCE(platform,'') FROM identifier ORDER BY entry_id,id_type,value,COALESCE(protocol,'')",
        'SELECT CAST(entry_id AS TEXT),CAST(related_entry_id AS TEXT),relation FROM related ORDER BY entry_id,related_entry_id,relation',
    ]
    additive_tables = {'entry_expected_domains', 'entry_location_hints', 'entry_profile'}
    present_tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if additive_tables <= present_tables:
        queries.extend([
            'SELECT CAST(entry_id AS TEXT),domain_suffix,purpose,source_type,source_ref FROM entry_expected_domains ORDER BY entry_id,domain_suffix,purpose,source_type,source_ref',
            'SELECT CAST(entry_id AS TEXT),os,install_folder,source_type,source_ref FROM entry_location_hints ORDER BY entry_id,os,install_folder,source_type,source_ref',
            'SELECT CAST(entry_id AS TEXT),if_blocked,if_blocked_source_type,if_blocked_source_ref,background_class,background_class_source_type,background_class_source_ref,CAST(dual_use AS TEXT),dual_use_source_type,dual_use_source_ref FROM entry_profile ORDER BY entry_id',
        ])
    if 'domain_purpose_tags' in present_tables:
        queries.append(
            'SELECT domain_suffix,purpose,source_type,source_ref FROM domain_purpose_tags ORDER BY domain_suffix,purpose,source_type,source_ref'
        )
    if 'port_metadata' in present_tables:
        queries.append(
            'SELECT CAST(port AS TEXT),protocols,purpose,CAST(cleartext AS TEXT),CAST(usually_internal AS TEXT),note,source_type,source_ref FROM port_metadata ORDER BY port'
        )
    if 'publisher_profile' in present_tables:
        queries.append(
            'SELECT publisher_key,canonical_name,homepage_url,domain_suffix,purpose,source_type,source_ref FROM publisher_profile ORDER BY publisher_key'
        )
    digest = hashlib.sha256()
    for sql in queries:
        for row in conn.execute(sql):
            digest.update('|'.join('' if value is None else str(value) for value in row).encode())
            digest.update(b'\n')
    return digest.hexdigest()

entries_header, entries = read_tsv('core-entries.tsv')
identifiers_header, identifiers = read_tsv('core-identifiers.tsv')
aliases_header, aliases = read_tsv('core-process-aliases.tsv')
expected_domains_header, expected_domains = read_tsv('core-expected-domains.tsv')
location_hints_header, location_hints = read_tsv('core-location-hints.tsv')
entry_profile_header, entry_profile = read_tsv('core-entry-profile.tsv')
relations_header, relations = read_tsv('core-related.tsv')
domain_tags_header, domain_tags = read_tsv('domain-purpose-tags.tsv')
port_metadata_header, port_metadata = read_tsv('port-metadata.tsv')
publisher_profile_header, publisher_profiles = read_tsv('publisher-profile.tsv')
bulk_entries_header, bulk_entries = read_tsv('bulk-import-entries.tsv')
bulk_identifiers_header, bulk_identifiers = read_tsv('bulk-import-identifiers.tsv')
coverage_header, coverage = read_tsv('coverage-names.tsv')
expected_headers = {
    'core-entries.tsv': (entries_header, ['kind', 'platform', 'name', 'display_name', 'summary', 'description', 'publisher', 'category', 'homepage_url', 'source_id', 'licence', 'attribution', 'icon']),
    'core-identifiers.tsv': (identifiers_header, ['entry_name', 'id_type', 'value', 'protocol', 'platform']),
    'core-process-aliases.tsv': (aliases_header, ['alias', 'entry_name', 'platform']),
    'core-expected-domains.tsv': (expected_domains_header, ['entry_name', 'domain_suffix', 'purpose', 'source_type', 'source_ref']),
    'core-location-hints.tsv': (location_hints_header, ['entry_name', 'os', 'install_folder', 'source_type', 'source_ref']),
    'core-entry-profile.tsv': (entry_profile_header, ['entry_name', 'if_blocked', 'if_blocked_source_type', 'if_blocked_source_ref', 'background_class', 'background_class_source_type', 'background_class_source_ref', 'dual_use', 'dual_use_source_type', 'dual_use_source_ref']),
    'core-related.tsv': (relations_header, ['entry_name', 'relation', 'related_entry_name']),
    'domain-purpose-tags.tsv': (domain_tags_header, ['domain_suffix', 'purpose', 'source_type', 'source_ref']),
    'port-metadata.tsv': (port_metadata_header, ['port', 'protocols', 'purpose', 'cleartext', 'usually_internal', 'note', 'source_type', 'source_ref']),
    'publisher-profile.tsv': (publisher_profile_header, ['publisher_key', 'canonical_name', 'homepage_url', 'domain_suffix', 'purpose', 'source_type', 'source_ref']),
    'bulk-import-entries.tsv': (bulk_entries_header, ['source_id', 'source_record', 'kind', 'platform', 'name', 'display_name', 'publisher', 'category', 'homepage_url', 'source_url', 'source_version', 'licence', 'attribution']),
    'bulk-import-identifiers.tsv': (bulk_identifiers_header, ['source_id', 'source_record', 'id_type', 'value', 'protocol', 'platform']),
    'coverage-names.tsv': (coverage_header, ['platform', 'app_name', 'exe_name_or_bundle_id', 'expected_display_name']),
}
for name, (header, expected) in expected_headers.items():
    if header != expected:
        fail(f'{name}: header is {header!r}, expected {expected!r}')

entry_names = set()
entry_kinds = {}
legacy_mixed_case_entries = {'com.apple.mDNSResponder', 'NetworkManager', 'ModemManager'}
for line, row in enumerate(entries, 2):
    if len(row) != 13:
        fail(f'core-entries.tsv line {line}: {len(row)} columns')
        continue
    source_name = row[2].strip()
    if source_name != source_name.lower() and source_name not in legacy_mixed_case_entries:
        fail(f'core-entries.tsv line {line}: new mixed-case entry name {source_name}')
    name = source_name.lower()
    if name in entry_names:
        fail(f'core-entries.tsv line {line}: duplicate entry {name}')
    entry_names.add(name)
    entry_kinds[name] = row[0]

owners = {}
for line, row in enumerate(identifiers, 2):
    if len(row) != 5:
        fail(f'core-identifiers.tsv line {line}: {len(row)} columns')
        continue
    entry, kind, value, _protocol, platform = row
    normalized_entry = entry.strip().lower()
    if normalized_entry not in entry_names:
        fail(f'core-identifiers.tsv line {line}: missing entry {normalized_entry}')
    normalized_value = normalize_identifier(kind, value, platform)
    key = (kind, normalized_value)
    if key in owners:
        fail(f'core-identifiers.tsv line {line}: collision {kind}={normalized_value} owned by {owners[key]} and {normalized_entry}')
    owners[key] = normalized_entry
    if kind == 'exe_path' and not protected_path(platform, normalized_value):
        fail(f'core-identifiers.tsv line {line}: unprotected exe_path {normalized_value}')

valid_bulk_categories = {
    'audio', 'audio-video', 'backup', 'bluetooth', 'category', 'cloud-service', 'cloud-sync',
    'collaboration', 'communication', 'connectivity-check', 'containers', 'creative', 'desktop',
    'desktop-integration', 'development', 'dns', 'drivers', 'email', 'file-management',
    'file-sharing', 'file-transfer', 'firmware-update', 'gaming', 'ipc', 'logging',
    'network-discovery', 'network-tools', 'networking', 'notifications', 'office',
    'operating-system', 'other', 'password-manager', 'power-management', 'printing', 'privacy',
    'productivity', 'remote-access', 'runtime', 'scheduling', 'security', 'server',
    'session-management', 'software-management', 'storage', 'streaming-media', 'system-management',
    'telemetry', 'time-synchronization', 'update', 'user-management', 'virtualization', 'vpn',
    'web-browser',
}

def bulk_display_key(value):
    return ''.join(ch for ch in value.strip().lower() if ch.isalnum())

def bulk_summary(platform, category):
    platform_label = {'windows': 'Windows', 'macos': 'macOS', 'linux': 'Linux', 'freebsd': 'FreeBSD'}.get(platform, 'Cross-platform')
    return f'{platform_label} {category.replace("-", " ")} application'

def bulk_description(display_name, category, publisher):
    return f'{display_name} is {category} software published by {publisher}.'

bulk_records = {}
bulk_names = set()
bulk_display_names = set()
for line, row in enumerate(bulk_entries, 2):
    if len(row) != 13:
        fail(f'bulk-import-entries.tsv line {line}: {len(row)} columns')
        continue
    source_id, source_record, kind, platform, name, display_name, publisher, category, homepage, source_url, source_version, licence, attribution = row
    if source_id != 'SRC-WINGET':
        fail(f'bulk-import-entries.tsv line {line}: unsupported source {source_id}')
    if (kind, platform) != ('process', 'windows'):
        fail(f'bulk-import-entries.tsv line {line}: unsupported kind/platform {kind}/{platform}')
    if not name or name != name.lower() or not all(ch.isascii() and (ch.isalnum() or ch in '-_.') for ch in name):
        fail(f'bulk-import-entries.tsv line {line}: invalid machine name {name!r}')
    if name in bulk_names:
        fail(f'bulk-import-entries.tsv line {line}: duplicate machine name {name}')
    bulk_names.add(name)
    display_key = bulk_display_key(display_name)
    if display_key in bulk_display_names:
        fail(f'bulk-import-entries.tsv line {line}: duplicate display name {display_name}')
    bulk_display_names.add(display_key)
    if not publisher or not homepage.startswith('https://') or not source_url.startswith('https://'):
        fail(f'bulk-import-entries.tsv line {line}: missing publisher or non-HTTPS factual URL')
    if category not in valid_bulk_categories:
        fail(f'bulk-import-entries.tsv line {line}: invalid category {category}')
    if licence != 'MIT' or 'microsoft/winget-pkgs' not in attribution:
        fail(f'bulk-import-entries.tsv line {line}: incorrect licence/attribution')
    key = (source_id, source_record)
    if key in bulk_records:
        fail(f'bulk-import-entries.tsv line {line}: duplicate source record {source_record}')
    bulk_records[key] = row

bulk_ids_by_record = {}
bulk_identifier_keys = set()
for line, row in enumerate(bulk_identifiers, 2):
    if len(row) != 6:
        fail(f'bulk-import-identifiers.tsv line {line}: {len(row)} columns')
        continue
    source_id, source_record, kind, value, protocol, platform = row
    key = (source_id, source_record)
    if key not in bulk_records:
        fail(f'bulk-import-identifiers.tsv line {line}: unknown source record {source_record}')
        continue
    if kind not in {'exe_name', 'winget_package'}:
        fail(f'bulk-import-identifiers.tsv line {line}: unsupported identifier type {kind}')
    if platform != 'windows':
        fail(f'bulk-import-identifiers.tsv line {line}: unsupported identifier platform {platform}')
    normalized = normalize_identifier(kind, value, platform)
    if kind == 'exe_name' and (not normalized.endswith('.exe') or '/' in normalized or '\\' in normalized):
        fail(f'bulk-import-identifiers.tsv line {line}: invalid Windows executable identifier {value}')
    if kind == 'winget_package' and value != source_record:
        fail(f'bulk-import-identifiers.tsv line {line}: package identifier does not equal source record')
    identity = (source_id, kind, normalized, platform)
    if identity in bulk_identifier_keys:
        fail(f'bulk-import-identifiers.tsv line {line}: duplicate identifier {kind}={normalized}')
    bulk_identifier_keys.add(identity)
    bulk_ids_by_record.setdefault(key, []).append((kind, normalized, protocol, platform))
for key, row in bulk_records.items():
    row_kinds = [kind for kind, *_ in bulk_ids_by_record.get(key, [])]
    if 'exe_name' not in row_kinds:
        fail(f'bulk-import-entries.tsv record {key[1]} has no executable identifier')
    if row_kinds.count('winget_package') != 1:
        fail(f'bulk-import-entries.tsv record {key[1]} does not have exactly one winget_package provenance identifier')

# SRC-PROJECT precedence is part of the bulk contract. These sets reproduce the
# builder's conservative collision check; currently curated CAT10 input has no
# dynamic collisions, but future rows must disappear from expected bulk output
# rather than tie with or overwrite hand-written project rows.
project_display_names = {
    bulk_display_key(row[3])
    for row in entries
    if len(row) == 13 and row[9] == 'SRC-PROJECT' and bulk_display_key(row[3])
}
project_runtime_identifiers = {
    (row[1], normalize_identifier(row[1], row[2], row[4]))
    for row in identifiers
    if len(row) == 5 and row[1] != 'winget_package'
}
expected_bulk_rows = []
bulk_project_skips = []
for row in bulk_entries:
    if len(row) != 13:
        continue
    source_id, source_record, kind, platform, name, display_name, publisher, category, homepage, source_url, source_version, licence, attribution = row
    key = (source_id, source_record)
    collision = None
    if name.strip().lower() in entry_names:
        collision = 'entry name'
    elif bulk_display_key(display_name) in project_display_names:
        collision = 'display name'
    else:
        for id_kind, normalized, _protocol, _platform in bulk_ids_by_record.get(key, []):
            if id_kind != 'winget_package' and (id_kind, normalized) in project_runtime_identifiers:
                collision = f'{id_kind} identifier'
                break
    if collision:
        bulk_project_skips.append((source_record, collision))
    else:
        expected_bulk_rows.append(row)

alias_names = set()
alias_counts = {}
for line, row in enumerate(aliases, 2):
    if len(row) != 3:
        fail(f'core-process-aliases.tsv line {line}: {len(row)} columns')
        continue
    alias, entry, _platform = row
    alias = alias.strip().lower()
    entry = entry.strip().lower()
    if alias in alias_names:
        fail(f'core-process-aliases.tsv line {line}: duplicate alias {alias}')
    alias_names.add(alias)
    alias_counts[entry] = alias_counts.get(entry, 0) + 1
    if alias_counts[entry] > 2:
        fail(f'core-process-aliases.tsv line {line}: entry {entry} exceeds two aliases')

normalized_relations = []
relation_keys = set()
for line, row in enumerate(relations, 2):
    if len(row) != 3:
        fail(f'core-related.tsv line {line}: {len(row)} columns')
        continue
    entry, relation, target = (value.strip().lower() for value in row)
    if not entry or not target:
        fail(f'core-related.tsv line {line}: empty relation endpoint')
        continue
    if relation not in {'hosted_by', 'uses_domains'}:
        fail(f'core-related.tsv line {line}: unsupported relation {relation}')
    if entry not in entry_names:
        fail(f'core-related.tsv line {line}: missing source entry {entry}')
    elif relation == 'uses_domains' and entry_kinds.get(entry) != 'process':
        fail(f'core-related.tsv line {line}: uses_domains source {entry} is not a process entry')
    if entry == target:
        fail(f'core-related.tsv line {line}: self relation for {entry}')
    key = (entry, relation, target)
    if key in relation_keys:
        fail(f'core-related.tsv line {line}: duplicate relation pair')
    relation_keys.add(key)
    normalized_relations.append(key)

coverage_keys = set()
for line, row in enumerate(coverage, 2):
    if len(row) != 4:
        fail(f'coverage-names.tsv line {line}: {len(row)} columns')
        continue
    key = tuple(row)
    if key in coverage_keys:
        fail(f'coverage-names.tsv line {line}: duplicate row')
    coverage_keys.add(key)

fact_source_types = {'official-doc', 'real-install'}
domain_purposes = {'sync', 'update', 'licence', 'telemetry', 'auth', 'api', 'cdn', 'crash-report'}
location_oses = {'linux', 'macos', 'windows', 'freebsd'}
background_classes = {'always-on', 'on-demand', 'scheduled', 'updater', 'interactive'}
domain_tag_purposes = {'update', 'telemetry', 'crash-report', 'ads', 'cdn', 'cloud-api', 'auth', 'ocsp-crl', 'time-sync', 'captive-portal', 'push', 'package-registry', 'dns-resolver'}
port_protocols = {'tcp', 'udp', 'tcp+udp'}
port_purposes = {'web', 'dns', 'mail', 'file-sharing', 'remote-access', 'network-infrastructure', 'directory-auth', 'database', 'messaging', 'voice-video', 'printing', 'network-management', 'backup', 'application-service', 'proxy', 'monitoring', 'iot', 'vpn'}

def normalize_fact_row(row):
    return tuple(value.strip() for value in row)


def normalize_publisher_key_py(text):
    out = []
    pending_space = False
    for ch in text.strip():
        if ch.isspace():
            pending_space = bool(out)
        elif not unicodedata.category(ch).startswith("P"):
            if pending_space:
                out.append(' ')
                pending_space = False
            out.append(ch.lower())
    words = ''.join(out).split()
    legal = {'inc', 'llc', 'ltd', 'gmbh', 'corp', 'corporation', 'co', 'sa', 'ag', 'bv'}
    while words and words[-1] in legal:
        words.pop()
    return ' '.join(words)


def valid_domain_suffix(domain):
    if (
        len(domain) < 4
        or len(domain) >= 254
        or '.' not in domain
        or domain.startswith('.')
        or domain.endswith('.')
        or any((not ch.isascii()) or ch.isspace() for ch in domain)
        or all(ch.isdigit() or ch == '.' for ch in domain)
    ):
        return False
    return all(
        label
        and len(label) <= 63
        and not label.startswith('-')
        and not label.endswith('-')
        and all(ch.isascii() and (ch.islower() or ch.isdigit() or ch == '-') for ch in label)
        for label in domain.split('.')
    )


def valid_https_url(value):
    return (
        len(value) <= 500
        and not any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in value)
        and value.startswith('https://')
        and bool(value[8:].split('/', 1)[0].split('?', 1)[0].split('#', 1)[0])
    )

def normalized_hint_path(os_name, value):
    value = value.strip()
    return value.lower() if os_name == 'windows' else value

normalized_expected_domains = []
expected_domain_owners = {}
for line, row in enumerate(expected_domains, 2):
    if len(row) != 5:
        fail(f'core-expected-domains.tsv line {line}: {len(row)} columns')
        continue
    entry, domain, purpose, source_type, source_ref = normalize_fact_row(row)
    entry = entry.lower()
    domain = domain.rstrip('.').lower()
    purpose = purpose.lower()
    source_type = source_type.lower()
    if entry not in entry_names:
        fail(f'core-expected-domains.tsv line {line}: missing entry {entry}')
    if purpose not in domain_purposes:
        fail(f'core-expected-domains.tsv line {line}: invalid purpose {purpose}')
    if source_type not in fact_source_types or not source_ref:
        fail(f'core-expected-domains.tsv line {line}: unsourced or invalidly sourced fact')
    key = (entry, domain)
    if key in expected_domain_owners:
        fail(f'core-expected-domains.tsv line {line}: duplicate/conflicting expected domain {domain}')
    expected_domain_owners[key] = purpose
    normalized_expected_domains.append((entry, domain, purpose, source_type, source_ref))

normalized_location_hints = []
location_hint_keys = set()
for line, row in enumerate(location_hints, 2):
    if len(row) != 5:
        fail(f'core-location-hints.tsv line {line}: {len(row)} columns')
        continue
    entry, os_name, folder, source_type, source_ref = normalize_fact_row(row)
    entry = entry.lower()
    os_name = os_name.lower()
    source_type = source_type.lower()
    folder = normalized_hint_path(os_name, folder)
    if entry not in entry_names:
        fail(f'core-location-hints.tsv line {line}: missing entry {entry}')
    if os_name not in location_oses:
        fail(f'core-location-hints.tsv line {line}: invalid os {os_name}')
    if source_type not in fact_source_types or not source_ref:
        fail(f'core-location-hints.tsv line {line}: unsourced or invalidly sourced fact')
    key = (entry, os_name, folder)
    if key in location_hint_keys:
        fail(f'core-location-hints.tsv line {line}: duplicate location hint {folder}')
    location_hint_keys.add(key)
    normalized_location_hints.append((entry, os_name, folder, source_type, source_ref))

normalized_entry_profiles = []
profile_entries = set()
for line, row in enumerate(entry_profile, 2):
    if len(row) != 10:
        fail(f'core-entry-profile.tsv line {line}: {len(row)} columns')
        continue
    values = list(normalize_fact_row(row))
    entry = values[0].lower()
    if entry not in entry_names:
        fail(f'core-entry-profile.tsv line {line}: missing entry {entry}')
    if entry in profile_entries:
        fail(f'core-entry-profile.tsv line {line}: duplicate/conflicting profile for {entry}')
    profile_entries.add(entry)
    values[2] = values[2].lower()
    values[5] = values[5].lower()
    values[8] = values[8].lower()
    values[4] = values[4].lower()
    values[7] = values[7].lower()
    if values[1] and len(values[1]) > 120:
        fail(f'core-entry-profile.tsv line {line}: if_blocked exceeds 120 characters')
    if values[4] and values[4] not in background_classes:
        fail(f'core-entry-profile.tsv line {line}: invalid background_class {values[4]}')
    if values[7] not in {'', 'true', 'false'}:
        fail(f'core-entry-profile.tsv line {line}: invalid dual_use value')
    for fact_index, type_index, ref_index, label in (
        (1, 2, 3, 'if_blocked'),
        (4, 5, 6, 'background_class'),
    ):
        if values[fact_index] and (values[type_index] not in fact_source_types or not values[ref_index]):
            fail(f'core-entry-profile.tsv line {line}: unsourced or invalidly sourced {label}')
        if not values[fact_index] and (values[type_index] or values[ref_index]):
            fail(f'core-entry-profile.tsv line {line}: source metadata without {label}')
    if values[7] and (values[8] not in fact_source_types or not values[9]):
        fail(f'core-entry-profile.tsv line {line}: unsourced or invalidly sourced dual_use')
    if not values[7] and (values[8] or values[9]):
        fail(f'core-entry-profile.tsv line {line}: source metadata without dual_use')
    if not values[1] and not values[4] and not values[7]:
        fail(f'core-entry-profile.tsv line {line}: row contains no additive facts')
    normalized_entry_profiles.append((
        entry,
        values[1], values[2], values[3],
        values[4], values[5], values[6],
        '1' if values[7] == 'true' else '0', values[8], values[9],
    ))

normalized_domain_tags = []
domain_tag_keys = set()
domain_tag_counts = {}
for line, row in enumerate(domain_tags, 2):
    if len(row) != 4:
        fail(f'domain-purpose-tags.tsv line {line}: {len(row)} columns')
        continue
    domain, purpose, source_type, source_ref = normalize_fact_row(row)
    domain = domain.rstrip('.').lower()
    purpose = purpose.lower()
    source_type = source_type.lower()
    labels = domain.split('.')
    valid_domain = (
        4 <= len(domain) < 254
        and '.' in domain
        and not domain.startswith('.')
        and not domain.endswith('.')
        and not all(ch.isdigit() or ch == '.' for ch in domain)
        and all(
            label
            and len(label) <= 63
            and not label.startswith('-')
            and not label.endswith('-')
            and all(ch.isascii() and (ch.islower() or ch.isdigit() or ch == '-') for ch in label)
            for label in labels
        )
    )
    if not valid_domain:
        fail(f'domain-purpose-tags.tsv line {line}: malformed domain suffix {domain}')
    if purpose not in domain_tag_purposes:
        fail(f'domain-purpose-tags.tsv line {line}: invalid purpose {purpose}')
    if source_type not in fact_source_types or not source_ref:
        fail(f'domain-purpose-tags.tsv line {line}: unsourced or invalidly sourced fact')
    key = (domain, purpose)
    if key in domain_tag_keys:
        fail(f'domain-purpose-tags.tsv line {line}: duplicate domain-purpose tag {domain}/{purpose}')
    domain_tag_keys.add(key)
    domain_tag_counts[domain] = domain_tag_counts.get(domain, 0) + 1
    if domain_tag_counts[domain] > 4:
        fail(f'domain-purpose-tags.tsv line {line}: suffix {domain} exceeds four purpose tags')
    normalized_domain_tags.append((domain, purpose, source_type, source_ref))

normalized_port_metadata = []
port_metadata_ports = set()
for line, row in enumerate(port_metadata, 2):
    if len(row) != 8:
        fail(f'port-metadata.tsv line {line}: {len(row)} columns')
        continue
    port_text, protocols, purpose, cleartext, usually_internal, note, source_type, source_ref = normalize_fact_row(row)
    protocols = protocols.lower()
    purpose = purpose.lower()
    source_type = source_type.lower()
    try:
        port = int(port_text, 10)
    except ValueError:
        port = 0
    if not 1 <= port <= 65535:
        fail(f'port-metadata.tsv line {line}: invalid port {port_text!r}')
        port = 0
    if port in port_metadata_ports:
        fail(f'port-metadata.tsv line {line}: duplicate port {port}')
    port_metadata_ports.add(port)
    if protocols not in port_protocols:
        fail(f'port-metadata.tsv line {line}: invalid protocols {protocols}')
    if purpose not in port_purposes:
        fail(f'port-metadata.tsv line {line}: invalid purpose {purpose}')
    if cleartext not in {'true', 'false'} or usually_internal not in {'true', 'false'}:
        fail(f'port-metadata.tsv line {line}: cleartext/usually_internal must be true or false')
    if not 1 <= len(note) <= 120 or any(ord(ch) < 32 or ord(ch) == 127 for ch in note):
        fail(f'port-metadata.tsv line {line}: invalid factual note length or control character')
    if source_type not in fact_source_types or not source_ref:
        fail(f'port-metadata.tsv line {line}: unsourced or invalidly sourced fact')
    elif source_type == 'official-doc' and not source_ref.startswith('https://'):
        fail(f'port-metadata.tsv line {line}: official-doc source is not HTTPS')
    elif source_type == 'real-install' and not source_ref.startswith('install:'):
        fail(f'port-metadata.tsv line {line}: real-install source lacks install: evidence id')
    normalized_port_metadata.append((
        str(port), protocols, purpose,
        '1' if cleartext == 'true' else '0',
        '1' if usually_internal == 'true' else '0',
        note, source_type, source_ref,
    ))
if len(normalized_port_metadata) > 512:
    fail(f'port-metadata.tsv rows={len(normalized_port_metadata)}, expected at most 512')

normalized_publisher_profiles = []
publisher_keys = set()
for line, row in enumerate(publisher_profiles, 2):
    if len(row) != 7:
        fail(f'publisher-profile.tsv line {line}: {len(row)} columns')
        continue
    key, canonical, homepage, domain, purpose, source_type, source_ref = normalize_fact_row(row)
    domain = domain.rstrip('.').lower()
    purpose = purpose.lower()
    source_type = source_type.lower()
    if not key or len(key) > 120 or key != normalize_publisher_key_py(key):
        fail(f'publisher-profile.tsv line {line}: publisher key is not normalized')
    if not 1 <= len(canonical) <= 160 or any(ord(ch) < 32 or ord(ch) == 127 for ch in canonical):
        fail(f'publisher-profile.tsv line {line}: malformed canonical name')
    elif normalize_publisher_key_py(canonical) != key:
        fail(f'publisher-profile.tsv line {line}: canonical name does not normalize to publisher key')
    if not valid_https_url(homepage):
        fail(f'publisher-profile.tsv line {line}: homepage is not a bounded HTTPS URL')
    if not valid_domain_suffix(domain):
        fail(f'publisher-profile.tsv line {line}: malformed domain suffix {domain}')
    if purpose not in domain_purposes:
        fail(f'publisher-profile.tsv line {line}: invalid purpose {purpose}')
    if source_type != 'official-doc' or not source_ref.startswith('https://'):
        fail(f'publisher-profile.tsv line {line}: profile lacks HTTPS official-document evidence')
    if key in publisher_keys:
        fail(f'publisher-profile.tsv line {line}: duplicate publisher profile {key}')
    publisher_keys.add(key)
    normalized_publisher_profiles.append((key, canonical, homepage, domain, purpose, source_type, source_ref))
if len(normalized_publisher_profiles) < 80:
    fail(f'publisher-profile.tsv rows={len(normalized_publisher_profiles)}, expected at least 80')
if len(normalized_publisher_profiles) > 256:
    fail(f'publisher-profile.tsv rows={len(normalized_publisher_profiles)}, expected at most 256')

expected_additive_columns = {
    'entry_expected_domains': ['entry_id', 'domain_suffix', 'purpose', 'source_type', 'source_ref'],
    'entry_location_hints': ['entry_id', 'os', 'install_folder', 'source_type', 'source_ref'],
    'entry_profile': ['entry_id', 'if_blocked', 'if_blocked_source_type', 'if_blocked_source_ref', 'background_class', 'background_class_source_type', 'background_class_source_ref', 'dual_use', 'dual_use_source_type', 'dual_use_source_ref'],
    'domain_purpose_tags': ['domain_suffix', 'purpose', 'source_type', 'source_ref'],
    'port_metadata': ['port', 'protocols', 'purpose', 'cleartext', 'usually_internal', 'note', 'source_type', 'source_ref'],
    'publisher_profile': ['publisher_key', 'canonical_name', 'homepage_url', 'domain_suffix', 'purpose', 'source_type', 'source_ref'],
}

def additive_columns_exact(conn):
    return all(
        [row[1] for row in conn.execute(f'PRAGMA table_info({table})')] == columns
        for table, columns in expected_additive_columns.items()
    )

main_path = Path('crates/snm-app/assets/catalog.sqlite')
sa_path = Path('crates/snm-app/assets/catalog-ccbysa.sqlite')
for path in (main_path, sa_path):
    if not path.is_file():
        fail(f'{path} is missing')

main_entries = main_identifiers = sa_entries = sa_identifiers = None
main_size = 0
checksums = {}
metadata = {}
if main_path.is_file():
    main_size = main_path.stat().st_size
    conn = sqlite3.connect(f'file:{main_path}?mode=ro', uri=True)
    main_entries = conn.execute('SELECT COUNT(*) FROM entry').fetchone()[0]
    main_identifiers = conn.execute('SELECT COUNT(*) FROM identifier').fetchone()[0]
    metadata = dict(conn.execute("SELECT key,value FROM meta"))
    main_additive_exact = additive_columns_exact(conn)
    if not main_additive_exact:
        fail('catalog.sqlite additive schema-6 tables are missing or have unexpected columns')
    checksums[str(main_path)] = rows_checksum(conn)
    if checksums[str(main_path)] != metadata.get('sha256'):
        fail('catalog.sqlite embedded content checksum does not match recomputation')
    if metadata.get('schema_version') != '6':
        fail(f"catalog.sqlite schema_version is {metadata.get('schema_version')!r}, expected '6'")
    if not metadata.get('catalog_version'):
        fail('catalog.sqlite lacks catalog_version metadata')

    # The final artifact must be the builder output for the exact curated TSV
    # inputs, not a stale or hand-edited SQLite database. Compare normalized
    # multisets in the same project-only namespace used by builder lint.
    tsv_entries = Counter(
        tuple(row[:2] + [row[2].strip().lower()] + row[3:])
        for row in entries
        if len(row) == 13
    )
    db_entries = Counter(
        tuple(str(value or '') for value in row)
        for row in conn.execute(
            "SELECT kind,platform,name,display_name,summary,description,publisher,category,homepage_url,source_id,licence,attribution,COALESCE(icon,'') FROM entry WHERE source_id='SRC-PROJECT'"
        )
    )
    if tsv_entries != db_entries:
        fail(
            'catalog.sqlite project entry multiset differs from core-entries.tsv: '
            f'tsv={sum(tsv_entries.values())} sqlite={sum(db_entries.values())} '
            f'tsv_only={sum((tsv_entries - db_entries).values())} sqlite_only={sum((db_entries - tsv_entries).values())}'
        )

    tsv_identifiers = Counter(
        (row[0].strip().lower(), row[1], normalize_identifier(row[1], row[2], row[4]), row[3], row[4].strip())
        for row in identifiers
        if len(row) == 5
    )
    db_identifiers = Counter(
        tuple(str(value or '') for value in row)
        for row in conn.execute(
            "SELECT e.name,i.id_type,i.value,COALESCE(i.protocol,''),COALESCE(i.platform,'') FROM identifier i JOIN entry e ON e.id=i.entry_id WHERE e.source_id='SRC-PROJECT' AND i.id_type!='process_alias'"
        )
    )
    if tsv_identifiers != db_identifiers:
        fail(
            'catalog.sqlite project identifier multiset differs from core-identifiers.tsv: '
            f'tsv={sum(tsv_identifiers.values())} sqlite={sum(db_identifiers.values())} '
            f'tsv_only={sum((tsv_identifiers - db_identifiers).values())} sqlite_only={sum((db_identifiers - tsv_identifiers).values())}'
        )

    bulk_tsv_entries = Counter(
        (
            row[1], row[2], row[3], row[4].strip().lower(), row[5],
            bulk_summary(row[3], row[7]), bulk_description(row[5], row[7], row[6]),
            row[6], row[7], row[8], row[0], row[9], row[10], row[11], row[12], ''
        )
        for row in expected_bulk_rows
    )
    db_bulk_rows = list(conn.execute(
        "SELECT e.id,e.kind,e.platform,e.name,e.display_name,e.summary,e.description,e.publisher,e.category,e.homepage_url,e.source_id,e.source_url,e.source_version,e.licence,e.attribution,COALESCE(e.icon,'') FROM entry e WHERE e.source_id='SRC-WINGET'"
    ))
    bulk_package_by_entry = {
        row[0]: row[1]
        for row in conn.execute(
            "SELECT i.entry_id,i.value FROM identifier i JOIN entry e ON e.id=i.entry_id WHERE e.source_id='SRC-WINGET' AND i.id_type='winget_package'"
        )
    }
    db_bulk_entries = Counter(
        (
            bulk_package_by_entry.get(row[0], ''), row[1], row[2], row[3], str(row[4] or ''), str(row[5] or ''),
            str(row[6] or ''), str(row[7] or ''), str(row[8] or ''), str(row[9] or ''), row[10], row[11], row[12], row[13], row[14], str(row[15] or '')
        )
        for row in db_bulk_rows
    )
    if bulk_tsv_entries != db_bulk_entries:
        fail(
            'catalog.sqlite bulk entry multiset differs from bulk-import-entries.tsv: '
            f'tsv={sum(bulk_tsv_entries.values())} sqlite={sum(db_bulk_entries.values())} '
            f'tsv_only={sum((bulk_tsv_entries - db_bulk_entries).values())} sqlite_only={sum((db_bulk_entries - bulk_tsv_entries).values())}'
        )

    bulk_tsv_identifiers = Counter(
        (row[1], row[2], normalize_identifier(row[2], row[3], row[5]), row[4], row[5])
        for row in bulk_identifiers
        if len(row) == 6 and (row[0], row[1]) in {(r[0], r[1]) for r in expected_bulk_rows}
    )
    db_bulk_identifiers = Counter(
        (
            bulk_package_by_entry.get(row[0], ''), row[1], str(row[2] or ''), str(row[3] or ''), str(row[4] or '')
        )
        for row in conn.execute(
            "SELECT i.entry_id,i.id_type,i.value,COALESCE(i.protocol,''),COALESCE(i.platform,'') FROM identifier i JOIN entry e ON e.id=i.entry_id WHERE e.source_id='SRC-WINGET'"
        )
    )
    if bulk_tsv_identifiers != db_bulk_identifiers:
        fail(
            'catalog.sqlite bulk identifier multiset differs from bulk-import-identifiers.tsv: '
            f'tsv={sum(bulk_tsv_identifiers.values())} sqlite={sum(db_bulk_identifiers.values())} '
            f'tsv_only={sum((bulk_tsv_identifiers - db_bulk_identifiers).values())} sqlite_only={sum((db_bulk_identifiers - bulk_tsv_identifiers).values())}'
        )

    tsv_aliases = Counter(
        (row[0].strip().lower(), row[1].strip().lower(), row[2].strip())
        for row in aliases
        if len(row) == 3
    )
    db_aliases = Counter(
        tuple(str(value or '') for value in row)
        for row in conn.execute(
            "SELECT i.value,e.name,COALESCE(i.platform,'') FROM identifier i JOIN entry e ON e.id=i.entry_id WHERE e.source_id='SRC-PROJECT' AND i.id_type='process_alias'"
        )
    )
    if tsv_aliases != db_aliases:
        fail(
            'catalog.sqlite process-alias multiset differs from core-process-aliases.tsv: '
            f'tsv={sum(tsv_aliases.values())} sqlite={sum(db_aliases.values())} '
            f'tsv_only={sum((tsv_aliases - db_aliases).values())} sqlite_only={sum((db_aliases - tsv_aliases).values())}'
        )

    tsv_expected_domains = Counter(normalized_expected_domains)
    if main_additive_exact:
        db_expected_domains = Counter(
            tuple(str(value or '') for value in row)
            for row in conn.execute(
                "SELECT e.name,f.domain_suffix,f.purpose,f.source_type,f.source_ref FROM entry_expected_domains f JOIN entry e ON e.id=f.entry_id WHERE e.source_id='SRC-PROJECT'"
            )
        )
    else:
        db_expected_domains = Counter()
    if tsv_expected_domains != db_expected_domains:
        fail(
            'catalog.sqlite expected-domain multiset differs from core-expected-domains.tsv: '
            f'tsv={sum(tsv_expected_domains.values())} sqlite={sum(db_expected_domains.values())} '
            f'tsv_only={sum((tsv_expected_domains - db_expected_domains).values())} sqlite_only={sum((db_expected_domains - tsv_expected_domains).values())}'
        )

    tsv_location_hints = Counter(normalized_location_hints)
    if main_additive_exact:
        db_location_hints = Counter(
            tuple(str(value or '') for value in row)
            for row in conn.execute(
                "SELECT e.name,f.os,f.install_folder,f.source_type,f.source_ref FROM entry_location_hints f JOIN entry e ON e.id=f.entry_id WHERE e.source_id='SRC-PROJECT'"
            )
        )
    else:
        db_location_hints = Counter()
    if tsv_location_hints != db_location_hints:
        fail(
            'catalog.sqlite location-hint multiset differs from core-location-hints.tsv: '
            f'tsv={sum(tsv_location_hints.values())} sqlite={sum(db_location_hints.values())} '
            f'tsv_only={sum((tsv_location_hints - db_location_hints).values())} sqlite_only={sum((db_location_hints - tsv_location_hints).values())}'
        )

    tsv_entry_profiles = Counter(normalized_entry_profiles)
    if main_additive_exact:
        db_entry_profiles = Counter(
            tuple(str(value or '') for value in row)
            for row in conn.execute(
                "SELECT e.name,f.if_blocked,f.if_blocked_source_type,f.if_blocked_source_ref,f.background_class,f.background_class_source_type,f.background_class_source_ref,CAST(f.dual_use AS TEXT),f.dual_use_source_type,f.dual_use_source_ref FROM entry_profile f JOIN entry e ON e.id=f.entry_id WHERE e.source_id='SRC-PROJECT'"
            )
        )
    else:
        db_entry_profiles = Counter()
    if tsv_entry_profiles != db_entry_profiles:
        fail(
            'catalog.sqlite entry-profile multiset differs from core-entry-profile.tsv: '
            f'tsv={sum(tsv_entry_profiles.values())} sqlite={sum(db_entry_profiles.values())} '
            f'tsv_only={sum((tsv_entry_profiles - db_entry_profiles).values())} sqlite_only={sum((db_entry_profiles - tsv_entry_profiles).values())}'
        )

    tsv_domain_tags = Counter(normalized_domain_tags)
    if main_additive_exact:
        db_domain_tags = Counter(
            tuple(str(value or '') for value in row)
            for row in conn.execute(
                "SELECT domain_suffix,purpose,source_type,source_ref FROM domain_purpose_tags"
            )
        )
    else:
        db_domain_tags = Counter()
    if tsv_domain_tags != db_domain_tags:
        fail(
            'catalog.sqlite domain-purpose-tag multiset differs from domain-purpose-tags.tsv: '
            f'tsv={sum(tsv_domain_tags.values())} sqlite={sum(db_domain_tags.values())} '
            f'tsv_only={sum((tsv_domain_tags - db_domain_tags).values())} sqlite_only={sum((db_domain_tags - tsv_domain_tags).values())}'
        )

    tsv_port_metadata = Counter(normalized_port_metadata)
    if main_additive_exact:
        db_port_metadata = Counter(
            tuple(str(value or '') for value in row)
            for row in conn.execute(
                "SELECT CAST(port AS TEXT),protocols,purpose,CAST(cleartext AS TEXT),CAST(usually_internal AS TEXT),note,source_type,source_ref FROM port_metadata"
            )
        )
    else:
        db_port_metadata = Counter()
    if tsv_port_metadata != db_port_metadata:
        fail(
            'catalog.sqlite port-metadata multiset differs from port-metadata.tsv: '
            f'tsv={sum(tsv_port_metadata.values())} sqlite={sum(db_port_metadata.values())} '
            f'tsv_only={sum((tsv_port_metadata - db_port_metadata).values())} sqlite_only={sum((db_port_metadata - tsv_port_metadata).values())}'
        )

    tsv_publisher_profiles = Counter(normalized_publisher_profiles)
    if main_additive_exact:
        db_publisher_profiles = Counter(
            tuple(str(value or '') for value in row)
            for row in conn.execute(
                "SELECT publisher_key,canonical_name,homepage_url,domain_suffix,purpose,source_type,source_ref FROM publisher_profile"
            )
        )
    else:
        db_publisher_profiles = Counter()
    if tsv_publisher_profiles != db_publisher_profiles:
        fail(
            'catalog.sqlite publisher-profile multiset differs from publisher-profile.tsv: '
            f'tsv={sum(tsv_publisher_profiles.values())} sqlite={sum(db_publisher_profiles.values())} '
            f'tsv_only={sum((tsv_publisher_profiles - db_publisher_profiles).values())} sqlite_only={sum((db_publisher_profiles - tsv_publisher_profiles).values())}'
        )

    for entry, relation, target in normalized_relations:
        target_kinds = [
            row[0]
            for row in conn.execute(
                'SELECT kind FROM entry WHERE lower(name)=?',
                (target,),
            )
        ]
        if not target_kinds:
            fail(f'core-related.tsv target {target} is missing from catalog.sqlite')
        elif relation == 'uses_domains' and any(kind != 'cloud_app' for kind in target_kinds):
            fail(f'core-related.tsv uses_domains target {target} is not exclusively cloud_app rows')
        relation_rows = conn.execute(
            'SELECT COUNT(*) FROM related r JOIN entry source ON source.id=r.entry_id JOIN entry target ON target.id=r.related_entry_id WHERE lower(source.name)=? AND r.relation=? AND lower(target.name)=?',
            (entry, relation, target),
        ).fetchone()[0]
        if relation_rows == 0:
            fail(f'core-related.tsv row {entry}/{relation}/{target} has no catalog.sqlite relation row')
    conn.close()
if sa_path.is_file():
    conn = sqlite3.connect(f'file:{sa_path}?mode=ro', uri=True)
    sa_metadata = dict(conn.execute("SELECT key,value FROM meta"))
    if not additive_columns_exact(conn):
        fail('catalog-ccbysa.sqlite additive schema-6 tables are missing or have unexpected columns')
    sa_entries = conn.execute('SELECT COUNT(*) FROM entry').fetchone()[0]
    sa_identifiers = conn.execute('SELECT COUNT(*) FROM identifier').fetchone()[0]
    checksums[str(sa_path)] = rows_checksum(conn)
    if checksums[str(sa_path)] != sa_metadata.get('sha256'):
        fail('catalog-ccbysa.sqlite embedded content checksum does not match recomputation')
    if sa_metadata.get('schema_version') != '6':
        fail(f"catalog-ccbysa.sqlite schema_version is {sa_metadata.get('schema_version')!r}, expected '6'")
    if not sa_metadata.get('catalog_version'):
        fail('catalog-ccbysa.sqlite lacks catalog_version metadata')
    conn.close()

# Immutable byte sizes inspected from the committed catalog artifacts at the
# start of CB01a and before the CB02 matching/source cleanup respectively.
pre_batch_size = 13_459_456
pre_program_size = 13_451_264
# Immutable CB01j/CB01k/CB01l artifact sizes recorded by their externally
# verified batch reports. These per-batch budgets remain meaningful even if a
# future catalog row changes the current artifact size.
pre_cb01j_size = 13_828_096
cb01j_size = 13_836_288
cb01k_size = 13_926_400
cb01l_size = 13_955_072
cb01j_growth = cb01j_size - pre_cb01j_size
cb01k_growth = cb01k_size - cb01j_size
cb01l_growth = cb01l_size - cb01k_size
security_batch_growth = cb01l_size - pre_cb01j_size
current_security_growth = main_size - pre_cb01j_size
growth = main_size - pre_batch_size
program_growth = main_size - pre_program_size
if growth >= 1024 * 1024 or program_growth >= 1024 * 1024:
    fail(f'catalog growth budget exceeded: batch {growth}, program {program_growth}')
for label, batch_growth in (
    ('CB01j', cb01j_growth),
    ('CB01k', cb01k_growth),
    ('CB01l', cb01l_growth),
):
    if batch_growth >= 150 * 1024:
        fail(f'{label} catalog growth budget exceeded: {batch_growth} bytes')

winget_license = Path('catalog-sources/winget-pkgs-LICENSE.txt')
winget_license_out = Path('crates/snm-app/assets/catalog-licenses/winget-pkgs-MIT.txt')
if not winget_license.is_file():
    fail('catalog-sources/winget-pkgs-LICENSE.txt is missing')
elif not winget_license_out.is_file():
    fail('catalog license payload lacks winget-pkgs-MIT.txt')
elif winget_license.read_bytes() != winget_license_out.read_bytes():
    fail('winget MIT license payload differs from catalog-sources/winget-pkgs-LICENSE.txt')
else:
    license_text = winget_license.read_text(encoding='utf-8')
    if 'Copyright (c) Microsoft Corporation. All rights reserved.' not in license_text or 'Permission is hereby granted' not in license_text:
        fail('winget MIT license payload lacks the copyright/permission notice')

for doc, required in {
    'docs/catalog-contributing.md': (
        'Identifier verification standards',
        'cargo run -p snm-app --bin catalog-builder',
        'coverage-names.tsv',
        'automatic allow/block/trust decision',
        'Durable security and network-tool batch rules',
        'Extend existing products',
        'Neutral dual-use and forbidden verdict wording',
        'Script and generic-name exclusion policy',
        'Protected-path limits',
        'Excluded credential-theft, command-and-control, and tunnelling classes',
        'Verification-source expectations',
        'Additive schema-6 fact tables',
        'Expected domains, install locations, and entry profiles',
        'CAT10 bulk factual import',
    ),
    'docs/catalog-final-report.md': (
        'Entries and coverage added per batch',
        'Skipped applications, platforms, and unverified identities',
        'CB06 size/performance budget evidence',
        'CB01j closeout',
        'CB01k closeout',
        'CB01l closeout',
        'Decision-input and behavior boundary confirmation',
        'CB07 final catalog quality-gate wiring',
        'RL102 remains the only row allowed',
        '126,976 bytes',
        'zero unresolved normalized',
        'CAT10 bulk factual import closeout',
    ),
    'README.md': (
        'never automatically allows, blocks, trusts, or treats a program as safe',
        'Generic catalog identity confidence is one input to the local advisory Scorecard',
        'metadata supplied by the application itself',
        'spacenetmon --catalog-report',
        'docs/catalog-contributing.md',
    ),
    'REQUIREMENTS.md': (
        'Metadata-derived information is informational only and never drives a decision',
    ),
}.items():
    path = Path(doc)
    if not path.is_file():
        fail(f'{doc} is missing')
        continue
    text = path.read_text(encoding='utf-8')
    for needle in required:
        if needle not in text:
            fail(f'{doc} lacks required documentation marker {needle!r}')

print(f'catalog-final: core entries={len(entries)} identifiers={len(identifiers)} aliases={len(aliases)} relations={len(normalized_relations)} coverage_rows={len(coverage)}')
print(f'catalog-final: bulk entries={len(bulk_entries)} expected_after_project_precedence={len(expected_bulk_rows)} dynamic_project_skips={len(bulk_project_skips)} identifiers={len(bulk_identifiers)}')
print(f'catalog-final: additive expected_domains={len(normalized_expected_domains)} location_hints={len(normalized_location_hints)} profiles={len(normalized_entry_profiles)} domain_tags={len(normalized_domain_tags)} port_metadata={len(normalized_port_metadata)} publisher_profiles={len(normalized_publisher_profiles)}')
print(f'catalog-final: main sqlite entries={main_entries} identifiers={main_identifiers}; ccbysa entries={sa_entries} identifiers={sa_identifiers}; main_bytes={main_size} growth_from_pre_batch={growth} growth_from_pre_program={program_growth}')
print(f'catalog-final: security batch growth cb01j={cb01j_growth} cb01k={cb01k_growth} cb01l={cb01l_growth} closeout_since_pre_cb01j={security_batch_growth} current_since_pre_cb01j={current_security_growth}; per_batch_limit_bytes={150 * 1024}')
print(f'catalog-final: sqlite metadata schema={metadata.get("schema_version")} catalog_version={metadata.get("catalog_version")} embedded_sha256={metadata.get("sha256")}')
print('catalog-final: embedded content checksums=' + ('match' if not any('checksum' in error for error in errors) else 'MISMATCH'))
print('catalog-final: normalized duplicate core identifiers=0' if not any('collision' in error for error in errors) else 'catalog-final: collisions detected')
print('catalog-final: project TSV/SQLite entry identifier alias multisets=' + ('exact' if not any('multiset differs' in error for error in errors) else 'MISMATCH'))
if errors:
    print('catalog-final: FAIL')
    for error in errors:
        print('-', error)
    sys.exit(1)
print('catalog-final: PASS')
PY
