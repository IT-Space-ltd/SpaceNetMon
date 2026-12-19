#!/usr/bin/env bash
# Read-only cumulative catalog consistency gate for CB06/CB07. This does not rebuild
# or mutate catalog data; it checks final source/artifact consistency,
# including exact project TSV/SQLite multisets, and prints stable summary lines
# for the verification report.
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
    return False

def rows_checksum(conn):
    entry_cols = 'kind,platform,name,display_name,summary,description,publisher,category,homepage_url,os_versions,default_startup,recommendation,source_id,source_url,source_version,licence,attribution,COALESCE(icon,\'\')'
    queries = [
        f'SELECT {entry_cols} FROM entry ORDER BY id',
        "SELECT CAST(entry_id AS TEXT),id_type,value,COALESCE(protocol,''),COALESCE(platform,'') FROM identifier ORDER BY entry_id,id_type,value,COALESCE(protocol,'')",
        'SELECT CAST(entry_id AS TEXT),CAST(related_entry_id AS TEXT),relation FROM related ORDER BY entry_id,related_entry_id,relation',
    ]
    digest = hashlib.sha256()
    for sql in queries:
        for row in conn.execute(sql):
            digest.update('|'.join('' if value is None else str(value) for value in row).encode())
            digest.update(b'\n')
    return digest.hexdigest()

entries_header, entries = read_tsv('core-entries.tsv')
identifiers_header, identifiers = read_tsv('core-identifiers.tsv')
aliases_header, aliases = read_tsv('core-process-aliases.tsv')
coverage_header, coverage = read_tsv('coverage-names.tsv')
expected_headers = {
    'core-entries.tsv': (entries_header, ['kind', 'platform', 'name', 'display_name', 'summary', 'description', 'publisher', 'category', 'homepage_url', 'source_id', 'licence', 'attribution', 'icon']),
    'core-identifiers.tsv': (identifiers_header, ['entry_name', 'id_type', 'value', 'protocol', 'platform']),
    'core-process-aliases.tsv': (aliases_header, ['alias', 'entry_name', 'platform']),
    'coverage-names.tsv': (coverage_header, ['platform', 'app_name', 'exe_name_or_bundle_id', 'expected_display_name']),
}
for name, (header, expected) in expected_headers.items():
    if header != expected:
        fail(f'{name}: header is {header!r}, expected {expected!r}')

entry_names = set()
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

coverage_keys = set()
for line, row in enumerate(coverage, 2):
    if len(row) != 4:
        fail(f'coverage-names.tsv line {line}: {len(row)} columns')
        continue
    key = tuple(row)
    if key in coverage_keys:
        fail(f'coverage-names.tsv line {line}: duplicate row')
    coverage_keys.add(key)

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
    checksums[str(main_path)] = rows_checksum(conn)
    if checksums[str(main_path)] != metadata.get('sha256'):
        fail('catalog.sqlite embedded content checksum does not match recomputation')
    if metadata.get('schema_version') != '2':
        fail(f"catalog.sqlite schema_version is {metadata.get('schema_version')!r}, expected '2'")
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
    conn.close()
if sa_path.is_file():
    conn = sqlite3.connect(f'file:{sa_path}?mode=ro', uri=True)
    sa_metadata = dict(conn.execute("SELECT key,value FROM meta"))
    sa_entries = conn.execute('SELECT COUNT(*) FROM entry').fetchone()[0]
    sa_identifiers = conn.execute('SELECT COUNT(*) FROM identifier').fetchone()[0]
    checksums[str(sa_path)] = rows_checksum(conn)
    if checksums[str(sa_path)] != sa_metadata.get('sha256'):
        fail('catalog-ccbysa.sqlite embedded content checksum does not match recomputation')
    if sa_metadata.get('schema_version') != '2':
        fail(f"catalog-ccbysa.sqlite schema_version is {sa_metadata.get('schema_version')!r}, expected '2'")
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

print(f'catalog-final: core entries={len(entries)} identifiers={len(identifiers)} aliases={len(aliases)} coverage_rows={len(coverage)}')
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
