#!/usr/bin/env bash
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

if ! git diff --quiet HEAD -- crates/snm-app/src/services.rs; then
    echo 'dt11-port-metadata: FAIL MALWARE_PORTS source file changed' >&2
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

expected_ports = {int(value) for value in '''
20 21 22 23 25 43 49 53 67 68 69 80 88 110 111 119 123 135 137 138 139 143 161 162 179 389 427 443 445 464 465 500 514 515 546 547 554 587 631 636 853 873 989 990 993 995 1080 1194 1433 1434 1521 1701 1723 1812 1813 1883 1900 2049 2375 2376 2379 2380 3128 3260 3268 3269 3306 3389 3478 3702 4222 4369 4500 4789 5060 5061 5222 5269 5353 5355 5432 5671 5672 5900 5984 5985 5986 6379 6443 6667 6697 6881 7687 7946 8080 8091 8200 8443 8500 8883 9042 9090 9092 9100 9101 9200 9300 9418 9440 10050 10051 11211 15672 22000 25672 26257 27017 33060 41641 51820
'''.split()}
if len(expected_ports) != 120:
    fail(f'internal port target constant has {len(expected_ports)} ports, expected 120')

path = Path('catalog-sources/port-metadata.tsv')
if not path.is_file():
    fail('catalog-sources/port-metadata.tsv missing')
    rows = []
    fieldnames = []
else:
    data = path.read_bytes()
    if b'\r' in data:
        fail('port-metadata.tsv contains CR bytes; LF-only input is required')
    with path.open(newline='', encoding='utf-8') as handle:
        reader = csv.DictReader(handle, delimiter='\t')
        rows = list(reader)
        fieldnames = reader.fieldnames or []

expected_header = ['port', 'protocols', 'purpose', 'cleartext', 'usually_internal', 'note', 'source_type', 'source_ref']
if fieldnames != expected_header:
    fail(f'port-metadata.tsv header {fieldnames!r}, expected {expected_header!r}')
ports = []
for line, row in enumerate(rows, 2):
    try:
        port = int(row['port'], 10)
    except (KeyError, ValueError):
        fail(f'port-metadata.tsv line {line}: invalid port value')
        continue
    ports.append(port)
    if not 1 <= port <= 65535:
        fail(f'port-metadata.tsv line {line}: port outside 1..65535')
    if row['protocols'] not in {'tcp', 'udp', 'tcp+udp'}:
        fail(f'port-metadata.tsv line {line}: invalid protocols {row["protocols"]!r}')
    if row['cleartext'] not in {'true', 'false'} or row['usually_internal'] not in {'true', 'false'}:
        fail(f'port-metadata.tsv line {line}: boolean flags are not exact true/false values')
    note = row['note']
    if not 1 <= len(note) <= 120 or any(ord(ch) < 32 or ord(ch) == 127 for ch in note):
        fail(f'port-metadata.tsv line {line}: invalid note length/control character')
    lowered = note.lower()
    note_words = set(re.findall(r'[a-z0-9]+', lowered))
    if note_words & {'best', 'easiest', 'fastest', 'intuitive', 'leading', 'malware', 'powerful', 'recommended', 'revolutionary', 'safe', 'seamless', 'secure', 'ultimate'}:
        fail(f'port-metadata.tsv line {line}: note contains verdict/marketing wording')
    if lowered.startswith(('use ', 'enable ', 'disable ', 'allow ', 'block ', 'review ', 'check ', 'try ', 'avoid ', 'consider ', 'choose ', 'add ', 'remove ', 'turn ')):
        fail(f'port-metadata.tsv line {line}: note starts as advice')
    if row['source_type'] != 'official-doc' or not row['source_ref'].startswith('https://'):
        fail(f'port-metadata.tsv line {line}: row is not HTTPS official-doc sourced')

if len(rows) != 120:
    fail(f'port metadata rows={len(rows)}, expected 120')
if len(set(ports)) != 120:
    fail(f'unique ports={len(set(ports))}, expected 120')
if set(ports) != expected_ports:
    fail(f'port set mismatch missing={sorted(expected_ports - set(ports))} extra={sorted(set(ports) - expected_ports)}')
if ports != sorted(ports):
    fail('port-metadata.tsv rows are not sorted by ascending port')

purpose_counts = collections.Counter(row['purpose'] for row in rows)
expected_purposes = {
    'application-service': 13,
    'backup': 1,
    'database': 14,
    'directory-auth': 9,
    'dns': 2,
    'file-sharing': 12,
    'iot': 2,
    'mail': 7,
    'messaging': 11,
    'monitoring': 3,
    'network-infrastructure': 17,
    'network-management': 5,
    'printing': 3,
    'proxy': 2,
    'remote-access': 4,
    'voice-video': 4,
    'vpn': 7,
    'web': 4,
}
if purpose_counts != expected_purposes:
    fail(f'purpose distribution {purpose_counts!r}, expected {expected_purposes!r}')
protocol_counts = collections.Counter(row['protocols'] for row in rows)
if protocol_counts != {'tcp': 78, 'udp': 24, 'tcp+udp': 18}:
    fail(f'protocol distribution {protocol_counts!r}')
cleartext_counts = collections.Counter(row['cleartext'] for row in rows)
if cleartext_counts != {'true': 87, 'false': 33}:
    fail(f'cleartext distribution {cleartext_counts!r}')
internal_counts = collections.Counter(row['usually_internal'] for row in rows)
if internal_counts != {'true': 71, 'false': 49}:
    fail(f'usually_internal distribution {internal_counts!r}')

by_port = {int(row['port']): row for row in rows}
for clear_port, encrypted_port in [
    (20, 989), (21, 990), (53, 853), (80, 443), (110, 995),
    (143, 993), (389, 636), (587, 465), (1883, 8883),
    (2375, 2376), (3268, 3269), (5060, 5061), (5672, 5671),
    (5985, 5986), (6667, 6697),
]:
    if by_port.get(clear_port, {}).get('cleartext') != 'true':
        fail(f'cleartext counterpart port {clear_port} is not true')
    if by_port.get(encrypted_port, {}).get('cleartext') != 'false':
        fail(f'encrypted counterpart port {encrypted_port} is not false')
for port in [67, 135, 445, 2049, 2375, 3389, 5432, 5986, 6443, 9100]:
    if by_port.get(port, {}).get('usually_internal') != 'true':
        fail(f'internal boundary port {port} drifted')
for port in [20, 25, 53, 80, 123, 443, 6881, 9418, 51820]:
    if by_port.get(port, {}).get('usually_internal') != 'false':
        fail(f'external/shared boundary port {port} drifted')

report_path = Path('docs/catalog-port-metadata-report.md')
if not report_path.is_file():
    fail('docs/catalog-port-metadata-report.md missing')
else:
    report = report_path.read_text(encoding='utf-8')
    compact_report = ' '.join(report.split())
    for needle in (
        '| port metadata rows | 120 |',
        '| unique ports | 120 |',
        '| `cleartext=true` | 87 |',
        '| `cleartext=false` | 33 |',
        '| `usually_internal=true` | 71 |',
        '| `usually_internal=false` | 49 |',
        '| TCP rows | 78 |',
        '| UDP rows | 24 |',
        '| TCP+UDP rows | 18 |',
        '| HTTPS official-doc sourced rows | 120 |',
        '| real-install sourced rows | 0 |',
        '| selected rows skipped for missing source | 0 |',
        '| maximum note length | 108 characters |',
        'No selected port row was skipped for missing source documentation',
        'not a firewall input, not a Scorecard decision input',
        'not an automatic allow or block recommendation',
        'Legacy schema-1/2/3/4 catalogs are not migrated',
        'port 443 (TCP+UDP, web): encrypted transport; not usually internal',
        'port 53 (UDP, DNS): cleartext baseline; not usually internal',
    ):
        if needle not in compact_report:
            fail(f'DT11 report lacks required marker {needle!r}')
    heading = '## Exact target port set'
    start = report.find(heading)
    if start < 0:
        fail('DT11 report exact target port set section missing')
    else:
        section = report[start:]
        match = re.search(r'`([0-9 ]+)`', section)
        reported_ports = {int(value) for value in match.group(1).split()} if match else set()
        if reported_ports != expected_ports:
            fail('DT11 report target port set differs from the exact curated set')

main_path = Path('crates/snm-app/assets/catalog.sqlite')
sa_path = Path('crates/snm-app/assets/catalog-ccbysa.sqlite')
expected_columns = ['port', 'protocols', 'purpose', 'cleartext', 'usually_internal', 'note', 'source_type', 'source_ref']
artifact_details = []
for label, path, expected_count in (
    ('main', main_path, 120),
    ('CC BY-SA', sa_path, 0),
):
    if not path.is_file():
        fail(f'{label} catalog artifact {path} missing')
        artifact_details.append(f'{label}=missing')
        continue
    conn = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
    metadata = dict(conn.execute('SELECT key,value FROM meta'))
    schema_version = metadata.get('schema_version')
    if schema_version != '5':
        fail(f'{label} schema_version={schema_version!r}, expected 5')
    columns = [row[1] for row in conn.execute('PRAGMA table_info(port_metadata)')]
    if columns != expected_columns:
        fail(f'{label} port_metadata columns {columns!r}')
    if columns:
        count = conn.execute('SELECT COUNT(*) FROM port_metadata').fetchone()[0]
    else:
        count = -1
    artifact_details.append(f'{label}:schema={schema_version},port_rows={count}')
    if count != expected_count:
        fail(f'{label} port_metadata count={count}, expected {expected_count}')
    if count > 0:
        db_flags = conn.execute('SELECT cleartext,usually_internal,COUNT(*) FROM port_metadata GROUP BY cleartext,usually_internal').fetchall()
        clear = sum(row_count for cleartext, _internal, row_count in db_flags if cleartext)
        internal = sum(row_count for _cleartext, internal, row_count in db_flags if internal)
        if clear != 87 or expected_count - clear != 33:
            fail(f'{label} sqlite cleartext distribution {clear}/{expected_count - clear}')
        if internal != 71 or expected_count - internal != 49:
            fail(f'{label} sqlite internal distribution {internal}/{expected_count - internal}')
    conn.close()
if main_path.is_file():
    conn = sqlite3.connect(f'file:{main_path}?mode=ro', uri=True)
    base = (
        conn.execute('SELECT COUNT(*) FROM entry').fetchone()[0],
        conn.execute('SELECT COUNT(*) FROM identifier').fetchone()[0],
    )
    if base != (14464, 64144):
        fail(f'main base entry/identifier counts {base!r}, expected (14464, 64144)')
    conn.close()
if sa_path.is_file():
    conn = sqlite3.connect(f'file:{sa_path}?mode=ro', uri=True)
    base = (
        conn.execute('SELECT COUNT(*) FROM entry').fetchone()[0],
        conn.execute('SELECT COUNT(*) FROM identifier').fetchone()[0],
    )
    if base != (36, 36):
        fail(f'CC BY-SA base entry/identifier counts {base!r}, expected (36, 36)')
    conn.close()

for forbidden_root in (
    Path('crates/snm-app/src/scorecard'),
    Path('crates/snm-core'),
    Path('crates/snm-daemon'),
    Path('crates/snm-fw'),
):
    if forbidden_root.is_dir():
        files = forbidden_root.rglob('*.rs')
    else:
        files = [forbidden_root]
    for source in files:
        if 'port_metadata' in source.read_text(encoding='utf-8'):
            fail(f'port metadata appears in enforcement/scoring source {source}')
services = Path('crates/snm-app/src/services.rs').read_text(encoding='utf-8')
if 'port_metadata' in services or 'MALWARE_PORTS' not in services:
    fail('services.rs port/malware boundary source markers are incorrect')

builder = Path('crates/snm-app/src/bin/catalog-builder.rs').read_text(encoding='utf-8')
catalog = Path('crates/snm-app/src/catalog.rs').read_text(encoding='utf-8')
for needle, label, source in (
    ('CREATE TABLE port_metadata', 'builder port table', builder),
    ('catalog schema version: before=4 after=5', 'builder additive schema report', builder),
    ('("schema_version", "5".to_string())', 'builder schema 5 metadata', builder),
    ('ExactV5', 'read-side exact schema 5 shape', catalog),
    ('port_metadata_compat', 'read-side compatibility view', catalog),
    ('pub fn port_metadata_for_port', 'read-only port accessor', catalog),
    ('pub fn evidence_display_for_protocol', 'protocol-aware display formatter', catalog),
):
    if needle not in source:
        fail(f'{label} source marker missing: {needle}')

print('dt11-port-metadata: rows=120 unique=120 cleartext=87/33 internal=71/49 protocols=tcp:78,udp:24,tcp+udp:18')
print('dt11-port-metadata: purposes=' + ','.join(f'{key}:{expected_purposes[key]}' for key in sorted(expected_purposes)))
print('dt11-port-metadata: source coverage official-doc=120 real-install=0 selected_unsourced_skips=0 counterpart_pairs=15')
print('dt11-port-metadata: artifact ' + ' '.join(artifact_details) + ' expected_schema=5 expected_rows=120/0 base=14464/64144 ccbysa=36/36')
print('dt11-port-metadata: MALWARE_PORTS unchanged; enforcement/scoring references=0')
if errors:
    print('dt11-port-metadata: FAIL')
    for error in errors:
        print('-', error)
    sys.exit(1)
print('dt11-port-metadata: PASS')
PY
