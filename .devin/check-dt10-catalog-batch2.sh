#!/usr/bin/env bash
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

if ! git diff --quiet HEAD -- \
    catalog-sources/core-entries.tsv \
    catalog-sources/core-identifiers.tsv \
    catalog-sources/core-process-aliases.tsv \
    catalog-sources/coverage-names.tsv; then
    echo 'dt10-batch2: FAIL base HF102/CB07 corpus TSV inputs changed' >&2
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

def report_target_entries(path):
    report = Path(path).read_text(encoding='utf-8')
    heading = '## Batch evidence date and target entries'
    start = report.find(heading)
    if start < 0:
        return set()
    following = report[start + len(heading):]
    match = re.search(r'\n#{2,3} ', following)
    end = start + len(heading) + match.start() if match else len(report)
    section = report[start:end].strip()
    return set(re.findall(r'`([^`]+)`', section.split('\n\n')[-1]))

batch_entries = set('''airmail amazon-music amd-software ansible appcleaner apple-books apple-calendar apple-contacts apple-facetime apple-mail apple-maps apple-messages apple-music-app apple-news apple-notes apple-photos apple-podcasts apple-reminders apple-shortcuts apple-stocks apple-tv apple-weather aria2 asus-armoury-crate bbedit betterbird bruno bun cargo ccleaner clamav cleanmymac clion cockpit corsair-icue coteditor curl dashlane davinci-resolve deno deskflow dig ea-app elisa em-client emacs emby-server epiphany-web everything evolution freerdp geary gnome-boxes gnome-calls gnome-connections gnome-podcasts gnome-software go goland google-chrome-browser gradle helm host input-leap intel-driver-support-assistant iperf3 istat-menus java-runtime jellyfin-media-player jellyfin-server keepass keka kmail konversation krdc kubectl lastpass league-client league-of-legends-game librewolf libvirt line logitech-g-hub mailspring mattermost maven moonlight msi-center mstsc mtr multipass nautilus netflix nmap nodejs-app npm nvidia-app openssl orion parole parsec phone-link phpstorm pip playnite plex plex-media-server pnpm postbox powershell process-explorer qemu razer-synapse rhythmbox rider riot-client rockstar-launcher rsync rufus rustup safari skype spark-mail spice-gtk-client steelseries-gg sunshine tcpdump termius the-unarchiver tigervnc transmit treesize-free ubisoft-connect utm valorant-game ventoy viber virt-viewer waterfox waypipe wayvnc webstorm wget whois wsl x11vnc xbox-game-bar xpra yarn zed'''.split())
if len(batch_entries) != 150:
    fail(f'internal batch target constant has {len(batch_entries)} entries, expected 150')
batch1_entries = report_target_entries('docs/catalog-data-batch1-report.md')
if len(batch1_entries) != 150:
    fail(f'DT09 report target set has {len(batch1_entries)} entries, expected 150')
overlap_entries = batch_entries & batch1_entries
if overlap_entries:
    fail(f'DT10 target entries overlap DT09: {sorted(overlap_entries)}')

domains = rows('core-expected-domains.tsv')
hints = rows('core-location-hints.tsv')
profiles = rows('core-entry-profile.tsv')
tags = rows('domain-purpose-tags.tsv')
batch_profiles = [row for row in profiles if row['entry_name'] in batch_entries]
batch_domains = [row for row in domains if row['entry_name'] in batch_entries]
batch_hints = [row for row in hints if row['entry_name'] in batch_entries]

expected_batch_purposes = {
    'api': 22,
    'auth': 5,
    'cdn': 12,
    'licence': 5,
    'sync': 5,
    'update': 15,
}
expected_combined_purposes = {
    'api': 83,
    'auth': 27,
    'cdn': 44,
    'crash-report': 1,
    'licence': 7,
    'sync': 28,
    'telemetry': 6,
    'update': 39,
}
expected_batch_os = {'linux': 1, 'macos': 4, 'windows': 9}
expected_batch_background = {
    'always-on': 19,
    'interactive': 93,
    'on-demand': 37,
    'updater': 1,
}
expected_combined_background = {
    'always-on': 48,
    'interactive': 197,
    'on-demand': 49,
    'scheduled': 3,
    'updater': 3,
}
expected_tag_purposes = {
    'ads': 7,
    'auth': 38,
    'captive-portal': 7,
    'cdn': 45,
    'cloud-api': 70,
    'crash-report': 3,
    'dns-resolver': 8,
    'ocsp-crl': 20,
    'package-registry': 25,
    'push': 5,
    'telemetry': 16,
    'time-sync': 16,
    'update': 40,
}

if len(profiles) != 300:
    fail(f'total profile rows={len(profiles)}, expected 300')
if len(batch_profiles) != 150:
    fail(f'batch profile rows={len(batch_profiles)}, expected 150')
if {row['entry_name'] for row in batch_profiles} != batch_entries:
    fail('batch profile entry set differs from the DT10 target set')
if {row['entry_name'] for row in profiles} != batch_entries | batch1_entries:
    fail('combined profile entry set is not exactly the disjoint DT09+DT10 target union')
if any(not row['background_class'] for row in batch_profiles):
    fail('not every DT10 target entry has background_class')
if sum(bool(row['if_blocked']) for row in batch_profiles) != 111:
    fail(f"batch if_blocked rows={sum(bool(row['if_blocked']) for row in batch_profiles)}, expected 111")
expected_dual = {'mstsc', 'nmap', 'parsec', 'tcpdump'}
if {row['entry_name'] for row in batch_profiles if row['dual_use'] == 'true'} != expected_dual:
    fail('dual-use entry set differs from the DT10 sourced set')
if any(row['dual_use'] not in {'', 'true'} for row in batch_profiles):
    fail('unexpected explicit false or invalid dual_use value in DT10 batch')
if collections.Counter(row['background_class'] for row in batch_profiles) != expected_batch_background:
    fail(f"batch background-class distribution {collections.Counter(row['background_class'] for row in batch_profiles)!r}")
if collections.Counter(row['background_class'] for row in profiles) != expected_combined_background:
    fail(f"combined background-class distribution {collections.Counter(row['background_class'] for row in profiles)!r}")

if len(batch_domains) != 64:
    fail(f'batch expected-domain rows={len(batch_domains)}, expected 64')
if len({row['entry_name'] for row in batch_domains}) != 17:
    fail('batch expected-domain rows do not cover exactly 17 entries')
if collections.Counter(row['purpose'] for row in batch_domains) != expected_batch_purposes:
    fail(f"batch purpose distribution {collections.Counter(row['purpose'] for row in batch_domains)!r}")
if len(domains) != 235:
    fail(f'total expected-domain rows={len(domains)}, expected 235')
if collections.Counter(row['purpose'] for row in domains) != expected_combined_purposes:
    fail(f"combined purpose distribution {collections.Counter(row['purpose'] for row in domains)!r}")
if len(batch_hints) != 14:
    fail(f'batch location-hint rows={len(batch_hints)}, expected 14')
if len({row['entry_name'] for row in batch_hints}) != 8:
    fail('batch location-hint rows do not cover exactly 8 entries')
if collections.Counter(row['os'] for row in batch_hints) != expected_batch_os:
    fail(f"batch location-hint OS distribution {collections.Counter(row['os'] for row in batch_hints)!r}")
if len(hints) != 49:
    fail(f'total location-hint rows={len(hints)}, expected 49')

for label, fact_rows in (('batch expected domain', batch_domains), ('batch location hint', batch_hints)):
    for row in fact_rows:
        if row['entry_name'] not in batch_entries:
            fail(f'{label} references non-batch entry {row["entry_name"]}')
        if row['source_type'] != 'official-doc' or not row['source_ref'].startswith('https://'):
            fail(f'{label} for {row["entry_name"]} is not HTTPS official-doc sourced')
for row in batch_profiles:
    for fact, type_key, ref_key in (
        ('if_blocked', 'if_blocked_source_type', 'if_blocked_source_ref'),
        ('background_class', 'background_class_source_type', 'background_class_source_ref'),
    ):
        if row[fact] and (row[type_key] != 'official-doc' or not row[ref_key].startswith('https://')):
            fail(f'{fact} for {row["entry_name"]} is not HTTPS official-doc sourced')
        if not row[fact] and (row[type_key] or row[ref_key]):
            fail(f'{fact} for {row["entry_name"]} has orphaned source metadata')
    if row['dual_use'] and (row['dual_use_source_type'] != 'official-doc' or not row['dual_use_source_ref'].startswith('https://')):
        fail(f'dual_use for {row["entry_name"]} is not HTTPS official-doc sourced')
    if not row['dual_use'] and (row['dual_use_source_type'] or row['dual_use_source_ref']):
        fail(f'dual_use for {row["entry_name"]} has orphaned source metadata')

if len(tags) != 300:
    fail(f'domain-purpose tag rows={len(tags)}, expected 300')
if len({row['domain_suffix'] for row in tags}) != 298:
    fail('domain-purpose tags do not cover exactly 298 unique suffixes')
if len({(row['domain_suffix'], row['purpose']) for row in tags}) != 300:
    fail('domain-purpose tag keys are not exactly 300 unique domain/purpose pairs')
if collections.Counter(row['purpose'] for row in tags) != expected_tag_purposes:
    fail(f"domain-purpose distribution {collections.Counter(row['purpose'] for row in tags)!r}")
if any(row['source_type'] != 'official-doc' or not row['source_ref'].startswith('https://') for row in tags):
    fail('not every domain-purpose tag is HTTPS official-doc sourced')
per_suffix = collections.Counter(row['domain_suffix'] for row in tags)
if collections.Counter(per_suffix.values()) != collections.Counter({1: 296, 2: 2}):
    fail(f'unexpected tag-per-suffix distribution {collections.Counter(per_suffix.values())!r}')

with open('catalog-sources/core-entries.tsv', newline='', encoding='utf-8') as handle:
    core_entries = {row['name'].strip().lower() for row in csv.DictReader(handle, delimiter='\t')}
missing = sorted(batch_entries - core_entries)
if missing:
    fail(f'DT10 profile entries missing from pre-existing core catalog: {missing}')

main_path = Path('crates/snm-app/assets/catalog.sqlite')
sa_path = Path('crates/snm-app/assets/catalog-ccbysa.sqlite')
for path in (main_path, sa_path):
    if not path.is_file():
        fail(f'{path} missing')
if main_path.is_file():
    conn = sqlite3.connect(f'file:{main_path}?mode=ro', uri=True)
    metadata = dict(conn.execute('SELECT key,value FROM meta'))
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if 'domain_purpose_tags' in tables:
        counts = {
            table: conn.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]
            for table in ('entry_expected_domains', 'entry_location_hints', 'entry_profile', 'domain_purpose_tags')
        }
    else:
        counts = {}
    if metadata.get('schema_version') != '4':
        fail(f"main schema_version={metadata.get('schema_version')!r}")
    expected_counts = {
        'entry_expected_domains': 235,
        'entry_location_hints': 49,
        'entry_profile': 300,
        'domain_purpose_tags': 300,
    }
    if counts != expected_counts:
        fail(f'main additive counts {counts!r}, expected {expected_counts!r}')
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
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if 'domain_purpose_tags' in tables:
        counts = {
            table: conn.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]
            for table in ('entry_expected_domains', 'entry_location_hints', 'entry_profile', 'domain_purpose_tags')
        }
    else:
        counts = {}
    if metadata.get('schema_version') != '4':
        fail(f"CC BY-SA schema_version={metadata.get('schema_version')!r}")
    if any(counts.values()):
        fail(f'CC BY-SA additive tables should be empty for DT10, got {counts!r}')
    base = (
        conn.execute('SELECT COUNT(*) FROM entry').fetchone()[0],
        conn.execute('SELECT COUNT(*) FROM identifier').fetchone()[0],
    )
    if base != (36, 36):
        fail(f'CC BY-SA base entry/identifier counts {base!r}, expected (36, 36)')
    conn.close()

report_path = Path('docs/catalog-data-batch2-report.md')
if not report_path.is_file():
    fail('docs/catalog-data-batch2-report.md missing')
else:
    report = report_path.read_text(encoding='utf-8')
    compact_report = ' '.join(report.split())
    for needle in (
        '| batch target entries | 150 |',
        '| batch entry profiles populated | 150 |',
        '| total entry profiles after DT10 | 300 |',
        '| batch factual `if_blocked` lines | 111 |',
        '| batch `dual_use=true` flags | 4 |',
        '| batch expected-domain facts | 64 |',
        '| batch entries with expected-domain facts | 17 |',
        '| total expected-domain facts after DT10 | 235 |',
        '| batch install-location hints | 14 |',
        '| batch entries with install-location hints | 8 |',
        '| total install-location hints after DT10 | 49 |',
        '| domain-purpose tag rows | 300 |',
        '| unique tagged domain suffixes | 298 |',
        '| unique `(domain_suffix, purpose)` keys | 300 |',
        '| `api` | 22 |',
        '| `auth` | 5 |',
        '| `cdn` | 12 |',
        '| `licence` | 5 |',
        '| `sync` | 5 |',
        '| `update` | 15 |',
        '| `ads` | 7 |',
        '| `auth` | 38 |',
        '| `captive-portal` | 7 |',
        '| `cdn` | 45 |',
        '| `cloud-api` | 70 |',
        '| `crash-report` | 3 |',
        '| `dns-resolver` | 8 |',
        '| `ocsp-crl` | 20 |',
        '| `package-registry` | 25 |',
        '| `push` | 5 |',
        '| `telemetry` | 16 |',
        '| `time-sync` | 16 |',
        '| `update` | 40 |',
        '### Entries without expected-domain rows (133)',
        '### Entries without install-location hints (142)',
        '### Entries without an `if_blocked` line (39)',
        '### Entries without a sourced dual-use flag (146)',
        'No target application was skipped entirely',
        '14,464 entries and 64,144 identifiers',
        '751 core entries, 2,290 non-alias identifiers, 112 bounded process',
        'not signatures, trust',
        'firewall inputs, Scorecard decision inputs',
        'not a block recommendation',
        'not an allow recommendation',
    ):
        if needle not in compact_report:
            fail(f'DT10 report lacks required marker {needle!r}')

    def reported_entries(heading):
        start = report.find(heading)
        if start < 0:
            return None
        following = report[start + len(heading):]
        match = re.search(r'\n#{2,3} ', following)
        end = start + len(heading) + match.start() if match else len(report)
        section = report[start:end].strip()
        return set(re.findall(r'`([^`]+)`', section.split('\n\n')[-1]))

    domain_entries = {row['entry_name'] for row in batch_domains}
    hint_entries = {row['entry_name'] for row in batch_hints}
    effect_entries = {row['entry_name'] for row in batch_profiles if row['if_blocked']}
    expectations = (
        ('### Entries without expected-domain rows (133)', batch_entries - domain_entries),
        ('### Entries without install-location hints (142)', batch_entries - hint_entries),
        ('### Entries without an `if_blocked` line (39)', batch_entries - effect_entries),
        ('### Entries without a sourced dual-use flag (146)', batch_entries - expected_dual),
    )
    for heading, expected_entries in expectations:
        actual_entries = reported_entries(heading)
        if actual_entries is None:
            fail(f'DT10 report section missing for {heading!r}')
        elif actual_entries != expected_entries:
            missing_entries = sorted(expected_entries - actual_entries)
            extra_entries = sorted(actual_entries - expected_entries)
            fail(f'DT10 report section {heading!r} mismatch missing={missing_entries} extra={extra_entries}')

    target_entries = reported_entries('## Batch evidence date and target entries')
    if target_entries != batch_entries:
        missing_entries = sorted(batch_entries - (target_entries or set()))
        extra_entries = sorted((target_entries or set()) - batch_entries)
        fail(f'DT10 target-entry report mismatch missing={missing_entries} extra={extra_entries}')

print('dt10-batch2: profiles=150/300_total if_blocked=111 dual_use=4 expected_domains=64/17_entries/235_total location_hints=14/8_entries/49_total')
print('dt10-batch2: domain_tags=300 rows/298 suffixes/300 keys purposes=' + ','.join(f'{key}:{expected_tag_purposes[key]}' for key in sorted(expected_tag_purposes)))
print('dt10-batch2: base main entries/identifiers=14464/64144 ccbysa=36/36 additive_ccbysa=0 schema=4')
print('dt10-batch2: source coverage official-doc=100% real-install=0; skipped report markers=exact')
if errors:
    print('dt10-batch2: FAIL')
    for error in errors:
        print('-', error)
    sys.exit(1)
print('dt10-batch2: PASS')
PY
