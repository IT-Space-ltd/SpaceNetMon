#!/usr/bin/env bash
# Read-only RL102 release preparation gate. This script validates release
# metadata, workflow shape, catalog artifact identity, and required release-note
# evidence without tagging, publishing, or mutating anything.
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

bash -n packaging/linux/install.sh
bash -n packaging/freebsd/install.sh
bash -n .devin/verify-published-release.sh

python3 - <<'PY'
import hashlib
import plistlib
import re
import sqlite3
import sys
import tomllib
from pathlib import Path

try:
    import yaml
except Exception as exc:
    print(f'release-readiness: FAIL: PyYAML is required to parse the release workflow: {exc}')
    sys.exit(1)

EXPECTED_VERSION = '1.0.2'
EXPECTED_TAG = 'v1.0.2'
errors = []

def fail(message):
    errors.append(message)

def require_contains(text, needle, label):
    if needle not in text:
        fail(f'{label} lacks required evidence: {needle!r}')

# First-party crate/package versions and lockfile alignment.
crate_manifests = sorted(Path('crates').glob('*/Cargo.toml'))
if len(crate_manifests) < 7:
    fail(f'expected at least seven first-party crate manifests, found {len(crate_manifests)}')
first_party = set()
for manifest in crate_manifests:
    data = tomllib.loads(manifest.read_text(encoding='utf-8'))
    package = data.get('package', {})
    name = package.get('name')
    version = package.get('version')
    if not name or not version:
        fail(f'{manifest}: missing package name/version')
        continue
    first_party.add(name)
    if version != EXPECTED_VERSION:
        fail(f'{manifest}: version {version!r}, expected {EXPECTED_VERSION!r}')

lock_path = Path('Cargo.lock')
if not lock_path.is_file():
    fail('Cargo.lock is missing')
else:
    lock = tomllib.loads(lock_path.read_text(encoding='utf-8'))
    locked = {pkg.get('name'): pkg.get('version') for pkg in lock.get('package', [])}
    for name in sorted(first_party):
        if locked.get(name) != EXPECTED_VERSION:
            fail(f'Cargo.lock: {name} is {locked.get(name)!r}, expected {EXPECTED_VERSION!r}')

# Platform packaging and user-visible version references.
plist_path = Path('packaging/macos/Info.plist')
try:
    with plist_path.open('rb') as handle:
        plist = plistlib.load(handle)
    for key in ('CFBundleShortVersionString', 'CFBundleVersion'):
        if plist.get(key) != EXPECTED_VERSION:
            fail(f'{plist_path}: {key} is {plist.get(key)!r}, expected {EXPECTED_VERSION!r}')
except Exception as exc:
    fail(f'{plist_path}: cannot parse plist: {exc}')

nsis_path = Path('packaging/windows/spacenetmon-installer.nsi')
nsis = nsis_path.read_text(encoding='utf-8') if nsis_path.is_file() else ''
if not re.search(r'!define\s+VERSION\s+"1\.0\.2"', nsis):
    fail(f'{nsis_path}: default VERSION is not 1.0.2')

readme_path = Path('README.md')
readme = readme_path.read_text(encoding='utf-8')
require_contains(readme, 'Current release: **1.0.2**', 'README.md')
require_contains(readme, 'spacenetmon-1.0.2-macos-universal.dmg', 'README.md')
require_contains(readme, 'spacenetmon-1.0.2-linux-universal.zip', 'README.md')
require_contains(readme, 'spacenetmon-1.0.2-freebsd-x86_64.zip', 'README.md')
require_contains(readme, '## Version 1.0.2 patch notes', 'README.md')

changelog_path = Path('CHANGELOG.md')
changelog = changelog_path.read_text(encoding='utf-8')
require_contains(changelog, '## 1.0.2 — 2026-12-19', 'CHANGELOG.md')
if '## 1.0.2 — Unreleased' in changelog:
    fail('CHANGELOG.md still marks 1.0.2 as Unreleased')

# Release workflow syntax and required shape. PyYAML implements YAML 1.1, where
# the literal key "on" can decode as boolean True, so accept either form.
workflow_path = Path('.github/workflows/release.yml')
workflow_text = workflow_path.read_text(encoding='utf-8')
try:
    workflow = yaml.safe_load(workflow_text)
except Exception as exc:
    workflow = None
    fail(f'{workflow_path}: YAML parse failed: {exc}')
if not isinstance(workflow, dict):
    fail(f'{workflow_path}: top-level YAML value is not a mapping')
    workflow = {}

on_section = workflow.get('on', workflow.get(True, {}))
try:
    dispatch_default = on_section['workflow_dispatch']['inputs']['version']['default']
except Exception:
    dispatch_default = None
if str(dispatch_default) != EXPECTED_VERSION:
    fail(f'{workflow_path}: workflow_dispatch default version is {dispatch_default!r}, expected {EXPECTED_VERSION!r}')

if workflow.get('env', {}).get('GIT_DEFAULT_HASH') != 'sha256':
    fail(f'{workflow_path}: GIT_DEFAULT_HASH is not sha256')
checkout_count = workflow_text.count('uses: actions/checkout@v4')
fetch_depth_count = workflow_text.count('fetch-depth: 0')
if checkout_count == 0 or fetch_depth_count < checkout_count:
    fail(f'{workflow_path}: only {fetch_depth_count} fetch-depth:0 entries for {checkout_count} checkout steps')

jobs = workflow.get('jobs', {}) if isinstance(workflow.get('jobs'), dict) else {}
required_jobs = {'prepare', 'linux-build', 'package-linux', 'windows-build', 'macos-build', 'freebsd-build', 'publish'}
missing_jobs = sorted(required_jobs - set(jobs))
if missing_jobs:
    fail(f'{workflow_path}: missing jobs: {", ".join(missing_jobs)}')
publish_needs = jobs.get('publish', {}).get('needs', []) if isinstance(jobs.get('publish'), dict) else []
if isinstance(publish_needs, str):
    publish_needs = [publish_needs]
for needed in ('prepare', 'package-linux', 'windows-build', 'macos-build', 'freebsd-build'):
    if needed not in publish_needs:
        fail(f'{workflow_path}: publish job does not need {needed}')

for marker in (
    'catalog/catalog.sqlite',
    'catalog/catalog-ccbysa.sqlite',
    'catalog-licenses',
    'icons-NOTICES.md',
    'oui-NOTICES.md',
    'adblock-lists-NOTICES.md',
    'SHA256SUMS.txt',
    'gh release create',
    '--verify-tag',
):
    require_contains(workflow_text, marker, 'release workflow')

# Extract the actual YAML-parsed shell script for the release-notes step. This
# validates the heredoc shape after YAML indentation removal, rather than only
# scanning indented source text.
release_notes = ''
publish = jobs.get('publish', {}) if isinstance(jobs.get('publish'), dict) else {}
for step in publish.get('steps', []) if isinstance(publish.get('steps'), list) else []:
    if isinstance(step, dict) and step.get('name') == 'Generate release notes':
        script = step.get('run', '')
        lines = script.splitlines()
        try:
            start = lines.index("cat > release-notes.md <<'NOTES'") + 1
            end = lines.index('NOTES', start)
            release_notes = '\n'.join(lines[start:end])
        except ValueError:
            fail('release workflow: Generate release notes heredoc is missing or unterminated')
        break
else:
    fail('release workflow: publish job lacks a Generate release notes step')

if not release_notes:
    fail('release workflow: extracted release notes are empty')

for marker in (
    'macOS desktop notifications',
    'Where is use_default?',
    'protection-service-unavailable',
    'normal network access is not affected',
    'Settings → About',
    '14,464 entries',
    '64,144 identifiers',
    '572 project-written entries',
    'antivirus/endpoint-security',
    'monitoring/logging/vulnerability',
    'network/security-testing',
    'catalog coverage report',
    'display-only application metadata fallback',
    'never automatically allow, block, or trust',
    'docs/threat-feed-research.md',
    'report-only',
    '24 candidate threat feeds',
    '7 class A, 6 class B, and 11 class C',
    'not legal advice',
    '24,000/24,000 packets',
    '3,312,000/3,312,000 bytes',
    'zero kernel drops',
    '49.998 to 4.000 events/s',
    '19.997 to 1.000 scheduler events/s',
    '111.182 to 1.999 events/s',
    '995.700 to 4.222 scheduler events/s',
    '50,340 KiB',
    '57,360 KiB',
    '53,892 KiB',
    '1,879.1 ms to 584.4 ms',
    '801.8 ms to 659.5 ms',
    '412.086 ms to 203.270 ms',
    '665,207 to 1,076,768 lookups/s',
    '1,238,620 to 2,171,404 lookups/s',
    'Linux host, Linux network-namespace, schedstat, or Xvfb evidence',
    'not Windows or macOS runtime measurements',
    'no Windows or macOS runtime validation',
    'NetMoninstall.exe',
    'macos-universal.dmg',
    'linux-universal.zip',
    'freebsd-x86_64.zip',
    'SHA256SUMS.txt',
    'unsigned',
):
    require_contains(release_notes, marker, 'embedded release notes')

# The user-facing documentation must carry the same honest scope rather than
# leaving the detailed notes only in generated GitHub text.
for text, label in ((readme, 'README.md'), (changelog, 'CHANGELOG.md')):
    for marker in (
        'protection-service-unavailable',
        'docs/threat-feed-research.md',
        '24,000/24,000',
        '19.997 to 1.000',
        '111.182 to 1.999',
        '995.700 to 4.222',
        '57,360 KiB',
        '1,879.1 ms to 584.4 ms',
        'not legal advice',
    ):
        require_contains(text, marker, label)

# Catalog release identity: exact final post-CB01l artifact measurements and
# checksum/version consistency. The deeper source/SQLite multiset and collision
# proof remains check-catalog-final.sh; this is the release-manifest oracle.
expected_catalogs = {
    Path('crates/snm-app/assets/catalog.sqlite'): {
        'entries': 14464,
        'identifiers': 64144,
        'size': 13955072,
        'embedded': '09477fb0c00cbd0f000c85bc1bd3304c816cf137e1153a762faf870bf0dbd57c',
        'file': '6aca5697317b5a10967d86bfe585d44181232ad04c703c7a3c6aa331c29aa4cf',
    },
    Path('crates/snm-app/assets/catalog-ccbysa.sqlite'): {
        'entries': 36,
        'identifiers': 36,
        'size': 65536,
        'embedded': '2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304',
        'file': '0d4f8cbc82808dd677c35fa01460a5be418cae1f3cc647b7ee65667469499554',
    },
}
for catalog_path, expected in expected_catalogs.items():
    if not catalog_path.is_file():
        fail(f'{catalog_path}: missing')
        continue
    actual_size = catalog_path.stat().st_size
    actual_file = hashlib.sha256(catalog_path.read_bytes()).hexdigest()
    if actual_size != expected['size']:
        fail(f'{catalog_path}: size {actual_size}, expected {expected["size"]}')
    if actual_file != expected['file']:
        fail(f'{catalog_path}: file SHA-256 {actual_file}, expected {expected["file"]}')
    try:
        conn = sqlite3.connect(f'file:{catalog_path}?mode=ro', uri=True)
        meta = dict(conn.execute('SELECT key,value FROM meta'))
        entries = conn.execute('SELECT COUNT(*) FROM entry').fetchone()[0]
        identifiers = conn.execute('SELECT COUNT(*) FROM identifier').fetchone()[0]
        conn.close()
    except Exception as exc:
        fail(f'{catalog_path}: SQLite inspection failed: {exc}')
        continue
    if entries != expected['entries']:
        fail(f'{catalog_path}: {entries} entries, expected {expected["entries"]}')
    if identifiers != expected['identifiers']:
        fail(f'{catalog_path}: {identifiers} identifiers, expected {expected["identifiers"]}')
    if meta.get('schema_version') != '2':
        fail(f'{catalog_path}: schema_version {meta.get("schema_version")!r}, expected 2')
    if meta.get('catalog_version') != '2026-12-19':
        fail(f'{catalog_path}: catalog_version {meta.get("catalog_version")!r}, expected 2026-12-19')
    if meta.get('sha256') != expected['embedded']:
        fail(f'{catalog_path}: embedded content SHA-256 {meta.get("sha256")}, expected {expected["embedded"]}')

catalog_report = Path('docs/catalog-final-report.md').read_text(encoding='utf-8') if Path('docs/catalog-final-report.md').is_file() else ''
for marker in (
    '14,464',
    '64,144',
    '13,955,072 bytes',
    '09477fb0c00cbd0f000c85bc1bd3304c816cf137e1153a762faf870bf0dbd57c',
    '6aca5697317b5a10967d86bfe585d44181232ad04c703c7a3c6aa331c29aa4cf',
    '126,976 bytes',
):
    require_contains(catalog_report, marker, 'docs/catalog-final-report.md')

# TI-R is evidence-only: the report exists and the release notes must not turn
# it into a feed adoption claim.
research_path = Path('docs/threat-feed-research.md')
if not research_path.is_file():
    fail('docs/threat-feed-research.md is missing')
    research = ''
else:
    research = research_path.read_text(encoding='utf-8')
    require_contains(research, 'This document is a report only', 'docs/threat-feed-research.md')
    require_contains(research, 'not legal advice', 'docs/threat-feed-research.md')
    require_contains(research, 'does not add any feed', 'docs/threat-feed-research.md')
    summary = research.split('## Summary table', 1)[-1].split('## Per-candidate evidence', 1)[0]
    rows = []
    for line in summary.splitlines():
        if not line.startswith('|') or line.startswith('|---') or 'Candidate' in line:
            continue
        cells = [cell.strip() for cell in line.strip().strip('|').split('|')]
        if len(cells) >= 2:
            rows.append(cells)
    if len(rows) != 24:
        fail(f'docs/threat-feed-research.md: summary has {len(rows)} candidates, expected 24')
    counts = {cls: sum(1 for row in rows if row[1] == cls) for cls in 'ABC'}
    if counts != {'A': 7, 'B': 6, 'C': 11}:
        fail(f'docs/threat-feed-research.md: class counts {counts}, expected A=7/B=6/C=11')

for forbidden in (
    'runtime-validated on macOS',
    'runtime validated on macOS',
    'runtime-validated on Windows',
    'runtime validated on Windows',
):
    if forbidden.lower() in release_notes.lower():
        fail(f'embedded release notes contain overbroad runtime validation claim: {forbidden}')

if errors:
    print('release-readiness: FAIL')
    for error in errors:
        print('-', error)
    sys.exit(1)

print('release-readiness: PASS')
print(f'version alignment: {EXPECTED_VERSION} across {len(first_party)} first-party crates, Cargo.lock, macOS plist, NSIS default, README, and workflow dispatch default')
print('workflow shape: YAML parses; sha256 checkouts use fetch-depth 0; all expected build/package/publish jobs and catalog/license asset staging markers are present')
print('release notes: required macOS-notification, catalog, security/network batch, threat-report, firewall-UX, PF02-PF07 measurement, asset, and platform-caveat evidence markers are present')
print('catalog identity: final post-CB01l SQLite sizes/counts/versions/embedded and file SHA-256 values match the documented release artifact')
print('threat-feed research: report-only document present with 24 candidates classified A=7/B=6/C=11; no feed adoption claimed')
print(f'release tag expected later: {EXPECTED_TAG}; this check performs no tag, push, publication, or network mutation')
PY
