#!/usr/bin/env bash
# Read-only post-publication RL102 evidence helper. It downloads the published
# release assets into a temporary directory, verifies every non-checksum asset
# against SHA256SUMS.txt, inspects zip-contained catalog/license payload entries,
# and prints exact release/asset evidence, optionally writing that evidence to the
# caller-selected output file. It never mutates tags, releases, workflow jobs,
# or local git state.
set -euo pipefail

TAG=${1:-v1.0.2}
OUT=${2:-}
REPO=${SNM_RELEASE_REPO:-IT-Space-ltd/SpaceNetMon}
if ! printf '%s' "$TAG" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$'; then
    echo "usage: $0 [vMAJOR.MINOR.PATCH] [evidence-output.md]" >&2
    exit 64
fi
VERSION=${TAG#v}
export SNM_RELEASE_TAG="$TAG" SNM_RELEASE_VERSION="$VERSION" SNM_RELEASE_REPO="$REPO" SNM_RELEASE_EVIDENCE_OUT="$OUT"

python3 - <<'PY'
import hashlib
import json
import os
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

tag = os.environ['SNM_RELEASE_TAG']
version = os.environ['SNM_RELEASE_VERSION']
repo = os.environ['SNM_RELEASE_REPO']
out_path = os.environ.get('SNM_RELEASE_EVIDENCE_OUT', '')
expected = {
    'NetMoninstall.exe',
    'SHA256SUMS.txt',
    f'spacenetmon-{version}-freebsd-x86_64.zip',
    f'spacenetmon-{version}-linux-universal.zip',
    f'spacenetmon-{version}-macos-universal.dmg',
}
headers = {'User-Agent': 'spacenetmon-release-verifier'}

def re_fullmatch_hex(value):
    return len(value) == 64 and all(ch in '0123456789abcdefABCDEF' for ch in value)

def request_json(url):
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as response:
        return json.load(response)

def download(url, dest):
    req = urllib.request.Request(url, headers=headers)
    digest = hashlib.sha256()
    size = 0
    with urllib.request.urlopen(req, timeout=60) as response, dest.open('wb') as handle:
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            handle.write(chunk)
            digest.update(chunk)
            size += len(chunk)
    return size, digest.hexdigest()

errors = []
try:
    release = request_json(f'https://api.github.com/repos/{repo}/releases/tags/{tag}')
except urllib.error.HTTPError as exc:
    print(f'published-release-verify: FAIL: release API returned HTTP {exc.code} for {repo} tag {tag}')
    sys.exit(1)
except Exception as exc:
    print(f'published-release-verify: FAIL: release API query failed: {exc}')
    sys.exit(1)

assets = {asset.get('name'): asset for asset in release.get('assets', [])}
missing = sorted(expected - set(assets))
extra = sorted(set(assets) - expected)
if missing:
    errors.append('missing expected assets: ' + ', '.join(missing))
if extra:
    errors.append('unexpected assets present: ' + ', '.join(extra))

lines = []
lines.append(f'# Published release verification: {tag}')
lines.append('')
lines.append(f'- repository: `{repo}`')
lines.append(f'- release url: {release.get("html_url")}')
lines.append(f'- release id: {release.get("id")}')
lines.append(f'- published at: {release.get("published_at")}')
lines.append(f'- tag commit target: {release.get("target_commitish")}')
lines.append('')
lines.append('| Asset | Bytes | SHA-256 | Checksum validation |')
lines.append('|---|---:|---|---|')

if not errors:
    with tempfile.TemporaryDirectory(prefix='snm-release-verify-') as tmp:
        tmpdir = Path(tmp)
        local_hashes = {}
        sizes = {}
        for name in sorted(expected):
            size, digest = download(assets[name]['browser_download_url'], tmpdir / name)
            local_hashes[name] = digest
            sizes[name] = size
            remote_size = assets[name].get('size')
            if remote_size != size:
                errors.append(f'{name}: API size {remote_size} differs from downloaded size {size}')

        sums_text = (tmpdir / 'SHA256SUMS.txt').read_text(encoding='utf-8') if (tmpdir / 'SHA256SUMS.txt').is_file() else ''
        sums = {}
        for line in sums_text.splitlines():
            parts = line.strip().split()
            if len(parts) == 2 and re_fullmatch_hex(parts[0]):
                sums[parts[1].lstrip('*')] = parts[0].lower()
            elif line.strip():
                errors.append(f'SHA256SUMS.txt has malformed line: {line!r}')
        for name in sorted(expected - {'SHA256SUMS.txt'}):
            expected_hash = sums.get(name)
            actual_hash = local_hashes[name]
            if expected_hash is None:
                errors.append(f'{name}: missing from SHA256SUMS.txt')
                verdict = 'missing checksum row'
            elif expected_hash != actual_hash:
                errors.append(f'{name}: SHA256SUMS {expected_hash} differs from download {actual_hash}')
                verdict = 'MISMATCH'
            else:
                verdict = 'PASS'
            lines.append(f'| `{name}` | {sizes[name]} | `{actual_hash}` | {verdict} |')
        lines.append(f'| `SHA256SUMS.txt` | {sizes["SHA256SUMS.txt"]} | `{local_hashes["SHA256SUMS.txt"]}` | self asset downloaded; checksum file cannot authenticate itself |')
        for name in sorted(set(sums) - (expected - {'SHA256SUMS.txt'})):
            errors.append(f'SHA256SUMS.txt has unexpected entry {name}')

        lines.append('')
        lines.append('## Packaged catalog/license evidence')
        lines.append('')
        for name in (f'spacenetmon-{version}-linux-universal.zip', f'spacenetmon-{version}-freebsd-x86_64.zip'):
            try:
                with zipfile.ZipFile(tmpdir / name) as archive:
                    names = set(archive.namelist())
                    required_entries = {
                        'catalog/catalog.sqlite',
                        'catalog/catalog-ccbysa.sqlite',
                        'licenses/icons-NOTICES.md',
                        'licenses/oui-NOTICES.md',
                        'licenses/adblock-lists-NOTICES.md',
                    }
                    missing_entries = sorted(required_entries - names)
                    has_catalog_licenses = any(entry.startswith('catalog-licenses/') and not entry.endswith('/') for entry in names)
                    if missing_entries:
                        errors.append(f'{name}: missing zip entries: {", ".join(missing_entries)}')
                    if not has_catalog_licenses:
                        errors.append(f'{name}: no catalog-licenses payload files found')
                    if not missing_entries and has_catalog_licenses:
                        lines.append(f'- `{name}`: PASS — catalog databases, catalog license texts, icon/OUI/adblock notices present in the published zip asset.')
            except Exception as exc:
                errors.append(f'{name}: zip inspection failed: {exc}')
        lines.append('- `NetMoninstall.exe` and the macOS DMG catalog payload presence is established by the workflow packaging-step staging checks; this Linux-side post-release verifier does not claim to mount or disassemble those artifacts.')


lines.append('')
if errors:
    lines.append('## Result')
    lines.append('')
    lines.append('FAIL')
    for error in errors:
        lines.append(f'- {error}')
else:
    lines.append('## Result')
    lines.append('')
    lines.append('PASS — release exists, exact expected asset set is present, every non-checksum asset matches SHA256SUMS.txt, and zip catalog/license payload inspection passed.')

report = '\n'.join(lines) + '\n'
print(report, end='')
if out_path:
    Path(out_path).write_text(report, encoding='utf-8')
if errors:
    sys.exit(1)
PY
