#!/usr/bin/env bash
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

fail() {
    echo "HF101 hotfix check FAIL: $*" >&2
    exit 1
}

require_grep() {
    local needle=$1
    local file=$2
    grep -Fq "$needle" "$file" || fail "missing '$needle' in $file"
}

for asset in \
    crates/snm-app/assets/catalog.sqlite \
    crates/snm-app/assets/catalog-ccbysa.sqlite; do
    [ -s "$asset" ] || fail "missing nonempty $asset"
done
for license_text in crates/snm-app/assets/catalog-licenses/*; do
    [ -s "$license_text" ] || fail "empty catalog license text $license_text"
done

require_grep 'Contents/Resources/catalog' .github/workflows/release.yml
require_grep 'catalog/catalog.sqlite' .github/workflows/release.yml
require_grep 'catalog/catalog-ccbysa.sqlite' .github/workflows/release.yml
require_grep 'catalog-licenses' .github/workflows/release.yml
require_grep 'assets/catalog.sqlite' .github/workflows/release.yml
require_grep 'assets/catalog-ccbysa.sqlite' .github/workflows/release.yml
require_grep 'catalog-licenses' packaging/linux/install.sh
require_grep 'share/spacenetmon/catalog/catalog.sqlite' packaging/linux/install.sh
require_grep 'share/spacenetmon/catalog/catalog-ccbysa.sqlite' packaging/linux/install.sh
require_grep 'catalog-licenses' packaging/freebsd/install.sh
require_grep 'share/spacenetmon/catalog/catalog.sqlite' packaging/freebsd/install.sh
require_grep 'share/spacenetmon/catalog/catalog-ccbysa.sqlite' packaging/freebsd/install.sh
require_grep 'File /r "${PAYLOAD_DIR}\*.*"' packaging/windows/spacenetmon-installer.nsi
require_grep '../Resources/catalog' crates/snm-app/src/catalog.rs
require_grep '../share/spacenetmon/catalog' crates/snm-app/src/catalog.rs

command -v strace >/dev/null 2>&1 || fail 'strace is required to prove executable-relative catalog lookup'
[ -x target/release/spacenetmon ] || fail 'target/release/spacenetmon missing; run the release build first'

stage=$(mktemp -d /tmp/snm-hf101-layout.XXXXXX)
cleanup() {
    rm -rf "$stage"
}
trap cleanup EXIT

prefix="$stage/prefix"
data_dir="$stage/data"
work_dir="$stage/work"
mkdir -p \
    "$prefix/bin" \
    "$prefix/share/spacenetmon/catalog" \
    "$data_dir" \
    "$work_dir"
cp target/release/spacenetmon "$prefix/bin/spacenetmon"
chmod 0755 "$prefix/bin/spacenetmon"
cp crates/snm-app/assets/catalog.sqlite "$prefix/share/spacenetmon/catalog/catalog.sqlite"
cp crates/snm-app/assets/catalog-ccbysa.sqlite "$prefix/share/spacenetmon/catalog/catalog-ccbysa.sqlite"
test -s "$prefix/share/spacenetmon/catalog/catalog.sqlite"
test -s "$prefix/share/spacenetmon/catalog/catalog-ccbysa.sqlite"

trace="$stage/catalog.strace"
report="$stage/icon-report.log"
(
    cd "$work_dir"
    env SPACENETMON_DATA_DIR="$data_dir" \
        timeout 75 strace -f -o "$trace" -e trace=file \
        "$prefix/bin/spacenetmon" --icon-report >"$report" 2>&1
) || {
    cat "$report" >&2 || true
    fail 'staged Linux --icon-report run failed'
}

grep -F 'Icon runtime inputs:' "$report" >/dev/null || {
    cat "$report" >&2
    fail 'staged Linux --icon-report did not complete'
}
grep -F 'bin/../share/spacenetmon/catalog/catalog.sqlite' "$trace" >/dev/null \
    || fail 'staged executable did not resolve catalog.sqlite through ../share/spacenetmon/catalog'
grep -F 'bin/../share/spacenetmon/catalog/catalog-ccbysa.sqlite' "$trace" >/dev/null \
    || fail 'staged executable did not resolve catalog-ccbysa.sqlite through ../share/spacenetmon/catalog'

printf '%s\n' 'HF101 packaging/source checks: PASS'
printf '%s\n' 'HF101 staged Linux executable-relative catalog lookup: PASS'
