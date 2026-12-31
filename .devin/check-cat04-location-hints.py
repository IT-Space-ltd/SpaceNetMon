#!/usr/bin/env python3
"""Read-only CAT04 install-location coverage and source-shape gate."""

import csv
import posixpath
import re
import sqlite3
import sys
import unicodedata
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGETS = ROOT / "docs/cat04-target-snapshot.tsv"
SKIPPED = ROOT / "docs/cat04-skipped.tsv"
HINTS = ROOT / "catalog-sources/core-location-hints.tsv"
ENTRIES = ROOT / "catalog-sources/core-entries.tsv"
REPORT = ROOT / "docs/catalog-cat04-location-hints-report.md"
CATALOG = ROOT / "crates/snm-app/assets/catalog.sqlite"
FROZEN_DIR = ROOT / ".devin/task-inputs/catalog/cat04"
PRE_CAT04 = FROZEN_DIR / "pre-cat04-location-hints.expected.tsv"

TARGET_HEADER = [
    "target_index", "batch", "entry_name", "category", "platform",
    "install_folder", "evidence_package", "evidence_path",
]
SKIP_HEADER = ["entry_name", "category", "platform", "skip_code", "reason"]
HINT_HEADER = ["entry_name", "os", "install_folder", "source_type", "source_ref"]

EXPECTED_TARGET_ROWS = 254
EXPECTED_TOTAL_ROWS = 303
EXPECTED_PRE_ROWS = 49
EXPECTED_TOTAL_UNIQUE_ENTRIES = 278
EXPECTED_NEWLY_HINTED_UNIQUE = 252
EXPECTED_PACKAGE_ROWS = 250
EXPECTED_VENDOR_ROWS = 4
EXPECTED_PRIORITY_ROWS = 90
EXPECTED_SECURITY_ROWS = 10
EXPECTED_REMOTE_ACCESS_ROWS = 21
EXPECTED_BATCH_SIZES = {"1": 43, "2": 43, "3": 42, "4": 42, "5": 42, "6": 42}
EXPECTED_SKIP_COUNTS = {
    "ambiguous-package-name": 6,
    "platform-and-package-mismatch": 5,
    "no-reviewed-package-file-list": 14,
}
EXPECTED_CATEGORY_COUNTS = {
    "audio-video": 2,
    "backup": 3,
    "bluetooth": 1,
    "cloud-sync": 1,
    "containers": 3,
    "desktop": 17,
    "desktop-integration": 30,
    "development": 19,
    "email": 4,
    "file-sharing": 17,
    "file-transfer": 5,
    "firmware-update": 1,
    "gaming": 1,
    "ipc": 1,
    "logging": 4,
    "network-discovery": 1,
    "network-tools": 35,
    "networking": 25,
    "operating-system": 2,
    "password-manager": 1,
    "power-management": 1,
    "printing": 2,
    "productivity": 2,
    "remote-access": 21,
    "scheduling": 1,
    "security": 10,
    "server": 5,
    "session-management": 11,
    "software-management": 4,
    "storage": 1,
    "streaming-media": 1,
    "system-management": 11,
    "time-synchronization": 2,
    "update": 1,
    "user-management": 1,
    "virtualization": 3,
    "vpn": 2,
    "web-browser": 2,
}

PRIORITY_CATEGORIES = {
    "update", "cloud-sync", "remote-access", "vpn", "password-manager", "backup",
    "web-browser", "email", "communication", "file-sharing", "streaming-media",
    "gaming", "productivity", "development", "file-transfer", "security",
}
SKIP_CODES = set(EXPECTED_SKIP_COUNTS)
ARCH_ALL_PACKAGES = {
    "ansible-core", "calibre", "deluge-gtk", "gradle", "maven", "npm",
    "unattended-upgrades", "yt-dlp", "python3-pip", "lutris",
}
VENDOR_ROWS = {
    "wazuh-agent": (
        "/var/ossec",
        "https://documentation.wazuh.com/current/user-manual/reference/unattended-installation.html",
    ),
    "ossec-hids": (
        "/var/ossec",
        "https://www.ossec.net/docs/docs/manual/installation/install-source.html",
    ),
    "zeek": (
        "/opt/zeek",
        "https://docs.zeek.org/en/current/install.html",
    ),
    "osquery": (
        "/opt/osquery",
        "https://osquery.readthedocs.io/en/stable/installation/install-linux/",
    ),
}


def fail(failures, message):
    failures.append(message)


def read_tsv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.reader(handle, delimiter="\t"))
    return rows[0] if rows else [], rows[1:]


def valid_https_ref(value):
    return (
        len(value) <= 500
        and value.lower().startswith("https://")
        and bool(value[8:].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0])
        and not any(ch.isspace() or ord(ch) < 32 for ch in value)
    )


def valid_posix_folder(value):
    if not 3 <= len(value) <= 260 or not value.startswith(("/", "~/")):
        return False
    if value.endswith("/") or "\\" in value or "//" in value:
        return False
    if any(unicodedata.category(ch).startswith("C") for ch in value):
        return False
    return not any(part in {".", ".."} for part in value.split("/"))


def main():
    failures = []
    required = [TARGETS, SKIPPED, HINTS, ENTRIES, REPORT, CATALOG, PRE_CAT04]
    required += [FROZEN_DIR / f"batch{index}.expected.tsv" for index in range(1, 7)]
    for path in required:
        if not path.is_file():
            fail(failures, f"missing required CAT04 artifact {path.relative_to(ROOT)}")
    if failures:
        for message in failures:
            print(f"FAIL: {message}", file=sys.stderr)
        return 1

    target_header, target_rows = read_tsv(TARGETS)
    skip_header, skip_rows = read_tsv(SKIPPED)
    hint_header, hint_rows = read_tsv(HINTS)
    entry_header, entry_rows = read_tsv(ENTRIES)
    pre_header, pre_rows = read_tsv(PRE_CAT04)
    if target_header != TARGET_HEADER:
        fail(failures, f"target snapshot header is {target_header!r}")
    if skip_header != SKIP_HEADER:
        fail(failures, f"skip-list header is {skip_header!r}")
    if hint_header != HINT_HEADER or pre_header != HINT_HEADER:
        fail(failures, "location-hint or pre-CAT04 header is not the exact five-column header")

    entries = {}
    try:
        indexes = {name: entry_header.index(name) for name in ("kind", "platform", "name", "category")}
        for row in entry_rows:
            if len(row) == len(entry_header):
                entries[row[indexes["name"]].lower()] = (
                    row[indexes["kind"]],
                    row[indexes["platform"]],
                    row[indexes["category"]],
                )
    except ValueError as error:
        fail(failures, f"core-entries.tsv missing required column: {error}")

    if len(target_rows) != EXPECTED_TARGET_ROWS:
        fail(failures, f"target snapshot has {len(target_rows)} rows, expected {EXPECTED_TARGET_ROWS}")
    target_names = [row[2] for row in target_rows if len(row) == 8]
    target_set = set(target_names)
    if len(target_names) != len(target_set):
        fail(failures, "target snapshot contains duplicate entry names")
    if target_names != sorted(target_names):
        fail(failures, "target snapshot is not sorted by entry name")

    cumulative = {}
    position = 1
    for batch, size in EXPECTED_BATCH_SIZES.items():
        for _ in range(size):
            cumulative[position] = batch
            position += 1
    for position, row in enumerate(target_rows, 1):
        if len(row) != 8:
            fail(failures, f"target snapshot malformed row width {len(row)}: {row!r}")
            continue
        index, batch, name, category, platform, folder, package, evidence_path = row
        if index != str(position):
            fail(failures, f"target snapshot row {position} has index {index}")
        if batch != cumulative.get(position):
            fail(failures, f"target {name} has inconsistent batch {batch}")
        entry_shape = entries.get(name)
        if entry_shape is None:
            fail(failures, f"target {name} is not an entry in core-entries.tsv")
        else:
            kind, entry_platform, entry_category = entry_shape
            if kind != "process" or platform != entry_platform or category != entry_category:
                fail(failures, f"target {name} metadata does not match core-entries.tsv")
            if entry_platform not in {"linux", "any"}:
                fail(failures, f"target {name} platform {entry_platform} does not support a Linux row")
        if not valid_posix_folder(folder):
            fail(failures, f"target {name} has malformed Linux install folder {folder!r}")
        if name in VENDOR_ROWS:
            if package or evidence_path:
                fail(failures, f"vendor-documented target {name} unexpectedly carries package evidence fields")
            if folder != VENDOR_ROWS[name][0]:
                fail(failures, f"vendor-documented target {name} folder does not match the documented prefix")
        else:
            if not package or not evidence_path:
                fail(failures, f"package-evidence target {name} lacks package/path evidence")
            elif posixpath.dirname(evidence_path) != folder:
                fail(failures, f"target {name} install folder is not the exact dirname of {evidence_path}")

    batch_counts = Counter(row[1] for row in target_rows if len(row) == 8)
    if batch_counts != Counter(EXPECTED_BATCH_SIZES):
        fail(failures, f"batch sizes are {dict(sorted(batch_counts.items()))}, expected {EXPECTED_BATCH_SIZES}")
    category_counts = Counter(row[3] for row in target_rows if len(row) == 8)
    if category_counts != Counter(EXPECTED_CATEGORY_COUNTS):
        fail(failures, "target category distribution does not match the documented exact distribution")
    priority_rows = sum(1 for row in target_rows if len(row) == 8 and row[3] in PRIORITY_CATEGORIES)
    security_rows = sum(1 for row in target_rows if len(row) == 8 and row[3] == "security")
    remote_rows = sum(1 for row in target_rows if len(row) == 8 and row[3] == "remote-access")
    package_rows = sum(1 for row in target_rows if len(row) == 8 and row[6])
    vendor_rows = sum(1 for row in target_rows if len(row) == 8 and not row[6])
    if priority_rows != EXPECTED_PRIORITY_ROWS:
        fail(failures, f"priority target rows total {priority_rows}, expected {EXPECTED_PRIORITY_ROWS}")
    if security_rows != EXPECTED_SECURITY_ROWS or remote_rows != EXPECTED_REMOTE_ACCESS_ROWS:
        fail(failures, f"security/remote-access target rows are {security_rows}/{remote_rows}")
    if package_rows != EXPECTED_PACKAGE_ROWS or vendor_rows != EXPECTED_VENDOR_ROWS:
        fail(failures, f"package/vendor evidence rows are {package_rows}/{vendor_rows}")

    if len(hint_rows) != EXPECTED_TOTAL_ROWS:
        fail(failures, f"core-location-hints.tsv has {len(hint_rows)} rows, expected {EXPECTED_TOTAL_ROWS}")
    hint_tuples = [tuple(row) for row in hint_rows if len(row) == 5]
    if hint_tuples != sorted(hint_tuples):
        fail(failures, "core-location-hints.tsv rows are not sorted deterministically")
    if len(hint_tuples) != len(set(hint_tuples)):
        fail(failures, "core-location-hints.tsv contains duplicate full rows")
    per_entry = Counter()
    seen_location_keys = set()
    target_hint_by_name = {}
    for line_number, row in enumerate(hint_rows, 2):
        if len(row) != 5:
            fail(failures, f"core-location-hints.tsv line {line_number}: {len(row)} columns")
            continue
        entry, os_name, folder, source_type, source_ref = row
        per_entry[entry] += 1
        if per_entry[entry] > 16:
            fail(failures, f"entry {entry} exceeds the 16-hint-per-entry bound")
        key = (entry, os_name, folder)
        if key in seen_location_keys:
            fail(failures, f"duplicate location hint key {key}")
        seen_location_keys.add(key)
        if entry not in entries or entries[entry][0] != "process":
            fail(failures, f"line {line_number}: location hint references non-process entry {entry}")
        if os_name not in {"linux", "macos", "windows", "freebsd"}:
            fail(failures, f"line {line_number}: invalid os {os_name}")
        if source_type != "official-doc":
            fail(failures, f"line {line_number}: CAT04 rows must use official-doc, got {source_type}")
        if not valid_https_ref(source_ref):
            fail(failures, f"line {line_number}: malformed official HTTPS source_ref")
        if entry in target_set and os_name == "linux":
            if entry in target_hint_by_name:
                fail(failures, f"target {entry} has more than one CAT04 Linux row")
            target_hint_by_name[entry] = row

    pre_text_rows = ["\t".join(row) for row in pre_rows if len(row) == 5]
    current_text_rows = {"\t".join(row) for row in hint_rows if len(row) == 5}
    if len(pre_rows) != EXPECTED_PRE_ROWS or len(set(pre_text_rows)) != EXPECTED_PRE_ROWS:
        fail(failures, f"pre-CAT04 baseline has {len(pre_rows)} rows, expected exactly {EXPECTED_PRE_ROWS} unique rows")
    missing_pre = [row for row in pre_text_rows if row not in current_text_rows]
    if missing_pre:
        fail(failures, f"current location hints do not preserve the exact pre-CAT04 rows: {missing_pre[:3]!r}")

    target_by_name = {row[2]: row for row in target_rows if len(row) == 8}
    for name, target in sorted(target_by_name.items()):
        hint = target_hint_by_name.get(name)
        if hint is None:
            fail(failures, f"target {name} has no Linux row in core-location-hints.tsv")
            continue
        if hint[2] != target[5]:
            fail(failures, f"target {name} hint folder {hint[2]!r} does not match snapshot {target[5]!r}")
        if name in VENDOR_ROWS:
            expected_ref = VENDOR_ROWS[name][1]
        else:
            package = target[6]
            arch = "all" if package in ARCH_ALL_PACKAGES else "amd64"
            expected_ref = f"https://packages.debian.org/trixie/{arch}/{package}/filelist"
        if hint[4] != expected_ref:
            fail(failures, f"target {name} source_ref is {hint[4]!r}, expected {expected_ref!r}")

    batch_rows = []
    for batch in range(1, 7):
        header, rows = read_tsv(FROZEN_DIR / f"batch{batch}.expected.tsv")
        if header != HINT_HEADER:
            fail(failures, f"batch{batch}.expected.tsv header is not the exact location-hint header")
        if len(rows) != EXPECTED_BATCH_SIZES[str(batch)]:
            fail(failures, f"batch{batch}.expected.tsv has {len(rows)} rows")
        for row in rows:
            batch_rows.append((str(batch), row))
            if tuple(row) not in hint_tuples:
                fail(failures, f"batch{batch} row is missing from core-location-hints.tsv: {row!r}")
    if len(batch_rows) != EXPECTED_TARGET_ROWS:
        fail(failures, f"frozen batch manifests total {len(batch_rows)} rows")
    expected_current_rows = set(pre_text_rows)
    expected_current_rows.update("\t".join(row) for _, row in batch_rows if len(row) == 5)
    if len(expected_current_rows) != EXPECTED_TOTAL_ROWS or set(current_text_rows) != expected_current_rows:
        fail(failures, "current location hints are not exactly the pre-CAT04 rows plus the frozen CAT04 batch rows")
    for row in target_rows:
        if len(row) != 8:
            continue
        hint = target_hint_by_name.get(row[2])
        if hint and (row[1], hint) not in batch_rows:
            fail(failures, f"target {row[2]} is not present in frozen batch {row[1]} with the exact current row")

    pre_entries = {row[0] for row in pre_rows if len(row) == 5}
    unique_entries = {row[0] for row in hint_rows if len(row) == 5}
    if len(unique_entries) != EXPECTED_TOTAL_UNIQUE_ENTRIES:
        fail(failures, f"distinct hinted entries total {len(unique_entries)}, expected {EXPECTED_TOTAL_UNIQUE_ENTRIES}")
    newly_hinted = target_set - pre_entries
    if len(newly_hinted) != EXPECTED_NEWLY_HINTED_UNIQUE:
        fail(failures, f"newly hinted distinct entries total {len(newly_hinted)}, expected {EXPECTED_NEWLY_HINTED_UNIQUE}")
    if sorted(target_set & pre_entries) != ["firefox", "git-scm"]:
        fail(failures, "target/pre-existing overlap is not exactly firefox and git-scm")

    skip_names = []
    for row in skip_rows:
        if len(row) != 5:
            fail(failures, f"skip-list malformed row width {len(row)}: {row!r}")
            continue
        name, category, platform, code, reason = row
        skip_names.append(name)
        entry_shape = entries.get(name)
        if entry_shape is None:
            fail(failures, f"skip-list names missing catalog entry {name}")
        elif (entry_shape[1], entry_shape[2]) != (platform, category):
            fail(failures, f"skip {name} metadata does not match core-entries.tsv")
        if name in target_set:
            fail(failures, f"skip-list also names enriched target {name}")
        if code not in SKIP_CODES:
            fail(failures, f"skip {name} uses unknown code {code}")
        if len(reason.strip()) < 40:
            fail(failures, f"skip {name} does not record a precise reason")
    if len(skip_names) != len(set(skip_names)):
        fail(failures, "skip-list contains duplicate entry names")
    if skip_names != sorted(skip_names):
        fail(failures, "skip-list is not sorted by entry name")
    skip_counts = Counter(row[3] for row in skip_rows if len(row) == 5)
    if skip_counts != Counter(EXPECTED_SKIP_COUNTS):
        fail(failures, f"skip-code distribution {dict(sorted(skip_counts.items()))} does not match the documented exact distribution")

    try:
        connection = sqlite3.connect(f"file:{CATALOG}?mode=ro", uri=True)
        try:
            sqlite_count = connection.execute("SELECT COUNT(*) FROM entry_location_hints").fetchone()[0]
        finally:
            connection.close()
    except sqlite3.Error as error:
        sqlite_count = None
        fail(failures, f"cannot inspect generated catalog location hints: {error}")
    if sqlite_count != EXPECTED_TOTAL_ROWS:
        fail(failures, f"generated catalog has {sqlite_count} location hints, expected {EXPECTED_TOTAL_ROWS}")

    report_text = REPORT.read_text(encoding="utf-8")
    normalized_report = re.sub(r"\s+", " ", report_text)
    for required_text in (
        "exactly 254 distinct target entries",
        "total rows in `core-location-hints.tsv` after CAT04 | 303",
        "distinct entries with at least one hint after CAT04 | 278",
        "rows using Debian package-file-list evidence | 250",
        "rows using vendor install-documentation evidence | 4",
        "Exactly 90 target rows",
        "10 `security` rows and 21 `remote-access` rows",
        "not a firewall input, Scorecard input, automatic-decision input",
        "All 254 new rows are Linux rows",
        "14,258,176-14,290,944 bytes",
        "semantic row multisets were snapshot/rebuilt/compared unchanged",
        "within the CAT00 baseline plus 10%",
    ):
        if required_text not in normalized_report:
            fail(failures, f"CAT04 report lacks required evidence text {required_text!r}")
    for row in target_hint_by_name.values():
        if row[4] not in report_text:
            fail(failures, f"CAT04 report does not list data evidence source {row[4]!r}")

    if failures:
        for message in failures:
            print(f"FAIL: {message}", file=sys.stderr)
        return 1
    print(
        "CAT04 install-location coverage passed: 254 targets, "
        f"{len(target_hint_by_name)} new Linux rows, {len(skip_names)} skipped, "
        f"{len(unique_entries)} distinct hinted entries"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
