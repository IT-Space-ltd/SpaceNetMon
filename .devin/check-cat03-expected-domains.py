#!/usr/bin/env python3
"""Read-only CAT03 expected-domain coverage and source-shape gate."""

import csv
import re
import sqlite3
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGETS = ROOT / "docs/cat03-target-snapshot.tsv"
SKIPPED = ROOT / "docs/cat03-skipped.tsv"
DOMAINS = ROOT / "catalog-sources/core-expected-domains.tsv"
ENTRIES = ROOT / "catalog-sources/core-entries.tsv"
REPORT = ROOT / "docs/catalog-cat03-expected-domains-report.md"
PRE_CAT03_COMMIT = "6828a7e5be02a66199c05b19fdbf3f6b7d9f7f006a14deaf3be8f8cc36b0d37c"
CATALOG_PATH = "crates/snm-app/assets/catalog.sqlite"

TARGET_HEADER = ["target_index", "batch", "entry_name", "category", "platform", "description"]
SKIP_HEADER = ["target_index", "batch", "entry_name", "category", "skip_code", "reason"]
DOMAIN_HEADER = ["entry_name", "domain_suffix", "purpose", "source_type", "source_ref"]
EXPECTED_DOMAIN_ROWS = 490
EXPECTED_CAT03_ROWS = 255
EXPECTED_ENRICHED = 53
EXPECTED_SKIPPED = 201
EXPECTED_PURPOSE_COUNTS = {
    "api": 85,
    "auth": 52,
    "cdn": 25,
    "crash-report": 1,
    "licence": 6,
    "sync": 21,
    "telemetry": 9,
    "update": 56,
}
EXPECTED_SKIP_COUNTS = {
    "user-configured-endpoint": 70,
    "arbitrary-content-endpoint": 46,
    "local-or-peer-endpoint": 40,
    "dynamic-vendor-endpoints": 22,
    "no-official-domain-list": 15,
    "local-update-helper": 7,
    "retired-service": 1,
}

PURPOSES = {"sync", "update", "licence", "telemetry", "auth", "api", "cdn", "crash-report"}
SKIP_CODES = {
    "user-configured-endpoint",
    "arbitrary-content-endpoint",
    "local-or-peer-endpoint",
    "dynamic-vendor-endpoints",
    "no-official-domain-list",
    "local-update-helper",
    "retired-service",
}
CATEGORIES = {
    "update", "cloud-sync", "remote-access", "vpn", "password-manager", "backup",
    "web-browser", "email", "communication", "file-sharing", "streaming-media",
    "gaming", "productivity", "development", "file-transfer",
}


def fail(failures, message):
    failures.append(message)


def valid_suffix(value):
    if (
        len(value) < 4
        or len(value) >= 254
        or "." not in value
        or value.startswith(".")
        or value.endswith(".")
        or any((not ch.isascii()) or ch.isspace() for ch in value)
        or all(ch.isdigit() or ch == "." for ch in value)
    ):
        return False
    return all(
        label
        and len(label) <= 63
        and not label.startswith("-")
        and not label.endswith("-")
        and all(ch.isascii() and (ch.islower() or ch.isdigit() or ch == "-") for ch in label)
        for label in value.split(".")
    )


def read_tsv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.reader(handle, delimiter="\t"))
    return rows[0] if rows else [], rows[1:]


def original_target_rows(failures):
    try:
        catalog_bytes = subprocess.check_output(
            ["git", "-C", str(ROOT), "show", f"{PRE_CAT03_COMMIT}:{CATALOG_PATH}"],
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.CalledProcessError) as error:
        fail(failures, f"cannot read immutable pre-CAT03 commit catalog for target validation: {error}")
        return None

    categories = sorted(CATEGORIES)
    placeholders = ",".join("?" for _ in categories)
    query = f"""
        SELECT e.name, e.category, e.platform, COALESCE(e.description, '')
        FROM entry e
        WHERE e.kind = 'process'
          AND e.category IN ({placeholders})
          AND NOT EXISTS (
              SELECT 1 FROM entry_expected_domains d WHERE d.entry_id = e.id
          )
        ORDER BY e.name
    """
    try:
        with tempfile.NamedTemporaryFile() as catalog_file:
            catalog_file.write(catalog_bytes)
            catalog_file.flush()
            connection = sqlite3.connect(catalog_file.name)
            try:
                return connection.execute(query, categories).fetchall()
            finally:
                connection.close()
    except (OSError, sqlite3.Error) as error:
        fail(failures, f"cannot query immutable pre-CAT03 commit catalog for target validation: {error}")
        return None


def main():
    failures = []
    for path in (TARGETS, SKIPPED, DOMAINS, ENTRIES, REPORT):
        if not path.is_file():
            fail(failures, f"missing required CAT03 artifact {path.relative_to(ROOT)}")
    if failures:
        for message in failures:
            print(f"FAIL: {message}", file=sys.stderr)
        return 1

    target_header, target_rows = read_tsv(TARGETS)
    skip_header, skip_rows = read_tsv(SKIPPED)
    domain_header, domain_rows = read_tsv(DOMAINS)
    entry_header, entry_rows = read_tsv(ENTRIES)
    if target_header != TARGET_HEADER:
        fail(failures, f"target snapshot header is {target_header!r}")
    if skip_header != SKIP_HEADER:
        fail(failures, f"skip-list header is {skip_header!r}")
    if domain_header != DOMAIN_HEADER:
        fail(failures, f"expected-domain header is {domain_header!r}")

    if len(target_rows) != 254:
        fail(failures, f"target snapshot has {len(target_rows)} rows, expected 254")
    target_names = [row[2] for row in target_rows if len(row) == 6]
    target_set = set(target_names)
    if len(target_names) != len(target_set):
        fail(failures, "target snapshot contains duplicate entry names")
    if target_names != sorted(target_names):
        fail(failures, "target snapshot is not sorted by entry name")
    for row in target_rows:
        if len(row) != 6:
            fail(failures, f"target snapshot malformed row width {len(row)}: {row!r}")
            continue
        _index, _batch, name, category, _platform, description = row
        if category not in CATEGORIES:
            fail(failures, f"target {name} has out-of-scope category {category}")
        if not description.strip():
            fail(failures, f"target {name} has an empty snapshot description")
    for position, row in enumerate(target_rows, 1):
        if len(row) == 6 and row[0] != str(position):
            fail(failures, f"target snapshot row {position} has index {row[0]}")
        if len(row) == 6 and row[1] != str((position - 1) // 50 + 1):
            fail(failures, f"target {row[2]} has inconsistent batch {row[1]}")
    batch_counts = Counter(row[1] for row in target_rows if len(row) == 6)
    expected_batch_counts = {str(i): 50 for i in range(1, 6)} | {"6": 4}
    if batch_counts != expected_batch_counts:
        fail(failures, f"batch sizes are {dict(batch_counts)}, expected {expected_batch_counts}")

    snapshot_keys = [
        (row[2], row[3], row[4], row[5]) for row in target_rows if len(row) == 6
    ]
    original_rows = original_target_rows(failures)
    if original_rows is not None and snapshot_keys != original_rows:
        first_mismatch = next(
            (
                (position, snapshot, original)
                for position, (snapshot, original) in enumerate(zip(snapshot_keys, original_rows), 1)
                if snapshot != original
            ),
            None,
        )
        fail(
            failures,
            "target snapshot does not exactly reproduce the pre-CAT03 SQLite gap query "
            f"({len(snapshot_keys)} snapshot rows, {len(original_rows)} query rows; "
            f"first mismatch {first_mismatch!r})",
        )

    process_entries = {}
    if entry_header:
        try:
            indexes = {name: entry_header.index(name) for name in ("kind", "platform", "name", "category")}
            for row in entry_rows:
                if len(row) == len(entry_header):
                    process_entries[row[indexes["name"]]] = (
                        row[indexes["kind"]],
                        row[indexes["platform"]],
                        row[indexes["category"]],
                    )
        except ValueError as error:
            fail(failures, f"core-entries.tsv missing required column: {error}")
    for row in target_rows:
        if len(row) != 6 or row[2] not in process_entries:
            if len(row) == 6:
                fail(failures, f"target {row[2]} is not an entry in core-entries.tsv")
            continue
        kind, platform, category = process_entries[row[2]]
        if kind != "process" or platform != row[4] or category != row[3]:
            fail(
                failures,
                f"target {row[2]} snapshot metadata does not match core-entries.tsv "
                f"({kind}, {platform}, {category})",
            )

    target_by_name = {row[2]: row for row in target_rows if len(row) == 6}
    skip_names = []
    skip_indexes = []
    for row in skip_rows:
        if len(row) != 6:
            fail(failures, f"skip-list malformed row width {len(row)}: {row!r}")
            continue
        index, batch, name, category, code, reason = row
        skip_names.append(name)
        if name not in target_set:
            fail(failures, f"skip-list names non-target entry {name}")
            continue
        target = target_by_name[name]
        if (index, batch, category) != (target[0], target[1], target[3]):
            fail(failures, f"skip {name} metadata does not match the target snapshot")
        if code not in SKIP_CODES:
            fail(failures, f"skip {name} uses unknown code {code}")
        if len(reason.strip()) < 40:
            fail(failures, f"skip {name} does not record a precise reason")
        try:
            skip_indexes.append(int(index))
        except ValueError:
            fail(failures, f"skip {name} has nonnumeric target index {index!r}")
    if len(skip_names) != len(set(skip_names)):
        fail(failures, "skip-list contains duplicate entry names")
    if skip_indexes != sorted(skip_indexes):
        fail(failures, "skip-list is not sorted by target index")

    if len(domain_rows) != EXPECTED_DOMAIN_ROWS:
        fail(
            failures,
            f"core-expected-domains.tsv has {len(domain_rows)} rows, expected {EXPECTED_DOMAIN_ROWS}",
        )
    row_tuples = [tuple(row) for row in domain_rows if len(row) == 5]
    if row_tuples != sorted(row_tuples):
        fail(failures, "core-expected-domains.tsv rows are not sorted deterministically")

    target_domain_rows = []
    seen_keys = set()
    per_entry = Counter()
    for line_number, row in enumerate(domain_rows, 2):
        if len(row) != 5:
            fail(failures, f"core-expected-domains.tsv line {line_number}: {len(row)} columns")
            continue
        entry, suffix, purpose, source_type, source_ref = row
        key = (entry, suffix)
        if key in seen_keys:
            fail(failures, f"duplicate expected-domain key {key}")
        seen_keys.add(key)
        if entry in target_set:
            target_domain_rows.append(row)
        per_entry[entry] += 1
        if per_entry[entry] > 64:
            fail(failures, f"entry {entry} exceeds the 64-fact-per-entry bound")
        entry_shape = process_entries.get(entry)
        if entry_shape is None or entry_shape[0] != "process":
            fail(failures, f"line {line_number}: expected-domain row references non-process entry {entry}")
        if not valid_suffix(suffix):
            fail(failures, f"line {line_number}: malformed domain suffix {suffix}")
        if "*" in suffix:
            fail(failures, f"line {line_number}: wildcard suffix {suffix} is not representable")
        if purpose not in PURPOSES:
            fail(failures, f"line {line_number}: invalid purpose {purpose}")
        if source_type != "official-doc":
            fail(failures, f"line {line_number}: CAT/source rows must use official-doc, got {source_type}")
        if (
            len(source_ref) > 500
            or not source_ref.lower().startswith("https://")
            or not source_ref[8:].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
            or any(ch.isspace() or ord(ch) < 32 for ch in source_ref)
        ):
            fail(failures, f"line {line_number}: malformed official HTTPS source_ref")
        if entry in target_set and source_ref in {"https://www.apple.com/", "https://www.microsoft.com/"}:
            fail(failures, f"line {line_number}: generic homepage used instead of network evidence")

    purpose_counts = Counter(row[2] for row in target_domain_rows)
    if purpose_counts != Counter(EXPECTED_PURPOSE_COUNTS):
        fail(failures, f"CAT03 purpose distribution {dict(sorted(purpose_counts.items()))} does not match the documented exact distribution")
    skip_counts = Counter(row[4] for row in skip_rows if len(row) == 6)
    if skip_counts != Counter(EXPECTED_SKIP_COUNTS):
        fail(failures, f"CAT03 skip-code distribution {dict(sorted(skip_counts.items()))} does not match the documented exact distribution")

    enriched = sorted({row[0] for row in target_domain_rows})
    skipped = sorted(set(skip_names))
    both = sorted(set(enriched) & set(skipped))
    unresolved = sorted(target_set - set(enriched) - set(skipped))
    extra = sorted((set(enriched) | set(skipped)) - target_set)
    if len(target_domain_rows) != EXPECTED_CAT03_ROWS:
        fail(
            failures,
            f"CAT03 target rows total {len(target_domain_rows)}, expected {EXPECTED_CAT03_ROWS}",
        )
    if len(enriched) != EXPECTED_ENRICHED:
        fail(failures, f"CAT03 enriched target entries total {len(enriched)}, expected {EXPECTED_ENRICHED}")
    if len(skipped) != EXPECTED_SKIPPED:
        fail(failures, f"CAT03 skipped target entries total {len(skipped)}, expected {EXPECTED_SKIPPED}")
    if both:
        fail(failures, "entries are both enriched and skipped: " + ", ".join(both))
    if unresolved:
        fail(failures, "targets neither enriched nor skipped: " + ", ".join(unresolved))
    if extra:
        fail(failures, "coverage artifacts contain non-target entries: " + ", ".join(extra))

    report_text = REPORT.read_text(encoding="utf-8")
    for source_ref in sorted({row[4] for row in target_domain_rows}):
        if source_ref not in report_text:
            fail(failures, f"CAT03 report does not list data evidence source {source_ref!r}")
    report_text_normalized = re.sub(r"\s+", " ", report_text)
    for required in (
        "254", str(EXPECTED_CAT03_ROWS), str(EXPECTED_ENRICHED), str(EXPECTED_SKIPPED),
        "Batches of 50", "wildcard", "parent suffix", "not exhaustive traffic predictions",
        "not a firewall input, Scorecard input, automatic-decision input", "PB-C01/PB-C06",
    ):
        if required not in report_text_normalized:
            fail(failures, f"CAT03 report lacks required evidence text {required!r}")
    if not re.search(r"Batch 1[^\n]*50", report_text) or not re.search(r"Batch 6[^\n]*4", report_text):
        fail(failures, "CAT03 report does not document the exact batch sizes")

    if failures:
        for message in failures:
            print(f"FAIL: {message}", file=sys.stderr)
        return 1
    print(
        "CAT03 expected-domain coverage passed: 254 targets, "
        f"{len(enriched)} enriched with {len(target_domain_rows)} rows, {len(skipped)} skipped"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
