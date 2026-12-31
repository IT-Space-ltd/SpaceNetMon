#!/usr/bin/env python3
"""Read-only CAT10 winget bulk-import, licensing, evidence, and artifact gate."""

import csv
import hashlib
import sqlite3
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FROZEN = ROOT / ".devin/task-inputs/catalog/cat10"
ENTRIES = ROOT / "catalog-sources/bulk-import-entries.tsv"
IDENTIFIERS = ROOT / "catalog-sources/bulk-import-identifiers.tsv"
COVERAGE = ROOT / "catalog-sources/coverage-names.tsv"
EVIDENCE = ROOT / "docs/cat10-winget-evidence.tsv"
SKIPPED = ROOT / "docs/cat10-winget-skipped.tsv"
CATALOG = ROOT / "crates/snm-app/assets/catalog.sqlite"
CCBYSA = ROOT / "crates/snm-app/assets/catalog-ccbysa.sqlite"
LICENSE_IN = ROOT / "catalog-sources/winget-pkgs-LICENSE.txt"
LICENSE_OUT = ROOT / "crates/snm-app/assets/catalog-licenses/winget-pkgs-MIT.txt"
BUILDER = ROOT / "crates/snm-app/src/bin/catalog-builder.rs"
CATALOG_RS = ROOT / "crates/snm-app/src/catalog.rs"
DECISIONS = ROOT / "docs/catalog-decisions.md"
FINAL_REPORT = ROOT / "docs/catalog-final-report.md"
HANDOVER = ROOT / "HANDOVER.md"
VERIFY = ROOT / ".devin/verify-task.sh"

EXPECTED_ENTRIES = 45
EXPECTED_IDENTIFIER_ROWS = 97
EXPECTED_EXE_IDENTIFIERS = 52
EXPECTED_SQLITE_ENTRIES = 15109
EXPECTED_SQLITE_IDENTIFIERS = 65721
EXPECTED_CCBYSA_ENTRIES = 36
EXPECTED_CATEGORY_COUNTS = {
    "network-tools": 14,
    "remote-access": 8,
    "security": 7,
    "dns": 5,
    "file-sharing": 4,
    "email": 3,
    "file-transfer": 2,
    "backup": 1,
    "vpn": 1,
}
EXPECTED_LICENSE_SHA256 = "dea9265341829002e2c23a7372393eb2ed6e26085fb623f38a4ba0af833f30a6"
EXPECTED_COMMIT = "1c8ed5cbb797bba59c375c683637ec2761df1a0d"
ENTRY_HEADER = ["source_id", "source_record", "kind", "platform", "name", "display_name", "publisher", "category", "homepage_url", "source_url", "source_version", "licence", "attribution"]
IDENTIFIER_HEADER = ["source_id", "source_record", "id_type", "value", "protocol", "platform"]
EVIDENCE_HEADER = ["source_record", "id_type", "value", "evidence_type", "source_ref", "evidence_detail"]
SKIP_HEADER = ["source_id", "source_record", "display_name", "reason", "detail"]
COVERAGE_HEADER = ["platform", "app_name", "exe_name_or_bundle_id", "expected_display_name"]
MAX_CATALOG_BYTES = 22 * 1000 * 1000

errors = []

def fail(message):
    errors.append(message)


def read_tsv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.reader(handle, delimiter="\t"))
    return (rows[0] if rows else []), rows[1:]


def display_key(value):
    return "".join(ch for ch in value.strip().lower() if ch.isalnum())


def summary(platform, category):
    return f"Windows {category.replace('-', ' ')} application"


def description(display_name, category, publisher):
    return f"{display_name} is {category} software published by {publisher}."


for required in (ENTRIES, IDENTIFIERS, COVERAGE, EVIDENCE, SKIPPED, LICENSE_IN):
    if not required.is_file():
        fail(f"required CAT10 input {required.relative_to(ROOT)} is missing")

for current, frozen in (
    (ENTRIES, FROZEN / "batch1-entries.expected.tsv"),
    (IDENTIFIERS, FROZEN / "batch1-identifiers.expected.tsv"),
    (EVIDENCE, FROZEN / "batch1-evidence.expected.tsv"),
):
    if not frozen.is_file():
        fail(f"frozen batch input {frozen.relative_to(ROOT)} is missing")
    elif current.is_file() and current.read_bytes() != frozen.read_bytes():
        fail(f"{current.relative_to(ROOT)} differs from immutable frozen {frozen.name}")

entry_header, entries = read_tsv(ENTRIES)
identifier_header, identifiers = read_tsv(IDENTIFIERS)
evidence_header, evidence = read_tsv(EVIDENCE)
skip_header, skipped = read_tsv(SKIPPED)
coverage_header, coverage = read_tsv(COVERAGE)
frozen_coverage_header, frozen_coverage = read_tsv(FROZEN / "batch1-coverage.expected.tsv")

if entry_header != ENTRY_HEADER:
    fail(f"bulk entry header is {entry_header!r}")
if identifier_header != IDENTIFIER_HEADER:
    fail(f"bulk identifier header is {identifier_header!r}")
if evidence_header != EVIDENCE_HEADER:
    fail(f"evidence header is {evidence_header!r}")
if skip_header != SKIP_HEADER:
    fail(f"skip header is {skip_header!r}")
if coverage_header != COVERAGE_HEADER or frozen_coverage_header != COVERAGE_HEADER:
    fail("coverage header mismatch")
if len(entries) != EXPECTED_ENTRIES:
    fail(f"bulk batch row count is {len(entries)}, expected {EXPECTED_ENTRIES}")
if len(identifiers) != EXPECTED_IDENTIFIER_ROWS:
    fail(f"bulk identifier row count is {len(identifiers)}, expected {EXPECTED_IDENTIFIER_ROWS}")
if len(evidence) != EXPECTED_IDENTIFIER_ROWS:
    fail(f"evidence row count is {len(evidence)}, expected {EXPECTED_IDENTIFIER_ROWS}")
if Counter(row[7] for row in entries if len(row) == 13) != Counter(EXPECTED_CATEGORY_COUNTS):
    fail("category distribution differs from the frozen CAT10 batch")
if len(frozen_coverage) != EXPECTED_ENTRIES:
    fail(f"frozen coverage rows={len(frozen_coverage)}, expected {EXPECTED_ENTRIES}")
if coverage[-EXPECTED_ENTRIES:] != frozen_coverage:
    fail("coverage-names.tsv does not end with the exact frozen CAT10 coverage rows")

records = {}
names = set()
displays = set()
for line, row in enumerate(entries, 2):
    if len(row) != 13:
        fail(f"bulk entries line {line}: wrong column count")
        continue
    source_id, record, kind, platform, name, display, publisher, category, homepage, source_url, version, licence, attribution = row
    if (source_id, kind, platform, licence) != ("SRC-WINGET", "process", "windows", "MIT"):
        fail(f"{record}: wrong source/kind/platform/licence")
    if not publisher or not display:
        fail(f"{record}: empty display or publisher")
    if not homepage.startswith("https://"):
        fail(f"{record}: homepage is not HTTPS")
    if EXPECTED_COMMIT not in source_url or version != EXPECTED_COMMIT:
        fail(f"{record}: source URL/version is not pinned to the probed winget commit")
    if "microsoft/winget-pkgs" not in attribution or "MIT" not in attribution:
        fail(f"{record}: attribution does not identify winget-pkgs/MIT provenance")
    if name in names or display_key(display) in displays:
        fail(f"{record}: duplicate bulk machine/display identity")
    names.add(name)
    displays.add(display_key(display))
    records[record] = row

ids_by_record = {record: [] for record in records}
identifier_facts = set()
for line, row in enumerate(identifiers, 2):
    if len(row) != 6:
        fail(f"bulk identifiers line {line}: wrong column count")
        continue
    source_id, record, kind, value, protocol, platform = row
    if record not in records:
        fail(f"identifier for unknown record {record}")
        continue
    if platform != "windows" or source_id != "SRC-WINGET":
        fail(f"{record}: wrong identifier platform/source")
    if kind == "winget_package" and value != record:
        fail(f"{record}: package provenance identifier differs from source record")
    if kind == "exe_name" and (not value.endswith(".exe") or "/" in value or "\\" in value):
        fail(f"{record}: malformed executable identifier {value!r}")
    fact = (record, kind, value)
    if fact in identifier_facts:
        fail(f"{record}: duplicate identifier fact {kind}={value}")
    identifier_facts.add(fact)
    ids_by_record[record].append(row)

exe_count = 0
for record, rows in ids_by_record.items():
    exe_rows = [row for row in rows if row[2] == "exe_name"]
    package_rows = [row for row in rows if row[2] == "winget_package"]
    exe_count += len(exe_rows)
    if not exe_rows:
        fail(f"{record}: no executable runtime identifier")
    if len(package_rows) != 1:
        fail(f"{record}: expected exactly one winget package provenance identifier")
if exe_count != EXPECTED_EXE_IDENTIFIERS:
    fail(f"exe identifier count={exe_count}, expected {EXPECTED_EXE_IDENTIFIERS}")

evidence_facts = {(row[0], row[1], row[2]) for row in evidence if len(row) == 6}
if evidence_facts != identifier_facts:
    fail("evidence facts do not exactly cover the bulk identifier facts")
for row in evidence:
    if len(row) == 6 and row[3] != "package-metadata":
        fail(f"unsupported CAT10 evidence type {row[3]}")

skip_reasons = Counter(row[3] for row in skipped if len(row) == 5)
if skip_reasons.get("duplicate-project-entry", 0) != 6:
    fail(f"duplicate-project-entry skip rows={skip_reasons.get('duplicate-project-entry', 0)}, expected 6")
if skip_reasons.get("no-explicit-executable-evidence", 0) == 0:
    fail("skipped log lacks no-explicit-executable-evidence rows")
for required_duplicate in ("DNSCrypt.dnscrypt-proxy", "bee-san.RustScan", "Kopia.KopiaCLI", "restic.restic", "Proton.ProtonDrive.CLI", "Prometheus.Prometheus"):
    if not any(len(row) == 5 and row[1] == required_duplicate and row[3] == "duplicate-project-entry" for row in skipped):
        fail(f"skipped log lacks hand-written duplicate {required_duplicate}")

if not LICENSE_IN.is_file():
    license_digest = "missing"
else:
    license_bytes = LICENSE_IN.read_bytes()
    license_digest = hashlib.sha256(license_bytes).hexdigest()
    if license_digest != EXPECTED_LICENSE_SHA256:
        fail(f"winget license sha256={license_digest}, expected pinned MIT text {EXPECTED_LICENSE_SHA256}")
    license_text = license_bytes.decode("utf-8")
    for needle in ("MIT License", "Copyright (c) Microsoft Corporation. All rights reserved.", "Permission is hereby granted"):
        if needle not in license_text:
            fail(f"winget license lacks required notice text {needle!r}")
if not LICENSE_OUT.is_file():
    fail("generated catalog license payload lacks winget-pkgs-MIT.txt")
elif LICENSE_IN.is_file() and LICENSE_OUT.read_bytes() != LICENSE_IN.read_bytes():
    fail("generated winget license payload differs from the pinned input license")

sqlite_counts = {"entries": "missing", "identifiers": "missing", "winget_entries": "missing", "winget_identifiers": "missing"}
if not CATALOG.is_file():
    fail("catalog.sqlite is missing; external verification must rebuild it with catalog-builder")
else:
    conn = sqlite3.connect(f"file:{CATALOG}?mode=ro", uri=True)
    sqlite_counts["entries"] = conn.execute("SELECT COUNT(*) FROM entry").fetchone()[0]
    sqlite_counts["identifiers"] = conn.execute("SELECT COUNT(*) FROM identifier").fetchone()[0]
    sqlite_counts["winget_entries"] = conn.execute("SELECT COUNT(*) FROM entry WHERE source_id='SRC-WINGET'").fetchone()[0]
    sqlite_counts["winget_identifiers"] = conn.execute(
        "SELECT COUNT(*) FROM identifier i JOIN entry e ON e.id=i.entry_id WHERE e.source_id='SRC-WINGET'"
    ).fetchone()[0]
    if sqlite_counts["entries"] != EXPECTED_SQLITE_ENTRIES:
        fail(f"catalog.sqlite entries={sqlite_counts['entries']}, expected {EXPECTED_SQLITE_ENTRIES}")
    if sqlite_counts["identifiers"] != EXPECTED_SQLITE_IDENTIFIERS:
        fail(f"catalog.sqlite identifiers={sqlite_counts['identifiers']}, expected {EXPECTED_SQLITE_IDENTIFIERS}")
    if sqlite_counts["winget_entries"] != EXPECTED_ENTRIES or sqlite_counts["winget_identifiers"] != EXPECTED_IDENTIFIER_ROWS:
        fail("catalog.sqlite does not contain exactly the CAT10 winget rows")
    if CATALOG.stat().st_size >= MAX_CATALOG_BYTES:
        fail(f"catalog.sqlite size {CATALOG.stat().st_size} exceeds the 22 MB budget")

    project_names = {row[0] for row in conn.execute("SELECT name FROM entry WHERE source_id='SRC-PROJECT'")}
    project_displays = {
        display_key(row[0] or "")
        for row in conn.execute("SELECT display_name FROM entry WHERE source_id='SRC-PROJECT'")
    }
    project_ids = {
        (row[0], row[1])
        for row in conn.execute(
            "SELECT i.id_type,i.value FROM identifier i JOIN entry e ON e.id=i.entry_id WHERE e.source_id='SRC-PROJECT'"
        )
    }
    for row in entries:
        if len(row) != 13:
            continue
        record, name, display = row[1], row[4], row[5]
        if name in project_names or display_key(display) in project_displays:
            fail(f"{record}: bulk identity collides with SRC-PROJECT")
        for idrow in ids_by_record.get(record, []):
            if idrow[2] != "winget_package" and (idrow[2], idrow[3].lower()) in project_ids:
                fail(f"{record}: runtime identifier {idrow[3]} collides with SRC-PROJECT")

    db_rows = {
        row[0]: row
        for row in conn.execute(
            "SELECT e.name,e.display_name,e.summary,e.description,e.publisher,e.category,e.homepage_url,e.source_url,e.source_version,e.licence,e.attribution,e.platform,e.kind,e.source_id FROM entry e WHERE e.source_id='SRC-WINGET'"
        )
    }
    if len(db_rows) != len(entries):
        fail("duplicate or missing winget machine names in catalog.sqlite")
    for row in entries:
        if len(row) != 13:
            continue
        record, kind, platform, name, display, publisher, category, homepage, source_url, version, licence, attribution = row[1], row[2], row[3], row[4], row[5], row[6], row[7], row[8], row[9], row[10], row[11], row[12]
        db = db_rows.get(name)
        if not db:
            fail(f"{record}: missing catalog entry {name}")
            continue
        expected = (
            name, display, summary(platform, category), description(display, category, publisher),
            publisher, category, homepage, source_url, version, licence, attribution, platform, kind, "SRC-WINGET"
        )
        if tuple(str(value or "") for value in db) != expected:
            fail(f"{record}: generated factual catalog row mismatch")
    conn.close()

if not CCBYSA.is_file():
    fail("catalog-ccbysa.sqlite is missing")
else:
    conn = sqlite3.connect(f"file:{CCBYSA}?mode=ro", uri=True)
    count = conn.execute("SELECT COUNT(*) FROM entry").fetchone()[0]
    sources = {row[0] for row in conn.execute("SELECT DISTINCT source_id FROM entry")}
    conn.close()
    if count != EXPECTED_CCBYSA_ENTRIES or sources != {"SRC-WIKI"}:
        fail(f"CC BY-SA catalog changed unexpectedly: entries={count} sources={sorted(sources)}")

builder_text = BUILDER.read_text(encoding="utf-8") if BUILDER.is_file() else ""
catalog_text = CATALOG_RS.read_text(encoding="utf-8") if CATALOG_RS.is_file() else ""
for needle in (
    "bulk-import-entries.tsv",
    "bulk-import-identifiers.tsv",
    "bulk_description",
    "is {category} software published by {publisher}.",
    "SRC-PROJECT already owns",
    "winget-pkgs-MIT.txt",
):
    if needle not in builder_text:
        fail(f"catalog-builder.rs lacks required CAT10 marker {needle!r}")
if "WHEN 'SRC-WINGET' THEN 7" not in catalog_text or '"SRC-WINGET" => 5' not in catalog_text:
    fail("catalog lookup precedence does not rank SRC-WINGET below hand-written project rows")
production_catalog = catalog_text.split("#[cfg(test)]", 1)[0]
if "winget_package" in production_catalog:
    fail("winget_package must remain provenance-only and must not be a runtime lookup type")

for doc, needles in (
    (DECISIONS, ("CAT10", "Homebrew cask", "Wikidata", "Commands alone", "winget_package")),
    (FINAL_REPORT, ("CAT10 bulk factual import closeout", "45", "microsoft/winget-pkgs", "catalog-ccbysa.sqlite unchanged")),
    (HANDOVER, ("CAT10", "winget", "45")),
):
    if not doc.is_file():
        fail(f"{doc.relative_to(ROOT)} is missing")
        continue
    text = doc.read_text(encoding="utf-8")
    for needle in needles:
        if needle not in text:
            fail(f"{doc.relative_to(ROOT)} lacks CAT10 marker {needle!r}")
verify_text = VERIFY.read_text(encoding="utf-8") if VERIFY.is_file() else ""
if '"$ID" = "CAT10"' not in verify_text or "check-cat10-bulk-import.py" not in verify_text:
    fail("verify-task.sh is not wired for CAT10 rebuild/gate validation")

print(
    "cat10-bulk-import: "
    f"entries={len(entries)} exe_identifiers={exe_count} package_identifiers={len(entries)} "
    f"artifact_entries={sqlite_counts['entries']} artifact_identifiers={sqlite_counts['identifiers']} "
    f"winget_rows={sqlite_counts['winget_entries']}/{sqlite_counts['winget_identifiers']} "
    f"skipped={len(skipped)} duplicate_project={skip_reasons.get('duplicate-project-entry', 0)} license_sha256={license_digest}"
)
if errors:
    print("cat10-bulk-import: FAIL")
    for error in errors:
        print("-", error)
    sys.exit(1)
print("cat10-bulk-import: PASS")
