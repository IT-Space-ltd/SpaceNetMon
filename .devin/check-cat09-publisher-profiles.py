#!/usr/bin/env python3
"""Read-only CAT09 publisher-profile schema/data/boundary gate."""

import csv
import sqlite3
import sys
import unicodedata
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TSV = ROOT / "catalog-sources/publisher-profile.tsv"
ENTRIES = ROOT / "catalog-sources/core-entries.tsv"
MAIN = ROOT / "crates/snm-app/assets/catalog.sqlite"
CCBYSA = ROOT / "crates/snm-app/assets/catalog-ccbysa.sqlite"
DECISIONS = ROOT / "docs/catalog-decisions.md"
CONTRIBUTING = ROOT / "docs/catalog-contributing.md"
HEADER = ["publisher_key", "canonical_name", "homepage_url", "domain_suffix", "purpose", "source_type", "source_ref"]
PURPOSES = {"sync", "update", "licence", "telemetry", "auth", "api", "cdn", "crash-report"}
LEGAL = {"inc", "llc", "ltd", "gmbh", "corp", "corporation", "co", "sa", "ag", "bv"}

errors = []


def fail(message):
    errors.append(message)


def normalize_publisher_key(text):
    out = []
    pending_space = False
    for ch in text.strip():
        if ch.isspace():
            pending_space = bool(out)
        elif not unicodedata.category(ch).startswith("P"):
            if pending_space:
                out.append(" ")
                pending_space = False
            out.append(ch.lower())
    words = "".join(out).split()
    while words and words[-1] in LEGAL:
        words.pop()
    return " ".join(words)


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


def valid_https_url(value):
    if len(value) > 500 or not value.startswith("https://"):
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in value):
        return False
    host = value[8:].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    return bool(host)


if not TSV.is_file():
    fail("catalog-sources/publisher-profile.tsv is missing")
    rows = []
else:
    with TSV.open(newline="", encoding="utf-8") as handle:
        all_rows = list(csv.reader(handle, delimiter="\t"))
    header = all_rows[0] if all_rows else []
    rows = all_rows[1:]
    if header != HEADER:
        fail(f"publisher-profile.tsv header is {header!r}, expected {HEADER!r}")

normalized = []
keys = set()
for line, row in enumerate(rows, 2):
    if len(row) != 7:
        fail(f"publisher-profile.tsv line {line}: {len(row)} columns, expected 7")
        continue
    key, canonical, homepage, domain, purpose, source_type, source_ref = [value.strip() for value in row]
    domain = domain.rstrip(".").lower()
    purpose = purpose.lower()
    source_type = source_type.lower()
    if not key or len(key) > 120 or key != normalize_publisher_key(key):
        fail(f"publisher-profile.tsv line {line}: publisher key is not normalized")
    if not 1 <= len(canonical) <= 160 or any(ord(ch) < 32 or ord(ch) == 127 for ch in canonical):
        fail(f"publisher-profile.tsv line {line}: malformed canonical name")
    elif normalize_publisher_key(canonical) != key:
        fail(f"publisher-profile.tsv line {line}: canonical name does not normalize to publisher key")
    if not valid_https_url(homepage):
        fail(f"publisher-profile.tsv line {line}: homepage is not a bounded HTTPS URL")
    if not valid_suffix(domain):
        fail(f"publisher-profile.tsv line {line}: malformed domain suffix {domain!r}")
    if purpose not in PURPOSES:
        fail(f"publisher-profile.tsv line {line}: invalid purpose {purpose!r}")
    if source_type != "official-doc" or not source_ref.startswith("https://"):
        fail(f"publisher-profile.tsv line {line}: row lacks HTTPS official-document evidence")
    if key in keys:
        fail(f"publisher-profile.tsv line {line}: duplicate publisher key {key!r}")
    keys.add(key)
    normalized.append((key, canonical, homepage, domain, purpose, source_type, source_ref))

if len(normalized) < 80:
    fail(f"publisher-profile.tsv has {len(normalized)} rows, expected at least 80")
if len(normalized) > 256:
    fail(f"publisher-profile.tsv has {len(normalized)} rows, expected at most 256")

lookup_useful_keys = set()
if not ENTRIES.is_file():
    fail("catalog-sources/core-entries.tsv is missing for publisher lookup validation")
else:
    with ENTRIES.open(newline="", encoding="utf-8") as handle:
        entry_rows = list(csv.reader(handle, delimiter="	"))
    entry_header = entry_rows[0] if entry_rows else []
    if "publisher" not in entry_header:
        fail("core-entries.tsv lacks a publisher column")
    else:
        publisher_index = entry_header.index("publisher")
        entry_publisher_keys = {
            normalize_publisher_key(row[publisher_index])
            for row in entry_rows[1:]
            if len(row) == len(entry_header) and normalize_publisher_key(row[publisher_index])
        }
        lookup_useful_keys = keys & entry_publisher_keys
        missing_lookup_keys = sorted(keys - entry_publisher_keys)
        if missing_lookup_keys:
            fail(
                "publisher-profile.tsv keys do not correspond to normalized core-entry publishers: "
                + ",".join(missing_lookup_keys[:10])
            )

expected_columns = HEADER[:]
artifact_counts = {"main": "missing", "CC BY-SA": "missing"}
for label, path, expected_count in (
    ("main", MAIN, len(normalized)),
    ("CC BY-SA", CCBYSA, 0),
):
    if not path.is_file():
        fail(f"{label} catalog artifact {path} is missing")
        continue
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    metadata = dict(conn.execute("SELECT key,value FROM meta"))
    if metadata.get("schema_version") != "6":
        fail(f"{label} catalog schema_version is {metadata.get('schema_version')!r}, expected '6'")
    columns = [row[1] for row in conn.execute("PRAGMA table_info(publisher_profile)")]
    if columns != expected_columns:
        fail(f"{label} publisher_profile columns are {columns!r}, expected {expected_columns!r}")
        artifact_counts[label] = "shape-mismatch"
    else:
        count = conn.execute("SELECT COUNT(*) FROM publisher_profile").fetchone()[0]
        artifact_counts[label] = str(count)
        if count != expected_count:
            fail(f"{label} publisher_profile count is {count}, expected {expected_count}")
    conn.close()

if MAIN.is_file():
    conn = sqlite3.connect(f"file:{MAIN}?mode=ro", uri=True)
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "publisher_profile" in tables:
        db_rows = Counter(
            tuple(str(value or "") for value in row)
            for row in conn.execute(
                "SELECT publisher_key,canonical_name,homepage_url,domain_suffix,purpose,source_type,source_ref FROM publisher_profile"
            )
        )
        tsv_rows = Counter(normalized)
        if db_rows != tsv_rows:
            fail(
                "main publisher_profile multiset differs from publisher-profile.tsv: "
                f"tsv={sum(tsv_rows.values())} sqlite={sum(db_rows.values())} "
                f"tsv_only={sum((tsv_rows - db_rows).values())} sqlite_only={sum((db_rows - tsv_rows).values())}"
            )
    conn.close()

builder = (ROOT / "crates/snm-app/src/bin/catalog-builder.rs").read_text(encoding="utf-8")
catalog = (ROOT / "crates/snm-app/src/catalog.rs").read_text(encoding="utf-8")
normalizer = (ROOT / "crates/snm-core/src/catalog_publisher.rs").read_text(encoding="utf-8")
for needle, label, source in (
    ("CREATE TABLE publisher_profile", "builder table", builder),
    ('("schema_version", "6".to_string())', "builder schema metadata", builder),
    ("MAX_PUBLISHER_PROFILE_ROWS", "builder row bound", builder),
    ("canonical_name does not normalize to publisher_key", "builder key consistency lint", builder),
    ("ExactV6", "read-side exact schema shape", catalog),
    ("publisher_profile_compat", "read-side compatibility view", catalog),
    ("pub fn publisher_profile_for", "read-only publisher accessor", catalog),
    ("publisher_profile ORDER BY publisher_key", "content checksum coverage", catalog),
    ("pub fn normalize_publisher_key", "pure normalization function", normalizer),
    ("assert_eq!(cases.len(), 37);", "at least 20 tested real-world forms", normalizer),
):
    if needle not in source:
        fail(f"{label} source marker missing: {needle}")

if DECISIONS.is_file():
    decisions = DECISIONS.read_text(encoding="utf-8")
    for needle in (
        "CAT09",
        "display is intentionally out of scope",
        "not a trust verdict",
    ):
        if needle not in decisions:
            fail(f"catalog decisions lack required CAT09 marker {needle!r}")
else:
    fail("docs/catalog-decisions.md is missing")
if CONTRIBUTING.is_file():
    contributing = CONTRIBUTING.read_text(encoding="utf-8")
    for needle in ("publisher-profile.tsv", "Additive schema-6 fact tables", "schema 6"):
        if needle.lower() not in contributing.lower():
            fail(f"catalog contributing documentation lacks marker {needle!r}")
else:
    fail("docs/catalog-contributing.md is missing")

# CAT09 is data/read-schema plumbing only. It must not become UI copy, firewall
# behavior, Scorecard input, or deterministic Assistant decision evidence.
for forbidden_root in (
    ROOT / "crates/snm-app/src/scorecard",
    ROOT / "crates/snm-app/src/assistant",
    ROOT / "crates/snm-fw",
    ROOT / "crates/snm-daemon",
):
    if forbidden_root.is_dir():
        for source in forbidden_root.rglob("*.rs"):
            production_text = source.read_text(encoding="utf-8").split("#[cfg(test)]", 1)[0]
            if "publisher_profile" in production_text:
                fail(f"publisher_profile appears in decision/enforcement source {source.relative_to(ROOT)}")
for source in (ROOT / "crates/snm-app/src").rglob("*.slint"):
    if "publisher_profile" in source.read_text(encoding="utf-8"):
        fail(f"publisher_profile appears in UI source {source.relative_to(ROOT)}")
ui_rs = ROOT / "crates/snm-app/src/ui.rs"
if ui_rs.is_file() and "publisher_profile" in ui_rs.read_text(encoding="utf-8"):
    fail("publisher_profile appears in crates/snm-app/src/ui.rs")

print(
    "cat09-publisher-profiles: "
    f"rows={len(normalized)} unique_keys={len(keys)} official_doc={sum(1 for row in normalized if row[5] == 'official-doc')} "
    f"schema=6 artifact_rows={artifact_counts['main']}/{artifact_counts['CC BY-SA']} normalize_test_forms=37 lookup_useful={len(lookup_useful_keys)} boundary_refs=0"
)
if errors:
    print("cat09-publisher-profiles: FAIL")
    for error in errors:
        print("-", error)
    sys.exit(1)
print("cat09-publisher-profiles: PASS")
