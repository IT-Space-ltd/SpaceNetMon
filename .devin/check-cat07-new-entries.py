#!/usr/bin/env python3
"""Read-only CAT07 new-entry, frozen-batch, evidence, and artifact gate."""

import csv
import re
import sqlite3
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FROZEN = ROOT / ".devin/task-inputs/catalog/cat07"
ENTRIES = ROOT / "catalog-sources/core-entries.tsv"
IDENTIFIERS = ROOT / "catalog-sources/core-identifiers.tsv"
ALIASES = ROOT / "catalog-sources/core-process-aliases.tsv"
COVERAGE = ROOT / "catalog-sources/coverage-names.tsv"
TARGETS = ROOT / "docs/cat07-target-snapshot.tsv"
SKIPPED = ROOT / "docs/cat07-skipped.tsv"
EVIDENCE = ROOT / "docs/cat07-identifier-evidence.tsv"
FINAL_REPORT = ROOT / "docs/catalog-final-report.md"
DECISIONS = ROOT / "docs/catalog-decisions.md"
HANDOVER = ROOT / "HANDOVER.md"
CATALOG = ROOT / "crates/snm-app/assets/catalog.sqlite"
HOMEBREW_LICENSE = ROOT / "catalog-sources/homebrew-cask-LICENSE.txt"
HOMEBREW_LICENSE_OUT = ROOT / "crates/snm-app/assets/catalog-licenses/homebrew-cask-BSD-2-Clause.txt"
BUILDER = ROOT / "crates/snm-app/src/bin/catalog-builder.rs"
VERIFY = ROOT / ".devin/verify-task.sh"
README = ROOT / ".devin/README.md"

ENTRY_HEADER = ["kind", "platform", "name", "display_name", "summary", "description", "publisher", "category", "homepage_url", "source_id", "licence", "attribution", "icon"]
IDENTIFIER_HEADER = ["entry_name", "id_type", "value", "protocol", "platform"]
ALIAS_HEADER = ["alias", "entry_name", "platform"]
COVERAGE_HEADER = ["platform", "app_name", "exe_name_or_bundle_id", "expected_display_name"]
TARGET_HEADER = ["target_index", "batch", "entry_name", "category", "platform", "target_gaps", "outcome", "added_identifiers", "skip_code", "reason"]
SKIP_HEADER = ["entry_name", "target_gap", "skip_code", "reason"]
EVIDENCE_HEADER = ["entry_name", "id_type", "value", "protocol", "platform", "evidence_type", "source_ref", "evidence_detail"]

PRE_COUNTS = {
    "entries": 751,
    "identifiers": 2448,
    "aliases": 112,
    "coverage": 1289,
}
EXPECTED_NEW_ENTRIES = 600
EXPECTED_PLATFORM_COUNTS = {"windows": 250, "macos": 150, "linux": 200}
EXPECTED_NEW_IDENTIFIERS = 1067
EXPECTED_NEW_ALIASES = 255
EXPECTED_NEW_COVERAGE = 600
EXPECTED_SQLITE_ENTRIES = 15064
EXPECTED_SQLITE_IDENTIFIERS = 65624
EXPECTED_SQLITE_PROCESS_ALIASES = 367
MAX_CATALOG_BYTES = 22 * 1000 * 1000
EXPECTED_IDENTIFIER_TYPES = {
    ("windows", "win_service"): 250,
    ("macos", "exe_name"): 59,
    ("macos", "exe_path"): 50,
    ("macos", "launchd_label"): 94,
    ("macos", "bundle_id"): 73,
    ("linux", "exe_name"): 196,
    ("linux", "exe_path"): 200,
    ("linux", "systemd_unit"): 145,
}
EXPECTED_BATCH_IDENTIFIER_ROWS = {
    "1": 50, "2": 50, "3": 50, "4": 50, "5": 50, "6": 150,
    "7": 63, "8": 63, "9": 131, "10": 134, "11": 145, "12": 131,
}
EXPECTED_BATCH_ALIAS_ROWS = {
    "1": 0, "2": 0, "3": 0, "4": 0, "5": 0, "6": 50,
    "7": 5, "8": 4, "9": 47, "10": 49, "11": 50, "12": 50,
}
EXPECTED_EVIDENCE_TYPES = {
    "official-doc": 250,
    "system-inventory": 150,
    "package-metadata": 126,
    "package-file-list": 541,
}
EXPECTED_SKIP_CODES = {
    "generic-or-ambiguous-name": 8,
    "service-name-not-process-evidence": 250,
    "no-evidenced-process-alias": 91,
}
VALID_CATEGORIES = set("""
audio audio-video backup bluetooth category cloud-service cloud-sync collaboration communication connectivity-check containers creative desktop desktop-integration development dns drivers email file-management file-sharing file-transfer firmware-update gaming ipc logging network-discovery network-tools networking notifications office operating-system other password-manager power-management printing privacy productivity remote-access runtime scheduling security server session-management software-management storage streaming-media system-management telemetry time-synchronization update user-management virtualization vpn web-browser
""".split())
FORBIDDEN_WORDS = {"best", "easiest", "fastest", "intuitive", "leading", "malware", "powerful", "recommended", "revolutionary", "safe", "seamless", "secure", "ultimate"}


def fail(failures, message):
    failures.append(message)


def read_tsv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.reader(handle, delimiter="\t"))
    return rows[0] if rows else [], rows[1:]


def counter(rows):
    return Counter(tuple(row) for row in rows)


def collapse_slashes(value):
    output = []
    last = False
    for ch in value:
        if ch == "/":
            if not last:
                output.append(ch)
            last = True
        else:
            output.append(ch)
            last = False
    return "".join(output)


def normalize_identifier(kind, value, platform):
    if kind in {"exe_name", "win_service", "bundle_id", "domain", "domain_suffix"}:
        return value.strip().rstrip(".").lower()
    if kind == "exe_path":
        value = value.strip()
        if platform.lower() == "windows":
            value = value.replace("\\", "/").lower()
        return collapse_slashes(value)
    return value.strip()


def protected_path(platform, value):
    if any(part in {".", ".."} for part in value.split("/")):
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return False
    platform = platform.lower()
    if platform == "linux":
        return value.startswith("/") and any(
            value.startswith(directory + "/") and len(value) > len(directory) + 1
            for directory in ("/usr/bin", "/usr/sbin", "/usr/libexec", "/usr/lib", "/usr/games", "/bin", "/sbin", "/lib", "/lib64", "/libexec")
        )
    if platform == "macos":
        return value.startswith("/") and any(
            value.startswith(directory + "/") and len(value) > len(directory) + 1
            for directory in ("/System", "/usr/libexec", "/usr/sbin", "/usr/bin", "/sbin", "/bin")
        )
    if platform == "windows":
        for directory in ("c:/windows/system32/", "c:/windows/syswow64/"):
            if value.startswith(directory):
                rest = value[len(directory):]
                return bool(rest) and not rest.startswith("/")
        if value.startswith("c:/windows/"):
            rest = value[len("c:/windows/"):]
            return bool(rest) and "/" not in rest
    return False


def sentence_count(description):
    chars = list(description.strip())
    return sum(
        1 for index, ch in enumerate(chars)
        if ch in ".!?" and (index + 1 == len(chars) or chars[index + 1].isspace())
    )


def valid_https_ref(value):
    return (
        len(value) <= 500
        and value.lower().startswith("https://")
        and bool(value[8:].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0])
        and not any(ch.isspace() or ord(ch) < 32 for ch in value)
    )


def main():
    failures = []
    batch_files = []
    for batch in range(1, 13):
        for kind in ("entries", "identifiers", "aliases", "coverage"):
            batch_files.append(FROZEN / f"batch{batch}-{kind}.expected.tsv")
    required = [
        ENTRIES, IDENTIFIERS, ALIASES, COVERAGE, TARGETS, SKIPPED, EVIDENCE,
        FINAL_REPORT, DECISIONS, HANDOVER, CATALOG, HOMEBREW_LICENSE, HOMEBREW_LICENSE_OUT, BUILDER, VERIFY, README,
        FROZEN / "README.md",
        FROZEN / "pre-cat07-entries.expected.tsv",
        FROZEN / "pre-cat07-identifiers.expected.tsv",
        FROZEN / "pre-cat07-aliases.expected.tsv",
        FROZEN / "pre-cat07-coverage-names.expected.tsv",
        *batch_files,
    ]
    for path in required:
        if not path.is_file():
            fail(failures, f"missing required CAT07 artifact {path.relative_to(ROOT)}")
    if failures:
        for message in failures:
            print(f"FAIL: {message}", file=sys.stderr)
        return 1

    entry_header, entries = read_tsv(ENTRIES)
    identifier_header, identifiers = read_tsv(IDENTIFIERS)
    alias_header, aliases = read_tsv(ALIASES)
    coverage_header, coverage = read_tsv(COVERAGE)
    pre_entry_header, pre_entries = read_tsv(FROZEN / "pre-cat07-entries.expected.tsv")
    pre_identifier_header, pre_identifiers = read_tsv(FROZEN / "pre-cat07-identifiers.expected.tsv")
    pre_alias_header, pre_aliases = read_tsv(FROZEN / "pre-cat07-aliases.expected.tsv")
    pre_coverage_header, pre_coverage = read_tsv(FROZEN / "pre-cat07-coverage-names.expected.tsv")
    target_header, targets = read_tsv(TARGETS)
    skip_header, skips = read_tsv(SKIPPED)
    evidence_header, evidence = read_tsv(EVIDENCE)

    for actual, expected, label in (
        (entry_header, ENTRY_HEADER, "entries"),
        (identifier_header, IDENTIFIER_HEADER, "identifiers"),
        (alias_header, ALIAS_HEADER, "aliases"),
        (coverage_header, COVERAGE_HEADER, "coverage"),
        (target_header, TARGET_HEADER, "target snapshot"),
        (skip_header, SKIP_HEADER, "skip list"),
        (evidence_header, EVIDENCE_HEADER, "evidence"),
    ):
        if actual != expected:
            fail(failures, f"{label} header is {actual!r}")
    if pre_entry_header != ENTRY_HEADER or pre_identifier_header != IDENTIFIER_HEADER or pre_alias_header != ALIAS_HEADER or pre_coverage_header != COVERAGE_HEADER:
        fail(failures, "one or more frozen pre-CAT07 headers are not exact")

    if len(pre_entries) != PRE_COUNTS["entries"] or len(pre_identifiers) != PRE_COUNTS["identifiers"] or len(pre_aliases) != PRE_COUNTS["aliases"] or len(pre_coverage) != PRE_COUNTS["coverage"]:
        fail(failures, "frozen pre-CAT07 row counts do not match the CAT06-final catalog")
    if entries[:len(pre_entries)] != pre_entries:
        fail(failures, "current core entries do not preserve every pre-CAT07 row as an exact prefix")
    if identifiers[:len(pre_identifiers)] != pre_identifiers:
        fail(failures, "current core identifiers do not preserve every pre-CAT07 row as an exact prefix")
    if aliases[:len(pre_aliases)] != pre_aliases:
        fail(failures, "current aliases do not preserve every pre-CAT07 row as an exact prefix")
    if coverage[:len(pre_coverage)] != pre_coverage:
        fail(failures, "current coverage rows do not preserve every pre-CAT07 row as an exact prefix")

    new_entries = entries[len(pre_entries):]
    new_identifiers = identifiers[len(pre_identifiers):]
    new_aliases = aliases[len(pre_aliases):]
    new_coverage = coverage[len(pre_coverage):]
    if len(new_entries) != EXPECTED_NEW_ENTRIES:
        fail(failures, f"CAT07 added {len(new_entries)} entries, expected {EXPECTED_NEW_ENTRIES}")
    if len(new_identifiers) != EXPECTED_NEW_IDENTIFIERS:
        fail(failures, f"CAT07 added {len(new_identifiers)} identifiers, expected {EXPECTED_NEW_IDENTIFIERS}")
    if len(new_aliases) != EXPECTED_NEW_ALIASES or len(new_coverage) != EXPECTED_NEW_COVERAGE:
        fail(failures, "CAT07 alias/coverage addition counts are not exactly 255/600")

    platform_counts = Counter(row[1] for row in new_entries)
    if platform_counts != Counter(EXPECTED_PLATFORM_COUNTS):
        fail(failures, f"platform distribution {dict(sorted(platform_counts.items()))} is not exact")
    type_counts = Counter((row[4], row[1]) for row in new_identifiers)
    if type_counts != Counter(EXPECTED_IDENTIFIER_TYPES):
        fail(failures, f"identifier type distribution {dict(sorted(type_counts.items()))} is not exact")

    names = [row[2].strip().lower() for row in entries]
    if len(names) != len(set(names)):
        fail(failures, "duplicate normalized entry names exist")
    new_names = {row[2] for row in new_entries}
    if len(new_names) != EXPECTED_NEW_ENTRIES or any(name != name.lower() or not re.fullmatch(r"[a-z0-9._-]+", name) for name in new_names):
        fail(failures, "new entry names are not unique lowercase machine keys")

    for row in new_entries:
        if len(row) != 13:
            fail(failures, f"new entry {row[:3]} does not have 13 columns")
            continue
        if row[0] != "process" or row[9] != "SRC-PROJECT" or row[10] != "CC0" or not row[11]:
            fail(failures, f"new entry {row[2]} has wrong kind/source/licence/attribution")
        if len(row[4]) > 60 or len(row[5]) > 240:
            fail(failures, f"new entry {row[2]} exceeds text length lint")
        if not (1 <= sentence_count(row[5]) <= 2) or not row[5].strip().endswith((".", "!", "?")):
            fail(failures, f"new entry {row[2]} description is not one or two complete sentences")
        words = {part.lower() for part in re.split(r"[^A-Za-z0-9]+", row[4] + " " + row[5]) if part}
        if words & FORBIDDEN_WORDS:
            fail(failures, f"new entry {row[2]} uses forbidden words {sorted(words & FORBIDDEN_WORDS)}")
        if not valid_https_ref(row[8]):
            fail(failures, f"new entry {row[2]} homepage is not a valid HTTPS ref")
        if row[7] not in VALID_CATEGORIES:
            fail(failures, f"new entry {row[2]} uses unknown category {row[7]}")

    cask_target_names = {row[2] for row in targets if row[1] in {"7", "8"}}
    cask_attributed = {row[2] for row in new_entries if "includes factual Homebrew cask metadata" in row[11]}
    if cask_attributed != cask_target_names or len(cask_attributed) != 100:
        fail(failures, "Homebrew cask entry attribution does not cover exactly the 100 batch 7/8 cask entries")

    identifier_owners = {}
    for row in identifiers:
        normalized = normalize_identifier(row[1], row[2], row[4])
        key = (row[1], normalized)
        if key in identifier_owners:
            fail(failures, f"identifier collision {key} between {identifier_owners[key]} and {row[0]}")
        identifier_owners[key] = row[0]
        if row[1] == "exe_path" and not protected_path(row[4], normalized):
            fail(failures, f"unprotected exe_path identifier {normalized}")

    ids_by_entry = Counter(row[0] for row in new_identifiers)
    aliases_by_entry = Counter(row[1] for row in new_aliases)
    coverage_by_entry = Counter(row[1] for row in new_coverage)
    for name in sorted(new_names):
        if ids_by_entry[name] < 1:
            fail(failures, f"new entry {name} has no identifier")
        if aliases_by_entry[name] > 1:
            fail(failures, f"new entry {name} has {aliases_by_entry[name]} aliases, expected zero or one")
        if coverage_by_entry[name] != 1:
            fail(failures, f"new entry {name} has {coverage_by_entry[name]} coverage rows, expected exactly one")
    if len({row[0].lower() for row in aliases}) != len(aliases):
        fail(failures, "duplicate process aliases exist")
    if len(aliases) > 1024:
        fail(failures, "process alias table exceeds the explicit 1024-row bound")
    exe_values_by_entry = {}
    for row in new_identifiers:
        if row[1] == "exe_name":
            exe_values_by_entry.setdefault(row[0], set()).add(row[2].lower())
    for row in new_aliases:
        if row[0].lower() not in exe_values_by_entry.get(row[1], set()):
            fail(failures, f"new alias {row[0]} for {row[1]} is not an exact lowercase owned exe_name spelling")
    for name, exe_values in sorted(exe_values_by_entry.items()):
        if aliases_by_entry[name] != 1:
            fail(failures, f"new entry {name} has an evidenced executable name but {aliases_by_entry[name]} aliases")
    for name in sorted(new_names - set(exe_values_by_entry)):
        if aliases_by_entry[name] != 0:
            fail(failures, f"new entry {name} has an alias despite lacking an owned executable-name identifier")
    identifier_values_by_entry = {}
    for row in new_identifiers:
        identifier_values_by_entry.setdefault(row[0], set()).add(row[2].lower())
    for row in new_coverage:
        if row[2].lower() not in identifier_values_by_entry.get(row[1], set()):
            fail(failures, f"coverage value {row[2]} for {row[1]} is not an owned additive identifier spelling")

    if len(targets) != 600 or Counter(row[6] for row in targets) != Counter({"added": 255, "partial": 345}):
        fail(failures, "target snapshot does not contain exactly 255 added and 345 partial outcomes")
    if Counter(row[1] for row in targets) != Counter({str(index): 50 for index in range(1, 13)}):
        fail(failures, "target snapshot batch distribution is not twelve batches of fifty")
    batch_identifier_totals = {str(index): sum(int(row[7]) for row in targets if row[1] == str(index)) for index in range(1, 13)}
    if batch_identifier_totals != EXPECTED_BATCH_IDENTIFIER_ROWS:
        fail(failures, f"batch identifier totals {batch_identifier_totals} are not exact")
    if Counter(row[2] for row in skips if len(row) >= 3) != Counter(EXPECTED_SKIP_CODES):
        fail(failures, "skip-code distribution is not the documented exact distribution")
    partial_target_names = {row[2] for row in targets if row[6] == "partial"}
    process_alias_skip_names = {row[0] for row in skips if len(row) >= 3 and row[1] == "process-alias"}
    if partial_target_names != process_alias_skip_names or len(partial_target_names) != 345:
        fail(failures, "partial target entries do not exactly match process-alias skip rows")
    partial_platforms = Counter(row[4] for row in targets if row[6] == "partial")
    if partial_platforms != Counter({"windows": 250, "macos": 91, "linux": 4}):
        fail(failures, f"partial target platform distribution {dict(sorted(partial_platforms.items()))} is not exact")

    evidence_keys = Counter((row[0], row[1], row[2], row[3], row[4]) for row in evidence)
    identifier_keys = Counter((row[0], row[1], row[2], row[3], row[4]) for row in new_identifiers)
    if evidence_keys != identifier_keys:
        fail(failures, "identifier evidence rows do not exactly match additive identifier rows")
    if Counter(row[5] for row in evidence) != Counter(EXPECTED_EVIDENCE_TYPES):
        fail(failures, "evidence-type distribution is not exact")
    for row in evidence:
        if not valid_https_ref(row[6]):
            fail(failures, f"evidence ref for {row[0]} {row[1]} is not HTTPS")
        if "pinned" not in row[7] and "pinned commit" not in row[7]:
            fail(failures, f"evidence detail for {row[0]} {row[1]} lacks a pin")

    frozen_entries = []
    frozen_identifiers = []
    frozen_aliases = []
    frozen_coverage = []
    for batch in range(1, 13):
        header, rows = read_tsv(FROZEN / f"batch{batch}-entries.expected.tsv")
        if header != ENTRY_HEADER or len(rows) != 50:
            fail(failures, f"batch{batch} entries frozen rows are malformed")
        frozen_entries.extend(rows)
        header, rows = read_tsv(FROZEN / f"batch{batch}-identifiers.expected.tsv")
        if header != IDENTIFIER_HEADER or len(rows) != EXPECTED_BATCH_IDENTIFIER_ROWS[str(batch)]:
            fail(failures, f"batch{batch} identifiers frozen rows are malformed")
        frozen_identifiers.extend(rows)
        header, rows = read_tsv(FROZEN / f"batch{batch}-aliases.expected.tsv")
        if header != ALIAS_HEADER or len(rows) != EXPECTED_BATCH_ALIAS_ROWS[str(batch)]:
            fail(failures, f"batch{batch} aliases frozen rows are malformed")
        frozen_aliases.extend(rows)
        header, rows = read_tsv(FROZEN / f"batch{batch}-coverage.expected.tsv")
        if header != COVERAGE_HEADER or len(rows) != 50:
            fail(failures, f"batch{batch} coverage frozen rows are malformed")
        frozen_coverage.extend(rows)
    if counter(frozen_entries) != counter(new_entries):
        fail(failures, "frozen entry union does not exactly match additive entry rows")
    if counter(frozen_identifiers) != counter(new_identifiers):
        fail(failures, "frozen identifier union does not exactly match additive identifier rows")
    if counter(frozen_aliases) != counter(new_aliases):
        fail(failures, "frozen alias union does not exactly match additive alias rows")
    if counter(frozen_coverage) != counter(new_coverage):
        fail(failures, "frozen coverage union does not exactly match additive coverage rows")

    try:
        connection = sqlite3.connect(f"file:{CATALOG}?mode=ro", uri=True)
        try:
            sqlite_entries = connection.execute("SELECT COUNT(*) FROM entry").fetchone()[0]
            sqlite_identifiers = connection.execute("SELECT COUNT(*) FROM identifier").fetchone()[0]
            sqlite_aliases = connection.execute("SELECT COUNT(*) FROM identifier WHERE id_type='process_alias'").fetchone()[0]
        finally:
            connection.close()
    except sqlite3.Error as error:
        sqlite_entries = sqlite_identifiers = sqlite_aliases = None
        fail(failures, f"cannot inspect generated catalog: {error}")
    if sqlite_entries != EXPECTED_SQLITE_ENTRIES:
        fail(failures, f"generated catalog has {sqlite_entries} entries, expected {EXPECTED_SQLITE_ENTRIES}")
    if sqlite_identifiers != EXPECTED_SQLITE_IDENTIFIERS:
        fail(failures, f"generated catalog has {sqlite_identifiers} identifiers, expected {EXPECTED_SQLITE_IDENTIFIERS}")
    if sqlite_aliases != EXPECTED_SQLITE_PROCESS_ALIASES:
        fail(failures, f"generated catalog has {sqlite_aliases} process aliases, expected {EXPECTED_SQLITE_PROCESS_ALIASES}")
    size = CATALOG.stat().st_size
    if size >= MAX_CATALOG_BYTES:
        fail(failures, f"generated catalog is {size} bytes, outside the under-22-MB budget")

    builder_text = BUILDER.read_text(encoding="utf-8")
    if "const MAX_PROCESS_ALIASES: usize = 1024;" not in builder_text:
        fail(failures, "builder does not contain the documented bounded 1024-alias limit")
    if "process_alias_table_total_bound_remains_explicit" not in builder_text:
        fail(failures, "builder lacks the explicit total-alias-bound regression test")
    if "homebrew-cask-BSD-2-Clause.txt" not in builder_text:
        fail(failures, "builder does not copy the Homebrew cask license notice")
    verify_text = VERIFY.read_text(encoding="utf-8")
    if "check-cat07-new-entries.py" not in verify_text or '"$ID" = "CAT07"' not in verify_text:
        fail(failures, "verify-task.sh does not run the CAT07 gate in the CAT07 branch")
    readme_text = README.read_text(encoding="utf-8")
    if "check-cat07-new-entries.py" not in readme_text:
        fail(failures, ".devin README does not document the CAT07 gate")

    final_report = re.sub(r"\s+", " ", FINAL_REPORT.read_text(encoding="utf-8"))
    decisions = re.sub(r"\s+", " ", DECISIONS.read_text(encoding="utf-8"))
    handover = re.sub(r"\s+", " ", HANDOVER.read_text(encoding="utf-8"))
    for text in (
        "CAT07",
        "600",
        "250 Windows",
        "150 macOS",
        "200 Linux",
        "twelve batches of 50",
    ):
        if text not in final_report:
            fail(failures, f"catalog final report lacks required CAT07 text {text!r}")
    for text in ("CAT07", "1024", "Implementation repair decision", "service-name-not-process-evidence"):
        if text not in decisions:
            fail(failures, f"catalog decisions lacks required CAT07 text {text!r}")
    if "CAT07" not in handover:
        fail(failures, "HANDOVER.md lacks CAT07 implementation state")

    if failures:
        for message in failures:
            print(f"FAIL: {message}", file=sys.stderr)
        return 1
    print(
        "CAT07 new-entry coverage passed: 600 entries "
        "(250 Windows, 150 macOS, 200 Linux), 1,067 identifiers, "
        "255 evidence-backed aliases, 600 coverage rows, twelve frozen batches of 50"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
