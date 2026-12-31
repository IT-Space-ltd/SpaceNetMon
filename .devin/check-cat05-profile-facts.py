#!/usr/bin/env python3
"""Read-only CAT05 profile-fact coverage, frozen-batch, and source-shape gate."""

import csv
import sqlite3
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGETS = ROOT / "docs/cat05-target-snapshot.tsv"
UNPOPULATED = ROOT / "docs/cat05-unpopulated.tsv"
PROFILES = ROOT / "catalog-sources/core-entry-profile.tsv"
ENTRIES = ROOT / "catalog-sources/core-entries.tsv"
REPORT = ROOT / "docs/catalog-cat05-profile-facts-report.md"
CATALOG = ROOT / "crates/snm-app/assets/catalog.sqlite"
FROZEN_DIR = ROOT / ".devin/task-inputs/catalog/cat05"
PRE_CAT05 = FROZEN_DIR / "pre-cat05-entry-profile.expected.tsv"

PROFILE_HEADER = [
    "entry_name",
    "if_blocked",
    "if_blocked_source_type",
    "if_blocked_source_ref",
    "background_class",
    "background_class_source_type",
    "background_class_source_ref",
    "dual_use",
    "dual_use_source_type",
    "dual_use_source_ref",
]
TARGET_HEADER = [
    "target_index",
    "batch",
    "entry_name",
    "source_entry_name",
    "category",
    "platform",
    "homepage_url",
    "background_class",
    "if_blocked_populated",
    "dual_use_fact",
    "background_class_source_ref",
]
UNPOPULATED_HEADER = [
    "target_index",
    "batch",
    "fact_type",
    "entry_name",
    "category",
    "platform",
    "skip_code",
    "reason",
]

EXPECTED_TARGET_ROWS = 426
EXPECTED_PRE_ROWS = 300
EXPECTED_TOTAL_ROWS = 611
EXPECTED_NEW_IF_BLOCKED = 226
EXPECTED_TOTAL_IF_BLOCKED = 445
EXPECTED_NEW_DUAL_USE_TRUE = 27
EXPECTED_TOTAL_DUAL_USE_FACTS = 35
EXPECTED_UNPOPULATED_RECORDS = 414
EXPECTED_UNPOPULATED_IF_BLOCKED = 200
EXPECTED_UNPOPULATED_DUAL_USE = 99
EXPECTED_DUAL_USE_TARGETS = 126
EXPECTED_BATCH_TARGET_SIZES = {str(index): 47 for index in range(1, 9)} | {"9": 50}
EXPECTED_BATCH_ROW_COUNTS = {"1": 28, "2": 33, "3": 38, "4": 42, "5": 39, "6": 36, "7": 29, "8": 30, "9": 36}
EXPECTED_UNPOPULATED_BACKGROUND_CLASS = 115
EXPECTED_BACKGROUND_CLASSES = {
    "always-on": 175,
    "interactive": 50,
    "on-demand": 64,
    "scheduled": 3,
    "updater": 19,
}
EXPECTED_CATEGORY_COUNTS = {
    "audio": 2,
    "audio-video": 2,
    "backup": 3,
    "bluetooth": 1,
    "cloud-sync": 11,
    "communication": 2,
    "containers": 3,
    "desktop": 22,
    "desktop-integration": 49,
    "development": 2,
    "drivers": 3,
    "email": 1,
    "file-sharing": 17,
    "firmware-update": 1,
    "ipc": 2,
    "logging": 14,
    "network-discovery": 3,
    "network-tools": 45,
    "networking": 27,
    "notifications": 1,
    "operating-system": 16,
    "other": 1,
    "power-management": 1,
    "printing": 3,
    "privacy": 4,
    "productivity": 8,
    "remote-access": 12,
    "runtime": 1,
    "scheduling": 2,
    "security": 69,
    "server": 6,
    "session-management": 14,
    "software-management": 12,
    "storage": 1,
    "streaming-media": 4,
    "system-management": 24,
    "telemetry": 5,
    "time-synchronization": 4,
    "update": 24,
    "user-management": 2,
    "vpn": 1,
    "web-browser": 1,
}
EXPECTED_PLATFORM_COUNTS = {"any": 103, "linux": 157, "macos": 86, "windows": 80}
DUAL_USE_CATEGORIES = {"security", "network-tools", "remote-access"}
BACKGROUND_CLASSES = set(EXPECTED_BACKGROUND_CLASSES)
ADVICE_OR_VERDICT_WORDS = {
    "allow",
    "avoid",
    "best",
    "block",
    "dangerous",
    "disable",
    "enable",
    "malware",
    "recommended",
    "safe",
    "secure",
    "should",
    "unsafe",
}


def fail(failures, message):
    failures.append(message)


def read_tsv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.reader(handle, delimiter="\t"))
    return rows[0] if rows else [], rows[1:]


def read_raw_tsv_rows(path):
    lines = path.read_text(encoding="utf-8").splitlines()
    return lines[0] if lines else "", lines[1:]


def valid_https_ref(value):
    return (
        len(value) <= 500
        and value.lower().startswith("https://")
        and bool(value[8:].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0])
        and not any(ch.isspace() or ord(ch) < 32 for ch in value)
    )


def optional_fact_shape(value, source_type, source_ref):
    if not value:
        return not source_type and not source_ref
    return source_type == "official-doc" and valid_https_ref(source_ref)


def main():
    failures = []
    batch_paths = [FROZEN_DIR / f"batch{index}.expected.tsv" for index in range(1, 10)]
    required = [TARGETS, UNPOPULATED, PROFILES, ENTRIES, REPORT, CATALOG, PRE_CAT05, *batch_paths]
    for path in required:
        if not path.is_file():
            fail(failures, f"missing required CAT05 artifact {path.relative_to(ROOT)}")
    if failures:
        for message in failures:
            print(f"FAIL: {message}", file=sys.stderr)
        return 1

    target_header, target_rows = read_tsv(TARGETS)
    unpopulated_header, unpopulated_rows = read_tsv(UNPOPULATED)
    profile_header, profile_rows = read_tsv(PROFILES)
    entry_header, entry_rows = read_tsv(ENTRIES)
    pre_header, pre_rows = read_tsv(PRE_CAT05)
    raw_profile_header, raw_profile_lines = read_raw_tsv_rows(PROFILES)

    if target_header != TARGET_HEADER:
        fail(failures, f"target snapshot header is {target_header!r}")
    if unpopulated_header != UNPOPULATED_HEADER:
        fail(failures, f"unpopulated-list header is {unpopulated_header!r}")
    if profile_header != PROFILE_HEADER or pre_header != PROFILE_HEADER or raw_profile_header != "\t".join(PROFILE_HEADER):
        fail(failures, "profile or pre-CAT05 header is not the exact ten-column header")

    entries = {}
    try:
        indexes = {
            name: entry_header.index(name)
            for name in ("kind", "platform", "name", "category", "homepage_url")
        }
        for row in entry_rows:
            if len(row) == len(entry_header) and row[indexes["kind"]] == "process":
                entries[row[indexes["name"]].strip().lower()] = {
                    "source_name": row[indexes["name"]],
                    "platform": row[indexes["platform"]],
                    "category": row[indexes["category"]],
                    "homepage_url": row[indexes["homepage_url"]],
                }
    except ValueError as error:
        fail(failures, f"core-entries.tsv missing required column: {error}")

    if len(target_rows) != EXPECTED_TARGET_ROWS:
        fail(failures, f"target snapshot has {len(target_rows)} rows, expected {EXPECTED_TARGET_ROWS}")
    if len(pre_rows) != EXPECTED_PRE_ROWS:
        fail(failures, f"pre-CAT05 profile has {len(pre_rows)} rows, expected {EXPECTED_PRE_ROWS}")
    if len(profile_rows) != EXPECTED_TOTAL_ROWS:
        fail(failures, f"core-entry-profile.tsv has {len(profile_rows)} rows, expected {EXPECTED_TOTAL_ROWS}")

    if any(len(row) != 10 for row in profile_rows):
        fail(failures, "core-entry-profile.tsv contains a row with a column count other than 10")
    if any(len(row) != 10 for row in pre_rows):
        fail(failures, "pre-CAT05 profile contains a row with a column count other than 10")

    profile_names = [row[0] for row in profile_rows if len(row) == 10]
    if profile_names != sorted(profile_names):
        fail(failures, "core-entry-profile.tsv rows are not sorted by entry_name")
    if len(profile_names) != len(set(profile_names)):
        fail(failures, "core-entry-profile.tsv contains duplicate entry_name rows")

    pre_by_name = {row[0]: tuple(row) for row in pre_rows if len(row) == 10}
    current_by_name = {row[0]: tuple(row) for row in profile_rows if len(row) == 10}
    pre_changed = sorted(name for name, row in pre_by_name.items() if current_by_name.get(name) != row)
    if pre_changed:
        fail(failures, f"pre-existing CAT05 profile rows changed: {pre_changed[:8]}")

    new_names = sorted(name for name in profile_names if name not in pre_by_name)
    target_names = [row[2] for row in target_rows if len(row) == len(TARGET_HEADER)]
    expected_target_names = sorted(name for name in entries if name not in pre_by_name)
    if target_names != expected_target_names:
        fail(failures, "target snapshot names are not exactly the sorted pre-CAT05 process entries without profiles")

    batch_counts = Counter(row[1] for row in target_rows if len(row) == len(TARGET_HEADER))
    if batch_counts != Counter(EXPECTED_BATCH_TARGET_SIZES):
        fail(failures, f"batch sizes are {dict(sorted(batch_counts.items()))}, expected {EXPECTED_BATCH_TARGET_SIZES}")
    category_counts = Counter(row[4] for row in target_rows if len(row) == len(TARGET_HEADER))
    if category_counts != Counter(EXPECTED_CATEGORY_COUNTS):
        fail(failures, "target category distribution does not match the documented exact distribution")
    platform_counts = Counter(row[5] for row in target_rows if len(row) == len(TARGET_HEADER))
    if platform_counts != Counter(EXPECTED_PLATFORM_COUNTS):
        fail(failures, "target platform distribution does not match the documented exact distribution")

    target_index_seen = set()
    target_meta = {}
    for row_number, row in enumerate(target_rows, 2):
        if len(row) != len(TARGET_HEADER):
            fail(failures, f"target snapshot line {row_number}: {len(row)} columns")
            continue
        index_text, batch, name, source_name, category, platform, homepage, background_class, if_populated, dual_fact, background_ref = row
        try:
            index = int(index_text)
        except ValueError:
            fail(failures, f"target {name} has non-integer target index {index_text!r}")
            continue
        target_index_seen.add(index)
        target_meta[name] = (index, batch, category, platform)
        entry = entries.get(name)
        if entry is None:
            fail(failures, f"target {name} is not a process entry in core-entries.tsv")
        elif (source_name, category, platform, homepage) != (
            entry["source_name"], entry["category"], entry["platform"], entry["homepage_url"]
        ):
            fail(failures, f"target {name} metadata does not match core-entries.tsv")
        current = current_by_name.get(name)
        if current is None:
            if (background_class, if_populated, dual_fact, background_ref) != ("", "false", "", ""):
                fail(failures, f"unpopulated target {name} outcome facts are not empty in the snapshot")
        else:
            expected_if = "true" if current[1] else "false"
            if (background_class, if_populated, dual_fact, background_ref) != (
                current[4], expected_if, current[7], current[6]
            ):
                fail(failures, f"target {name} outcome facts do not match core-entry-profile.tsv")
    if target_index_seen != set(range(1, EXPECTED_TARGET_ROWS + 1)):
        fail(failures, "target indexes are not exactly 1..426")

    frozen_rows = []
    for batch_index, path in enumerate(batch_paths, 1):
        header, lines = read_raw_tsv_rows(path)
        if header != "\t".join(PROFILE_HEADER):
            fail(failures, f"{path.name} does not use the exact profile header")
        expected_size = EXPECTED_BATCH_ROW_COUNTS[str(batch_index)]
        if len(lines) != expected_size:
            fail(failures, f"{path.name} has {len(lines)} rows, expected {expected_size}")
        frozen_rows.extend(lines)
    expected_new_lines = []
    pre_name_set = set(pre_by_name)
    for line in raw_profile_lines:
        if line.split("\t", 1)[0].strip().lower() not in pre_name_set:
            expected_new_lines.append(line)
    if frozen_rows != sorted(expected_new_lines, key=lambda line: line.split("\t", 1)[0]):
        fail(failures, "frozen batch rows are not exactly the sorted current profile additions")

    new_rows = [current_by_name[name] for name in new_names]
    background_counts = Counter(row[4] for row in new_rows)
    if background_counts != Counter(EXPECTED_BACKGROUND_CLASSES):
        fail(failures, f"new background-class distribution is {dict(sorted(background_counts.items()))}")
    if sum(bool(row[1]) for row in new_rows) != EXPECTED_NEW_IF_BLOCKED:
        fail(failures, "new if_blocked count does not match the documented exact count")
    if sum(bool(row[1]) for row in profile_rows if len(row) == 10) != EXPECTED_TOTAL_IF_BLOCKED:
        fail(failures, "total if_blocked count does not match the documented exact count")
    if sum(row[7] == "true" for row in new_rows) != EXPECTED_NEW_DUAL_USE_TRUE:
        fail(failures, "new dual_use=true count does not match the documented exact count")
    if sum(bool(row[7]) for row in profile_rows if len(row) == 10) != EXPECTED_TOTAL_DUAL_USE_FACTS:
        fail(failures, "total dual_use fact count does not match the documented exact count")

    for name in new_names:
        row = current_by_name[name]
        if row[4] not in BACKGROUND_CLASSES:
            fail(failures, f"target {name} has invalid or empty background_class {row[4]!r}")
        if not optional_fact_shape(row[1], row[2], row[3]):
            fail(failures, f"target {name} has malformed optional if_blocked fact/source shape")
        if not optional_fact_shape(row[4], row[5], row[6]):
            fail(failures, f"target {name} has malformed background_class fact/source shape")
        if row[7] and row[7] not in {"true", "false"}:
            fail(failures, f"target {name} has invalid dual_use literal {row[7]!r}")
        if row[7] and not optional_fact_shape(row[7], row[8], row[9]):
            fail(failures, f"target {name} has malformed dual_use fact/source shape")
        if row[1]:
            if not 1 <= len(row[1]) <= 120:
                fail(failures, f"target {name} if_blocked length is outside 1..120")
            words = {part.strip(".,;:!?()[]{}\"'").lower() for part in row[1].split()}
            forbidden = sorted(words & ADVICE_OR_VERDICT_WORDS)
            if forbidden:
                fail(failures, f"target {name} if_blocked contains lint-risk words {forbidden}")

    if len(unpopulated_rows) != EXPECTED_UNPOPULATED_RECORDS:
        fail(failures, f"unpopulated list has {len(unpopulated_rows)} records, expected {EXPECTED_UNPOPULATED_RECORDS}")
    unpopulated_fact_counts = Counter(row[2] for row in unpopulated_rows if len(row) == len(UNPOPULATED_HEADER))
    if unpopulated_fact_counts != Counter({"if_blocked": EXPECTED_UNPOPULATED_IF_BLOCKED, "dual_use": EXPECTED_UNPOPULATED_DUAL_USE, "background_class": EXPECTED_UNPOPULATED_BACKGROUND_CLASS}):
        fail(failures, f"unpopulated fact counts are {dict(unpopulated_fact_counts)}")
    unpopulated_keys = set()
    dual_use_target_count = 0
    for row_number, row in enumerate(unpopulated_rows, 2):
        if len(row) != len(UNPOPULATED_HEADER):
            fail(failures, f"unpopulated list line {row_number}: {len(row)} columns")
            continue
        index_text, batch, fact_type, name, category, platform, skip_code, reason = row
        key = (fact_type, name)
        if key in unpopulated_keys:
            fail(failures, f"duplicate unpopulated record {key}")
        unpopulated_keys.add(key)
        meta = target_meta.get(name)
        if meta is None or (int(index_text), batch, category, platform) != meta:
            fail(failures, f"unpopulated record {key} does not match target metadata")
        if fact_type == "background_class" and skip_code != "no-process-specific-official-evidence":
            fail(failures, f"unpopulated background_class record for {name} has wrong skip code")
        if fact_type == "if_blocked" and skip_code != "no-official-network-loss-effect-evidence":
            fail(failures, f"unpopulated if_blocked record for {name} has wrong skip code")
        if fact_type == "dual_use" and skip_code != "no-official-admin-testing-dual-use-fact":
            fail(failures, f"unpopulated dual_use record for {name} has wrong skip code")
        if not reason:
            fail(failures, f"unpopulated record {key} lacks a reason")

    for name in target_names:
        current = current_by_name.get(name, ("",) * 10)
        category = entries[name]["category"]
        if not current[4] and ("background_class", name) not in unpopulated_keys:
            fail(failures, f"target {name} lacks background_class without an unpopulated record")
        if current[4] and ("background_class", name) in unpopulated_keys:
            fail(failures, f"target {name} is both background_class-populated and unpopulated")
        if category in DUAL_USE_CATEGORIES:
            dual_use_target_count += 1
            if not current[7] and ("dual_use", name) not in unpopulated_keys:
                fail(failures, f"dual-use target {name} is neither populated nor in the unpopulated list")
            if current[7] and ("dual_use", name) in unpopulated_keys:
                fail(failures, f"dual-use target {name} is both populated and unpopulated")
        elif not current[7]:
            if ("dual_use", name) in unpopulated_keys:
                fail(failures, f"non-dual-use-category target {name} has an unexpected dual-use skip record")
        if not current[1] and ("if_blocked", name) not in unpopulated_keys:
            fail(failures, f"target {name} lacks if_blocked without an unpopulated record")
        if current[1] and ("if_blocked", name) in unpopulated_keys:
            fail(failures, f"target {name} is both if_blocked-populated and unpopulated")
    if dual_use_target_count != EXPECTED_DUAL_USE_TARGETS:
        fail(failures, f"dual-use target count is {dual_use_target_count}, expected {EXPECTED_DUAL_USE_TARGETS}")

    try:
        conn = sqlite3.connect(f"file:{CATALOG}?mode=ro", uri=True)
        sqlite_count = conn.execute("SELECT COUNT(*) FROM entry_profile").fetchone()[0]
        sqlite_dual = conn.execute(
            "SELECT COUNT(*) FROM entry_profile WHERE dual_use_source_type <> '' OR dual_use_source_ref <> '' OR dual_use <> 0"
        ).fetchone()[0]
        conn.close()
        if sqlite_count != EXPECTED_TOTAL_ROWS:
            fail(failures, f"catalog.sqlite entry_profile count is {sqlite_count}, expected {EXPECTED_TOTAL_ROWS}")
        if sqlite_dual != EXPECTED_TOTAL_DUAL_USE_FACTS:
            fail(failures, f"catalog.sqlite dual-use fact count is {sqlite_dual}, expected {EXPECTED_TOTAL_DUAL_USE_FACTS}")
    except sqlite3.Error as error:
        fail(failures, f"cannot inspect catalog.sqlite entry_profile table read-only: {error}")

    report_text = REPORT.read_text(encoding="utf-8")
    for marker in (
        "| original target entries | 426 |",
        "`docs/cat05-unpopulated.tsv`",
        "| total entry profiles after CAT05 | 611 |",
        "| new factual `if_blocked` lines | 226 |",
        "| new `dual_use=true` facts | 27 |",
        "| unpopulated fact records | 414 |",
    ):
        if marker not in report_text:
            fail(failures, f"CAT05 report lacks exact marker {marker!r}")

    if failures:
        for message in failures:
            print(f"FAIL: {message}", file=sys.stderr)
        return 1
    print(
        "cat05-profile-facts: targets=426 batches=47x8+50 profiles=611 "
        "new_background=311 new_if_blocked=226 total_if_blocked=445 "
        "new_dual_use_true=27 unpopulated_records=414 frozen_batches=exact"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
