#!/usr/bin/env python3
"""Read-only CAT06 identifier coverage, frozen-batch, evidence, and artifact gate."""

import csv
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGETS = ROOT / "docs/cat06-target-snapshot.tsv"
SKIPPED = ROOT / "docs/cat06-skipped.tsv"
EVIDENCE = ROOT / "docs/cat06-identifier-evidence.tsv"
ENTRIES = ROOT / "catalog-sources/core-entries.tsv"
ALIASES = ROOT / "catalog-sources/core-process-aliases.tsv"
IDENTIFIERS = ROOT / "catalog-sources/core-identifiers.tsv"
COVERAGE = ROOT / "catalog-sources/coverage-names.tsv"
REPORT = ROOT / "docs/catalog-cat06-identifier-coverage-report.md"
DECISIONS = ROOT / "docs/catalog-decisions.md"
CONTRIBUTING = ROOT / "docs/catalog-contributing.md"
FINAL_REPORT = ROOT / "docs/catalog-final-report.md"
HANDOVER = ROOT / "HANDOVER.md"
CATALOG = ROOT / "crates/snm-app/assets/catalog.sqlite"
FINAL_GATE = ROOT / ".devin/check-catalog-final.sh"
VERIFY = ROOT / ".devin/verify-task.sh"
README = ROOT / ".devin/README.md"
CORE_PATH_RS = ROOT / "crates/snm-core/src/catalog_path.rs"
CATALOG_RS = ROOT / "crates/snm-app/src/catalog.rs"
BUILDER_RS = ROOT / "crates/snm-app/src/bin/catalog-builder.rs"
FROZEN_DIR = ROOT / ".devin/task-inputs/catalog/cat06"
PRE_IDENTIFIERS = FROZEN_DIR / "pre-cat06-identifiers.expected.tsv"
PRE_COVERAGE = FROZEN_DIR / "pre-cat06-coverage-names.expected.tsv"

TARGET_HEADER = [
    "target_index", "batch", "entry_name", "category", "platform", "target_gaps",
    "outcome", "added_identifiers", "skip_code", "reason",
]
SKIP_HEADER = ["entry_name", "target_gap", "skip_code", "reason"]
EVIDENCE_HEADER = [
    "entry_name", "id_type", "value", "protocol", "platform",
    "evidence_type", "source_ref", "evidence_detail",
]
IDENTIFIER_HEADER = ["entry_name", "id_type", "value", "protocol", "platform"]
COVERAGE_HEADER = ["platform", "app_name", "exe_name_or_bundle_id", "expected_display_name"]
ALIAS_HEADER = ["alias", "entry_name", "platform"]

EXPECTED_TARGET_ROWS = 544
EXPECTED_PROCESS_ENTRIES = 725
EXPECTED_PRE_IDENTIFIERS = 2290
EXPECTED_IDENTIFIERS = 2448
EXPECTED_PRE_COVERAGE = 1131
EXPECTED_COVERAGE = 1289
EXPECTED_ADDITIONS = 158
EXPECTED_DISTINCT_ADDED_ENTRIES = 154
EXPECTED_SKIP_RECORDS = 435
EXPECTED_SQLITE_IDENTIFIERS = 64302
EXPECTED_BATCH_TARGET_SIZES = {str(i): 46 for i in range(1, 11)} | {"11": 42, "12": 42}
EXPECTED_BATCH_ROW_COUNTS = {
    "1": 17, "2": 7, "3": 8, "4": 23, "5": 21, "6": 21,
    "7": 6, "8": 9, "9": 13, "10": 10, "11": 12, "12": 11,
}
EXPECTED_TARGET_PLATFORMS = {"any": 319, "linux": 108, "macos": 80, "windows": 37}
EXPECTED_TARGET_CATEGORIES = {
    "audio-video": 5, "backup": 6, "cloud-sync": 16, "collaboration": 3,
    "communication": 12, "containers": 2, "creative": 6, "desktop": 19,
    "desktop-integration": 38, "development": 51, "drivers": 10, "email": 14,
    "file-management": 5, "file-sharing": 16, "file-transfer": 8, "gaming": 16,
    "logging": 10, "network-discovery": 1, "network-tools": 45, "networking": 28,
    "notifications": 1, "office": 6, "operating-system": 3, "password-manager": 7,
    "privacy": 4, "productivity": 20, "remote-access": 28, "runtime": 1,
    "security": 53, "session-management": 5, "software-management": 8,
    "storage": 3, "streaming-media": 14, "system-management": 27, "telemetry": 4,
    "time-synchronization": 1, "update": 14, "user-management": 1,
    "virtualization": 9, "vpn": 12, "web-browser": 12,
}
EXPECTED_GAP_COUNTS = {
    "macos-process": 319,
    "single-identifier": 151,
    "linux-unit-or-path": 108,
    "macos-bundle": 76,
    "windows-service-or-path": 37,
}
EXPECTED_RESOLVED_GAPS = {
    "macos-process": 33,
    "single-identifier": 117,
    "linux-unit-or-path": 101,
    "macos-bundle": 0,
    "windows-service-or-path": 5,
}
EXPECTED_OUTCOMES = {"skipped": 356, "enriched": 139, "represented": 34, "partial": 15}
EXPECTED_SKIP_COUNTS = {
    "already-represented-by-normalized-exe-name": 35,
    "app-daemon-identity-mismatch": 2,
    "no-app-bundle-manifest-evidence": 76,
    "no-exact-service-or-protected-path-evidence": 35,
    "no-inspectable-macos-app-evidence": 263,
    "no-reviewed-package-file-list": 7,
    "no-second-identifier-evidence": 4,
    "outside-protected-path-boundary": 1,
    "script-or-interpreter-entry": 8,
    "separate-catalog-process-entry": 1,
    "separate-catalog-service-entry": 3,
}
EXPECTED_ADDITION_TYPES = {
    ("linux", "exe_path"): 112,
    ("linux", "exe_name"): 1,
    ("macos", "exe_name"): 33,
    ("macos", "bundle_id"): 6,
    ("windows", "win_service"): 4,
    ("windows", "exe_path"): 2,
}
EXPECTED_EVIDENCE_TYPES = {"package-file-list": 113, "app-manifest": 39, "official-doc": 6}
EXPECTED_NO_PINNED = {"chromium", "istat-menus", "lastpass", "resilio-sync", "viber"}
EXPECTED_ARCH_SPECIFIC = {"kio-workers", "plasma-discover-notifier", "webkitgtk-network-process"}
EXPECTED_WINDOWS_REFS = {
    ("compattelrunner", "exe_path", r"C:\Windows\System32\CompatTelRunner.exe"):
        "https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/wubr-troubleshooting-device-config-using-script",
    ("msmpeng", "win_service", "MdCoreSvc"):
        "https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-windows",
    ("officeclicktorun", "win_service", "ClickToRunSvc"):
        "https://learn.microsoft.com/en-us/troubleshoot/microsoft-365-apps/office-suite-issues/error-when-starting-apps",
    ("riot-vanguard", "win_service", "vgc"):
        "https://support-valorant.riotgames.com/hc/en-us/articles/45612222649619-How-to-Perform-Clean-Boot",
    ("wsl", "win_service", "WSLService"):
        "https://learn.microsoft.com/en-us/windows/wsl/faq",
    ("wsl", "exe_path", r"C:\Windows\System32\wsl.exe"):
        "https://learn.microsoft.com/en-us/windows/wsl/opensource",
}
STRUCTURAL_CODES = {"already-represented-by-normalized-exe-name", "separate-catalog-service-entry"}
LINUX_ROOTS = (
    "/usr/bin", "/usr/sbin", "/usr/libexec", "/usr/lib", "/usr/games",
    "/bin", "/sbin", "/lib", "/lib64", "/libexec",
)


def fail(failures, message):
    failures.append(message)


def read_tsv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.reader(handle, delimiter="\t"))
    return rows[0] if rows else [], rows[1:]


def collapse_slashes(value):
    out = []
    last = False
    for ch in value:
        if ch == "/":
            if not last:
                out.append(ch)
            last = True
        else:
            out.append(ch)
            last = False
    return "".join(out)


def normalize_exe_path(platform, value):
    value = value.strip()
    if platform.lower() == "windows":
        value = value.replace("\\", "/")
        for prefix in ("//?/", "//./"):
            if value.startswith(prefix):
                value = value[len(prefix):]
        return collapse_slashes(value).lower()
    return collapse_slashes(value)


def normalize_identifier(kind, value, platform):
    if kind in {"exe_name", "win_service", "bundle_id", "domain", "domain_suffix"}:
        return value.strip().rstrip(".").lower()
    if kind == "exe_path":
        return normalize_exe_path(platform, value)
    return value.strip()


def protected_path(platform, value):
    parts = value.split("/")
    if any(part in {".", ".."} for part in parts) or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return False
    platform = platform.lower()
    if platform == "macos":
        if not value.startswith("/"):
            return False
        return any(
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
    if platform == "linux":
        if not value.startswith("/"):
            return False
        return any(
            value.startswith(directory + "/") and len(value) > len(directory) + 1
            for directory in LINUX_ROOTS
        )
    return False


def valid_https_ref(value):
    return (
        len(value) <= 500
        and value.lower().startswith("https://")
        and bool(value[8:].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0])
        and not any(ch.isspace() or ord(ch) < 32 for ch in value)
    )


def row_counter(rows):
    return Counter(tuple(row) for row in rows)


def main():
    failures = []
    batch_paths = [FROZEN_DIR / f"batch{index}.expected.tsv" for index in range(1, 13)]
    required = [
        TARGETS, SKIPPED, EVIDENCE, ENTRIES, ALIASES, IDENTIFIERS, COVERAGE,
        REPORT, DECISIONS, CONTRIBUTING, FINAL_REPORT, HANDOVER, CATALOG,
        FINAL_GATE, VERIFY, README, CORE_PATH_RS, CATALOG_RS, BUILDER_RS,
        PRE_IDENTIFIERS, PRE_COVERAGE, *batch_paths,
    ]
    for path in required:
        if not path.is_file():
            fail(failures, f"missing required CAT06 artifact {path.relative_to(ROOT)}")
    if failures:
        for message in failures:
            print(f"FAIL: {message}", file=sys.stderr)
        return 1

    target_header, target_rows = read_tsv(TARGETS)
    skip_header, skip_rows = read_tsv(SKIPPED)
    evidence_header, evidence_rows = read_tsv(EVIDENCE)
    entry_header, entry_rows = read_tsv(ENTRIES)
    alias_header, alias_rows = read_tsv(ALIASES)
    identifier_header, identifier_rows = read_tsv(IDENTIFIERS)
    coverage_header, coverage_rows = read_tsv(COVERAGE)
    pre_identifier_header, pre_identifier_rows = read_tsv(PRE_IDENTIFIERS)
    pre_coverage_header, pre_coverage_rows = read_tsv(PRE_COVERAGE)

    if target_header != TARGET_HEADER:
        fail(failures, f"target snapshot header is {target_header!r}")
    if skip_header != SKIP_HEADER:
        fail(failures, f"skip outcome header is {skip_header!r}")
    if evidence_header != EVIDENCE_HEADER:
        fail(failures, f"evidence header is {evidence_header!r}")
    if identifier_header != IDENTIFIER_HEADER or pre_identifier_header != IDENTIFIER_HEADER:
        fail(failures, "identifier or pre-CAT06 identifier header is not exact")
    if coverage_header != COVERAGE_HEADER or pre_coverage_header != COVERAGE_HEADER:
        fail(failures, "coverage or pre-CAT06 coverage header is not exact")
    if alias_header != ALIAS_HEADER:
        fail(failures, f"process-alias header is {alias_header!r}")
    for path in (TARGETS, SKIPPED, EVIDENCE, IDENTIFIERS, COVERAGE, PRE_IDENTIFIERS, PRE_COVERAGE):
        if b"\r" in path.read_bytes():
            fail(failures, f"{path.relative_to(ROOT)} contains CR characters")

    entries = {}
    process_platform_counts = Counter()
    try:
        idx = {name: entry_header.index(name) for name in ("kind", "platform", "name", "display_name", "category")}
        for row in entry_rows:
            if len(row) == len(entry_header) and row[idx["kind"]] == "process":
                name = row[idx["name"]].strip().lower()
                entries[name] = {
                    "platform": row[idx["platform"]],
                    "display_name": row[idx["display_name"]],
                    "category": row[idx["category"]],
                }
                process_platform_counts[row[idx["platform"]]] += 1
    except ValueError as error:
        fail(failures, f"core-entries.tsv missing required column: {error}")
    if len(entries) != EXPECTED_PROCESS_ENTRIES:
        fail(failures, f"process entry count is {len(entries)}, expected {EXPECTED_PROCESS_ENTRIES}")
    if process_platform_counts != Counter({"any": 356, "linux": 178, "macos": 104, "windows": 87}):
        fail(failures, f"process platform distribution changed unexpectedly: {dict(process_platform_counts)}")

    if len(pre_identifier_rows) != EXPECTED_PRE_IDENTIFIERS:
        fail(failures, f"pre-CAT06 identifiers={len(pre_identifier_rows)}, expected {EXPECTED_PRE_IDENTIFIERS}")
    if len(identifier_rows) != EXPECTED_IDENTIFIERS:
        fail(failures, f"current identifiers={len(identifier_rows)}, expected {EXPECTED_IDENTIFIERS}")
    if len(pre_coverage_rows) != EXPECTED_PRE_COVERAGE:
        fail(failures, f"pre-CAT06 coverage rows={len(pre_coverage_rows)}, expected {EXPECTED_PRE_COVERAGE}")
    if len(coverage_rows) != EXPECTED_COVERAGE:
        fail(failures, f"current coverage rows={len(coverage_rows)}, expected {EXPECTED_COVERAGE}")
    if identifier_rows[:len(pre_identifier_rows)] != pre_identifier_rows:
        fail(failures, "current core identifiers do not preserve the exact pre-CAT06 row prefix")
    if coverage_rows[:len(pre_coverage_rows)] != pre_coverage_rows:
        fail(failures, "current coverage rows do not preserve the exact pre-CAT06 row prefix")

    for label, rows, width in (
        ("core identifiers", identifier_rows, 5),
        ("pre-CAT06 identifiers", pre_identifier_rows, 5),
        ("coverage", coverage_rows, 4),
        ("pre-CAT06 coverage", pre_coverage_rows, 4),
        ("evidence", evidence_rows, 8),
        ("target snapshot", target_rows, 10),
        ("skip outcomes", skip_rows, 4),
    ):
        bad = [line for line, row in enumerate(rows, 2) if len(row) != width]
        if bad:
            fail(failures, f"{label} has malformed row widths at lines {bad[:8]}")

    # Reproduce the frozen target union from pre-CAT06 process data. Aliases are
    # counted because the builder stores them in the runtime identifier inventory
    # as process_alias rows.
    pre_ids = defaultdict(list)
    pre_linux_exe_names = defaultdict(set)
    for row in pre_identifier_rows:
        if len(row) == 5:
            owner = row[0].strip().lower()
            pre_ids[owner].append(row)
            if row[1] == "exe_name" and row[4] in {"linux", "any"}:
                pre_linux_exe_names[owner].add(row[2].strip().lower())
    for row in alias_rows:
        if len(row) == 3:
            pre_ids[row[1].strip().lower()].append(("alias", "process_alias", row[0], "", row[2]))
    mac_bundle_missing = {
        name for name, entry in entries.items()
        if entry["platform"] == "macos" and not any(row[1] == "bundle_id" for row in pre_ids[name])
    }
    mac_process_missing = {
        name for name, entry in entries.items()
        if entry["platform"] == "any" and not any(row[1] == "exe_name" and row[4] == "macos" for row in pre_ids[name])
    }
    linux_missing = {
        name for name, entry in entries.items()
        if entry["platform"] == "linux" and not any(row[1] in {"systemd_unit", "exe_path"} for row in pre_ids[name])
    }
    windows_missing = {
        name for name, entry in entries.items()
        if entry["platform"] == "windows" and not any(row[1] in {"win_service", "exe_path"} for row in pre_ids[name])
    }
    single_identifier = {name for name in entries if len(pre_ids[name]) == 1}
    reproduced_targets = sorted(mac_bundle_missing | mac_process_missing | linux_missing | windows_missing | single_identifier)
    snapshot_names = [row[2] for row in target_rows if len(row) == 10]
    if len(target_rows) != EXPECTED_TARGET_ROWS:
        fail(failures, f"target snapshot has {len(target_rows)} rows, expected {EXPECTED_TARGET_ROWS}")
    if snapshot_names != reproduced_targets:
        missing = sorted(set(reproduced_targets) - set(snapshot_names))
        extra = sorted(set(snapshot_names) - set(reproduced_targets))
        fail(failures, f"target snapshot is not the reproduced pre-CAT06 target union; missing={missing[:5]} extra={extra[:5]}")

    expected_gaps = {}
    for name in reproduced_targets:
        gaps = []
        if name in mac_bundle_missing:
            gaps.append("macos-bundle")
        if name in mac_process_missing:
            gaps.append("macos-process")
        if name in linux_missing:
            gaps.append("linux-unit-or-path")
        if name in windows_missing:
            gaps.append("windows-service-or-path")
        if name in single_identifier:
            gaps.append("single-identifier")
        expected_gaps[name] = gaps

    batch_by_position = {}
    position = 1
    for batch, size in EXPECTED_BATCH_TARGET_SIZES.items():
        for _ in range(size):
            batch_by_position[position] = batch
            position += 1
    target_meta = {}
    for position, row in enumerate(target_rows, 1):
        if len(row) != 10:
            continue
        index, batch, name, category, platform, gaps_text, outcome, added_text, code, reason = row
        entry = entries.get(name)
        if index != str(position):
            fail(failures, f"target row {position} index is {index}")
        if batch != batch_by_position.get(position):
            fail(failures, f"target {name} batch is {batch}, expected {batch_by_position.get(position)}")
        if entry is None:
            fail(failures, f"target {name} is not a process entry")
        else:
            if category != entry["category"] or platform != entry["platform"]:
                fail(failures, f"target {name} metadata does not match core-entries.tsv")
        gaps = gaps_text.split("|") if gaps_text else []
        if gaps != expected_gaps.get(name):
            fail(failures, f"target {name} gaps {gaps!r} do not equal reproduced gaps {expected_gaps.get(name)!r}")
        if outcome not in EXPECTED_OUTCOMES:
            fail(failures, f"target {name} uses unknown outcome {outcome}")
        target_meta[name] = {
            "batch": batch, "gaps": gaps, "outcome": outcome,
            "added_text": added_text, "code": code, "reason": reason,
        }

    if Counter(row[4] for row in target_rows if len(row) == 10) != Counter(EXPECTED_TARGET_PLATFORMS):
        fail(failures, "target platform distribution does not match the exact frozen distribution")
    if Counter(row[3] for row in target_rows if len(row) == 10) != Counter(EXPECTED_TARGET_CATEGORIES):
        fail(failures, "target category distribution does not match the exact frozen distribution")
    gap_counts = Counter(gap for row in target_rows if len(row) == 10 for gap in row[5].split("|"))
    if gap_counts != Counter(EXPECTED_GAP_COUNTS):
        fail(failures, f"target gap distribution {dict(gap_counts)} does not match expected counts")
    outcome_counts = Counter(row[6] for row in target_rows if len(row) == 10)
    if outcome_counts != Counter(EXPECTED_OUTCOMES):
        fail(failures, f"target outcome distribution {dict(outcome_counts)} does not match expected counts")

    # Validate evidence shape, exact batch manifests, and exact source-row addition multiset.
    if len(evidence_rows) != EXPECTED_ADDITIONS:
        fail(failures, f"evidence rows={len(evidence_rows)}, expected {EXPECTED_ADDITIONS}")
    evidence_tuples = []
    evidence_by_entry = defaultdict(list)
    additive_linux_exe_names = defaultdict(set)
    for row in evidence_rows:
        if len(row) == 8 and row[1] == "exe_name" and row[4] in {"linux", "any"}:
            additive_linux_exe_names[row[0]].add(row[2].strip().lower())
    for line, row in enumerate(evidence_rows, 2):
        if len(row) != 8:
            continue
        name, kind, value, protocol, platform, evidence_type, source_ref, detail = row
        evidence_tuples.append((name, kind, value, protocol, platform))
        evidence_by_entry[name].append(row)
        if name not in target_meta:
            fail(failures, f"evidence line {line}: {name} is not a CAT06 target")
        if name not in entries:
            fail(failures, f"evidence line {line}: {name} is not a process entry")
        if protocol:
            fail(failures, f"evidence line {line}: CAT06 rows must have an empty protocol")
        if (platform, kind) not in EXPECTED_ADDITION_TYPES:
            fail(failures, f"evidence line {line}: unsupported CAT06 platform/type {(platform, kind)}")
        if evidence_type not in EXPECTED_EVIDENCE_TYPES:
            fail(failures, f"evidence line {line}: unsupported evidence type {evidence_type}")
        if not valid_https_ref(source_ref):
            fail(failures, f"evidence line {line}: malformed HTTPS source_ref")
        if len(detail.strip()) < 30:
            fail(failures, f"evidence line {line}: evidence detail is too short")
        if platform != "windows" and "\\" in value:
            fail(failures, f"evidence line {line}: non-Windows value contains a backslash")
        if kind == "exe_path":
            normalized = normalize_identifier(kind, value, platform)
            if not protected_path(platform, normalized):
                fail(failures, f"evidence line {line}: unprotected path {normalized}")
            if platform == "linux":
                basename = normalized.rsplit("/", 1)[-1].lower()
                known_names = pre_linux_exe_names.get(name, set()) | additive_linux_exe_names.get(name, set())
                if basename not in known_names:
                    fail(failures, f"evidence line {line}: Linux path basename {basename} is not an executable identifier for {name}")
        entry_platform = entries.get(name, {}).get("platform")
        if platform == "linux" and entry_platform not in {"linux", "any"}:
            fail(failures, f"evidence line {line}: Linux row for incompatible entry platform {entry_platform}")
        if platform == "macos" and entry_platform not in {"macos", "any"}:
            fail(failures, f"evidence line {line}: macOS row for incompatible entry platform {entry_platform}")
        if platform == "windows" and entry_platform not in {"windows", "any"}:
            fail(failures, f"evidence line {line}: Windows row for incompatible entry platform {entry_platform}")
    if len(set(evidence_tuples)) != len(evidence_tuples):
        fail(failures, "evidence manifest contains duplicate identifier rows")
    if Counter((row[4], row[1]) for row in evidence_rows if len(row) == 8) != Counter(EXPECTED_ADDITION_TYPES):
        fail(failures, "additive platform/type distribution does not match exact CAT06 counts")
    if Counter(row[5] for row in evidence_rows if len(row) == 8) != Counter(EXPECTED_EVIDENCE_TYPES):
        fail(failures, "evidence-type distribution does not match exact CAT06 counts")
    if len(evidence_by_entry) != EXPECTED_DISTINCT_ADDED_ENTRIES:
        fail(failures, f"distinct additive entries={len(evidence_by_entry)}, expected {EXPECTED_DISTINCT_ADDED_ENTRIES}")
    multi = sorted((name, len(rows)) for name, rows in evidence_by_entry.items() if len(rows) != 1)
    if multi != [("gnome-session", 2), ("qbittorrent", 2), ("the-unarchiver", 2), ("wsl", 2)]:
        fail(failures, f"multi-row additive entries are {multi!r}")

    batch_row_counts = Counter()
    frozen_rows = []
    for batch in range(1, 13):
        header, rows = read_tsv(FROZEN_DIR / f"batch{batch}.expected.tsv")
        if header != IDENTIFIER_HEADER:
            fail(failures, f"batch{batch}.expected.tsv header is not exact")
        if len(rows) != EXPECTED_BATCH_ROW_COUNTS[str(batch)]:
            fail(failures, f"batch{batch}.expected.tsv has {len(rows)} rows")
        batch_row_counts[str(batch)] = len(rows)
        for row in rows:
            if len(row) != 5:
                fail(failures, f"batch{batch}.expected.tsv has malformed row {row!r}")
                continue
            frozen_rows.append((str(batch), tuple(row)))
    if batch_row_counts != Counter(EXPECTED_BATCH_ROW_COUNTS):
        fail(failures, "frozen batch row-count distribution mismatch")
    expected_frozen = []
    for row in evidence_rows:
        if len(row) == 8:
            expected_frozen.append((target_meta[row[0]]["batch"], tuple(row[:5])))
    if Counter(expected_frozen) != Counter(frozen_rows):
        fail(failures, "frozen batch manifests are not exactly the evidence rows assigned by the target snapshot")
    frozen_identifiers = [tuple(row) for _, row in frozen_rows]
    if row_counter(identifier_rows) != row_counter(pre_identifier_rows) + Counter(frozen_identifiers):
        fail(failures, "current core identifiers are not exactly pre-CAT06 rows plus frozen CAT06 batch rows")
    if Counter(frozen_identifiers) != Counter(evidence_tuples):
        fail(failures, "frozen rows and evidence rows differ as identifier multisets")

    # Coverage rows are exact pre-CAT06 rows plus one positive row per additive identifier.
    coverage_additions = []
    for row in evidence_rows:
        if len(row) == 8:
            display = entries[row[0]]["display_name"]
            coverage_additions.append((row[4], row[0], row[2], display))
    if row_counter(coverage_rows) != row_counter(pre_coverage_rows) + Counter(coverage_additions):
        fail(failures, "coverage-names.tsv is not exactly pre-CAT06 rows plus one positive row per CAT06 identifier")
    coverage_keys = Counter(tuple(row[:3]) for row in coverage_rows if len(row) == 4)
    if any(count != 1 for count in coverage_keys.values()):
        fail(failures, "coverage-names.tsv contains duplicate platform/app/identifier keys")

    # Validate outcome logic and exact unresolved-gap skip coverage.
    expected_skip_pairs = Counter()
    resolved_gap_counts = Counter()
    for name, meta in target_meta.items():
        rows = evidence_by_entry.get(name, [])
        added_text = ";".join(f"{row[1]}:{row[2]}" for row in sorted(rows, key=lambda item: (item[1], item[2])))
        if added_text != meta["added_text"]:
            fail(failures, f"target {name} added-identifiers text does not match evidence rows")
        unresolved = []
        for gap in meta["gaps"]:
            resolved = False
            if gap == "linux-unit-or-path":
                resolved = any(row[4] == "linux" and row[1] in {"systemd_unit", "exe_path"} for row in rows)
            elif gap == "windows-service-or-path":
                resolved = any(row[4] == "windows" and row[1] in {"win_service", "exe_path"} for row in rows)
            elif gap == "macos-bundle":
                resolved = any(row[1] == "bundle_id" for row in rows)
            elif gap == "macos-process":
                resolved = any(row[4] == "macos" and row[1] == "exe_name" for row in rows)
            elif gap == "single-identifier":
                resolved = bool(rows)
            if resolved:
                resolved_gap_counts[gap] += 1
            else:
                unresolved.append(gap)
                expected_skip_pairs[(name, gap)] += 1
        if rows and not unresolved and meta["outcome"] != "enriched":
            fail(failures, f"target {name} should be enriched, got {meta['outcome']}")
        if rows and unresolved and meta["outcome"] != "partial":
            fail(failures, f"target {name} should be partial, got {meta['outcome']}")
        if not rows and meta["outcome"] in {"enriched", "partial"}:
            fail(failures, f"target {name} claims rows without evidence rows")
        if not rows and meta["outcome"] == "represented" and meta["code"] not in STRUCTURAL_CODES:
            fail(failures, f"target {name} represented outcome lacks a structural skip code")
        if not rows and meta["outcome"] == "skipped" and meta["code"] in STRUCTURAL_CODES:
            fail(failures, f"target {name} structural code is mislabeled as skipped")
        if meta["outcome"] in {"skipped", "represented", "partial"}:
            if not meta["code"] or len(meta["reason"].strip()) < 30:
                fail(failures, f"target {name} lacks a precise coded outcome reason")
        elif meta["code"] or meta["reason"]:
            fail(failures, f"enriched target {name} unexpectedly carries a skip code/reason")
    if resolved_gap_counts != Counter(EXPECTED_RESOLVED_GAPS):
        fail(failures, f"resolved gap counts {dict(resolved_gap_counts)} do not match exact expected counts")

    actual_skip_pairs = Counter()
    skip_counts = Counter()
    for line, row in enumerate(skip_rows, 2):
        if len(row) != 4:
            continue
        name, gap, code, reason = row
        actual_skip_pairs[(name, gap)] += 1
        skip_counts[code] += 1
        if name not in target_meta:
            fail(failures, f"skip line {line}: {name} is not a CAT06 target")
        elif gap not in target_meta[name]["gaps"]:
            fail(failures, f"skip line {line}: {gap} is not a frozen gap for {name}")
        if code not in EXPECTED_SKIP_COUNTS:
            fail(failures, f"skip line {line}: unknown skip code {code}")
        if len(reason.strip()) < 30:
            fail(failures, f"skip line {line}: reason is not precise enough")
    if len(skip_rows) != EXPECTED_SKIP_RECORDS:
        fail(failures, f"skip outcome rows={len(skip_rows)}, expected {EXPECTED_SKIP_RECORDS}")
    if actual_skip_pairs != expected_skip_pairs:
        missing = sorted(expected_skip_pairs - actual_skip_pairs)
        extra = sorted(actual_skip_pairs - expected_skip_pairs)
        fail(failures, f"skip rows do not exactly cover unresolved target gaps; missing={missing[:5]} extra={extra[:5]}")
    if skip_counts != Counter(EXPECTED_SKIP_COUNTS):
        fail(failures, f"skip-code distribution {dict(sorted(skip_counts.items()))} does not match exact expected counts")

    # Evidence-source shape. These checks are intentionally offline and do not
    # treat retrieval of mutable web pages as part of the read-only gate.
    pinned_count = 0
    no_pinned = set()
    arch_specific = set()
    windows_refs = {}
    for line, row in enumerate(evidence_rows, 2):
        if len(row) != 8:
            continue
        name, kind, value, protocol, platform, evidence_type, source_ref, detail = row
        if evidence_type == "package-file-list":
            if not re.fullmatch(r"https://packages\.debian\.org/trixie/(amd64|all)/[^/]+/filelist", source_ref):
                fail(failures, f"evidence line {line}: malformed Debian package file-list source")
            if "Debian trixie" not in detail or value not in detail:
                fail(failures, f"evidence line {line}: Debian detail lacks release/path evidence")
            if "x86_64-linux-gnu" in value:
                arch_specific.add(name)
        elif evidence_type == "app-manifest":
            match = re.search(r"extracted .+ from sha256:([0-9a-f]{64}); (pinned-match|no-pinned-hash); cask https://github\.com/Homebrew/homebrew-cask/blob/[0-9a-f]{40}/Casks/", detail)
            if not match:
                fail(failures, f"evidence line {line}: malformed app-manifest extraction detail")
            elif match.group(2) == "pinned-match":
                pinned_count += 1
            else:
                no_pinned.add(name)
        elif evidence_type == "official-doc":
            windows_refs[(name, kind, value)] = source_ref
    if pinned_count != 34 or no_pinned != EXPECTED_NO_PINNED:
        fail(failures, f"app-manifest hash evidence is pinned={pinned_count}, no-pinned entries={sorted(no_pinned)}")
    if arch_specific != EXPECTED_ARCH_SPECIFIC:
        fail(failures, f"architecture-specific Linux path entries are {sorted(arch_specific)}")
    if windows_refs != EXPECTED_WINDOWS_REFS:
        fail(failures, "Windows official-document rows do not exactly match the frozen evidence references")

    # Full core-source collision and protected-path validation mirrors builder/final-gate semantics.
    owners = {}
    for line, row in enumerate(identifier_rows, 2):
        if len(row) != 5:
            continue
        name, kind, value, protocol, platform = row
        normalized = normalize_identifier(kind, value, platform)
        key = (kind, normalized)
        if key in owners:
            fail(failures, f"normalized collision at core-identifiers.tsv line {line}: {key} owned by {owners[key]} and {name.strip().lower()}")
        owners[key] = name.strip().lower()
        if kind == "exe_path" and not protected_path(platform, normalized):
            fail(failures, f"core-identifiers.tsv line {line}: unprotected {platform} path {normalized}")
        if platform == "windows" and kind == "exe_name" and not value.strip().lower().endswith(".exe"):
            fail(failures, f"core-identifiers.tsv line {line}: Windows executable lacks .exe")
    pre_keys = {
        (row[1], normalize_identifier(row[1], row[2], row[4]))
        for row in pre_identifier_rows if len(row) == 5
    }
    for row in evidence_rows:
        if len(row) == 8:
            key = (row[1], normalize_identifier(row[1], row[2], row[4]))
            if key in pre_keys:
                fail(failures, f"CAT06 row {row[0]} duplicates a pre-existing normalized identifier key {key}")

    # Generated-artifact validation. External verification intentionally rebuilds
    # the catalog before running this gate; the gate itself remains read-only.
    try:
        connection = sqlite3.connect(f"file:{CATALOG}?mode=ro", uri=True)
        try:
            sqlite_identifier_count = connection.execute("SELECT COUNT(*) FROM identifier").fetchone()[0]
            sqlite_rows = set()
            for db_name, kind, value, platform in connection.execute(
                "SELECT e.name,i.id_type,i.value,COALESCE(i.platform,'') FROM identifier i JOIN entry e ON e.id=i.entry_id"
            ):
                sqlite_rows.add((db_name, kind, value, platform))
        finally:
            connection.close()
    except sqlite3.Error as error:
        sqlite_identifier_count = None
        sqlite_rows = set()
        fail(failures, f"cannot inspect generated catalog identifiers: {error}")
    if sqlite_identifier_count != EXPECTED_SQLITE_IDENTIFIERS:
        fail(failures, f"generated catalog identifiers={sqlite_identifier_count}, expected {EXPECTED_SQLITE_IDENTIFIERS}")
    missing_sqlite = []
    for row in evidence_rows:
        if len(row) != 8:
            continue
        expected = (
            row[0],
            row[1],
            normalize_identifier(row[1], row[2], row[4]),
            row[4],
        )
        if expected not in sqlite_rows:
            missing_sqlite.append(expected)
    if missing_sqlite:
        fail(failures, f"generated catalog lacks CAT06 rows: {missing_sqlite[:6]!r}")

    # Source and documentation wiring markers.
    source_requirements = {
        CORE_PATH_RS: (
            "pub fn is_protected_linux_exe_path",
            '"/usr/local/bin/brew"',
            '"/opt/vendor/tool"',
            'is_protected_catalog_exe_path("linux", "/usr/bin/firefox")',
        ),
        CATALOG_RS: (
            'matches!(platform, "linux" | "macos" | "windows")',
            "linux_protected_path_lookup_is_limited_to_system_locations",
            "current_protected_path_platform",
            "protected_path_platform_helper_is_explicit_for_the_host",
            "systemd_unit\" | \"win_service",
        ),
        BUILDER_RS: (
            '("linux", "/usr/local/bin/brew")',
            '("linux", "/opt/vendor/tool")',
            "/usr/lib//systemd/systemd-resolved",
        ),
        FINAL_GATE: (
            "if platform.lower() == 'linux':",
            "'/usr/bin', '/usr/sbin', '/usr/libexec', '/usr/lib', '/usr/games'",
        ),
        VERIFY: (
            'if [ "$ID" = "CAT06" ]; then',
            "check-cat06-identifiers.py",
            "snm-cat06-semantic",
            "immediately after the compile check",
        ),
        README: ("check-cat06-identifiers.py",),
    }
    for path, needles in source_requirements.items():
        text = path.read_text(encoding="utf-8")
        for needle in needles:
            if needle not in text:
                fail(failures, f"{path.relative_to(ROOT)} lacks required CAT06 marker {needle!r}")
    verify_text = VERIFY.read_text(encoding="utf-8")
    pretest_refresh = verify_text.find("# CAT06 changes coverage rows")
    workspace_tests = verify_text.find("cargo test --workspace")
    if not (0 <= pretest_refresh < workspace_tests):
        fail(failures, "CAT06 initial catalog rebuild is not wired before workspace tests")

    report_text = REPORT.read_text(encoding="utf-8")
    normalized_report = re.sub(r"\s+", " ", report_text)
    for needle in (
        "exactly 544 deterministic target entries",
        "additive identifier rows | 158",
        "distinct target entries with at least one additive row | 154",
        "Linux unit/path | 108 | 101 | 7",
        "Windows service/path | 37 | 5 | 32",
        "explicit macOS process name | 319 | 33 | 286",
        "macOS-only bundle identifier | 76 | 0 | 76",
        "single-identifier entry | 151 | 117 | 34",
        "34 are `pinned-match` rows",
        "Five are `no-pinned-hash` rows",
        "Three rows use Debian amd64 architecture-specific",
        "regular ELF executable members",
        "not signature verification or trust evidence",
        "`/usr/local`, `/opt`, snap, Flatpak, user, portable",
        "435 target-gap outcome records",
        "External verification passed on 2026-12-31T05:40:27+01:00",
        "committed primary SQLite artifact is 14,286,848 bytes",
        "Successive-builder semantic row multisets matched",
    ):
        if needle not in normalized_report:
            fail(failures, f"CAT06 report lacks required evidence text {needle!r}")
    for row in evidence_rows:
        if len(row) == 8 and row[6] not in report_text:
            fail(failures, f"CAT06 report does not list evidence source {row[6]}")

    documentation_requirements = {
        DECISIONS: (
            "CAT06 — Linux protected-path boundary",
            "`/usr/bin`, `/usr/sbin`, `/usr/libexec`, `/usr/lib`, `/usr/games`, `/bin`, `/sbin`, `/lib`, `/lib64`, and `/libexec`",
            "not signature verification",
            "`already-represented-by-normalized-exe-name`",
        ),
        CONTRIBUTING: (
            "Linux paths must be under `/usr/bin`",
            "`/opt` vendor installs, snap, Flatpak",
            "The CAT06 Linux",
            "root-owned distribution/system executable locations",
        ),
        FINAL_REPORT: (
            "Catalog v3 CAT06 identifier-coverage batch note",
            "158 evidenced identifier rows across 154 of exactly 544 frozen target entries",
            "101 of the 108 Linux gaps",
        ),
        HANDOVER: (
            "CAT06 final state",
            "External CAT06 verification passed on 2026-12-31T05:40:27+01:00",
            "committed regenerated primary artifact is 14,286,848 bytes",
        ),
    }
    for path, needles in documentation_requirements.items():
        text = path.read_text(encoding="utf-8")
        for needle in needles:
            if needle not in text:
                fail(failures, f"{path.relative_to(ROOT)} lacks required CAT06 documentation marker {needle!r}")

    if failures:
        for message in failures:
            print(f"FAIL: {message}", file=sys.stderr)
        return 1
    print(
        "CAT06 identifier coverage passed: targets=544 additions=158 entries=154 "
        "linux=101/108 windows=5/37 mac_process=33/319 mac_bundle=0/76 "
        "single=117/151 skip_records=435 frozen_batches=exact sqlite_rows=exact"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
