#!/usr/bin/env python3
"""Generate the deterministic Assistant coverage closeout report.

The report is documentation generated from repository source of truth. It does
not inspect or export any user coverage rows.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CARDS_PATH = ROOT / "crates/snm-app/src/assistant/playbooks/cards.json"
CATALOG_CARDS_PATH = ROOT / "crates/snm-app/src/assistant/playbooks/catalog-cards.json"
BASELINE_PURPOSE_CARDS_PATH = ROOT / "crates/snm-app/src/assistant/playbooks/baseline-purpose-cards.json"
BATCH3_CARDS_PATH = ROOT / "crates/snm-app/src/assistant/playbooks/batch3-cards.json"
RULES_PATH = ROOT / "crates/snm-app/src/assistant/rules_policy.rs"
THREATS_PATH = ROOT / "crates/snm-app/src/assistant/threats_dns_network_tls.rs"
PLAYBOOKS_PATH = ROOT / "crates/snm-app/src/assistant/playbooks/mod.rs"
CATALOG_EVALUATOR_PATH = ROOT / "crates/snm-app/src/assistant/catalog.rs"
BASELINE_PURPOSE_EVALUATOR_PATH = ROOT / "crates/snm-app/src/assistant/baseline_purpose.rs"
STORE_PATH = ROOT / "crates/snm-app/src/assistant/store.rs"
BASELINE_PATH = ROOT / "crates/snm-app/src/assistant/baseline.rs"
STATUS_HISTORY_PATH = ROOT / "crates/snm-app/src/assistant/status_history.rs"
NETWORK_HISTORY_PATH = ROOT / "crates/snm-app/src/assistant/network_history.rs"
ROLLING_WINDOWS_PATH = ROOT / "crates/snm-app/src/assistant/rolling_windows.rs"
DAILY_COUNTERS_PATH = ROOT / "crates/snm-app/src/assistant/daily_counters.rs"
DNS_DETECTORS_PATH = ROOT / "crates/snm-app/src/assistant/dns_detectors.rs"
NETWORK_DEVICE_DETECTORS_PATH = ROOT / "crates/snm-app/src/assistant/network_device_detectors.rs"
APP_HEALTH_EVALUATOR_PATH = ROOT / "crates/snm-app/src/assistant/app_health.rs"
APP_HEALTH_DETECTORS_PATH = ROOT / "crates/snm-app/src/assistant/app_health_detectors.rs"
PROTECTION_CHECKLIST_PATH = ROOT / "crates/snm-app/src/assistant/protection_checklist.rs"
REPORT_PATH = ROOT / "docs/assistant-coverage-report.md"
MACOS_FLAGGED_PATH = ROOT / "macos-flagged-cards.txt"
MACOS_REVIEWED_PATH = ROOT / "macos-reviewed-not-flagged.txt"

GROUPS = {
    "R": "Rules",
    "T": "Threats",
    "D": "DNS",
    "N": "Network",
    "L": "TLS",
    "C": "Catalog",
    "P": "Protocol",
    "B": "Baseline",
    "U": "Purpose",
    "S": "Hygiene",
    "Y": "DNS",
    "K": "Network",
    "H": "Hygiene",
}

ORIGINAL_MAXIMUM = {"R": 16, "T": 12, "D": 8, "N": 5, "L": 3}
EXPECTED_MAXIMUM = {"R": 50, "T": 32, "D": 30, "N": 25, "L": 13}
EXPECTED_CATALOG_IDS = ["PB-C01", "PB-C03", "PB-C04", "PB-C05", "PB-C06"]
EXPECTED_BASELINE_PURPOSE_IDS = ["PB-B03", "PB-B04", "PB-U01", "PB-U02", "PB-U03"]
EXPECTED_BATCH3_IDS = [
    "PB-Y01", "PB-Y02", "PB-Y03", "PB-Y04", "PB-Y05", "PB-Y06",
    "PB-K01", "PB-K02", "PB-K03", "PB-K04",
    "PB-N26", "PB-N27", "PB-N28",
    "PB-H01", "PB-H02", "PB-H03", "PB-H04", "PB-H05", "PB-H06",
]

EXPECTED_DEFERRED = {
    "PB-R16",
    "PB-T04",
    "PB-D04",
    "PB-D05",
    "PB-D08",
    "PB-L01",
    "PB-L02",
    "PB-L03",
}


# Owner canonical decision 2026-12-25: the retired card points to the kept
# implemented duplicate, never the reverse. Retired cards remain embedded
# byte-locked data but are not evaluatable finding kinds.
RETIRED_DUPLICATES = {
    "PB-T08": "PB-T16",
    "PB-T11": "PB-T23",
}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def markdown_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", "<br>")


def deferred_inventory(path: Path) -> dict[str, list[str]]:
    source = path.read_text(encoding="utf-8")
    pattern = re.compile(r'\(\s*"(PB-[A-Z]\d+)",\s*&\[(.*?)\]\[\.\.\]', re.S)
    rows: dict[str, list[str]] = {}
    for match in pattern.finditer(source):
        facts = re.findall(r'"([^"]+)"', match.group(2))
        card_id = match.group(1)
        if card_id in rows:
            raise ValueError(f"duplicate deferred inventory entry {card_id} in {path}")
        if not facts:
            raise ValueError(f"deferred inventory entry {card_id} has no missing facts")
        rows[card_id] = facts
    return rows


def production_source(path: Path) -> str:
    source = path.read_text(encoding="utf-8")
    return source.split("#[cfg(test)]", 1)[0]


def seconds_constant(source: str, name: str) -> int:
    match = re.search(
        rf"pub const {re.escape(name)}: i64 = (\d+) \* 24 \* 60 \* 60;",
        source,
    )
    if match:
        return int(match.group(1)) * 24 * 60 * 60
    match = re.search(rf"pub const {re.escape(name)}: i64 = (\d+);", source)
    if match:
        return int(match.group(1))
    raise ValueError(f"missing seconds constant {name}")


def usize_constant(source: str, name: str) -> int:
    match = re.search(rf"pub const {re.escape(name)}: usize = ([\d_]+);", source)
    if not match:
        raise ValueError(f"missing usize constant {name}")
    return int(match.group(1).replace("_", ""))


def u64_constant(source: str, name: str) -> int:
    match = re.search(
        rf"pub const {re.escape(name)}: u64 = (\d+) \* 1024 \* 1024;",
        source,
    )
    if match:
        return int(match.group(1)) * 1024 * 1024
    match = re.search(rf"pub const {re.escape(name)}: u64 = (\d+);", source)
    if match:
        return int(match.group(1))
    raise ValueError(f"missing u64 constant {name}")


def source_retired_duplicates(source: str) -> dict[str, str]:
    match = re.search(
        r"pub const RETIRED_DUPLICATE_PLAYBOOKS: &\[\(&str, &str\)\] =\s*&\[(?P<body>.*?)\];",
        source,
        re.S,
    )
    if not match:
        raise ValueError("missing RETIRED_DUPLICATE_PLAYBOOKS metadata in playbooks/mod.rs")
    pairs = re.findall(
        r'\("(PB-[A-Z]\d+)",\s*"(PB-[A-Z]\d+)"\)', match.group("body")
    )
    retired = dict(pairs)
    if retired != RETIRED_DUPLICATES:
        raise ValueError(f"retired duplicate metadata mismatch: {retired}")
    if "if retired_duplicate_replacement(kind.as_str()).is_some() {" not in source:
        raise ValueError("playbook_reference_for_finding lacks the retired-duplicate guard")
    return retired


def load_cards(path: Path, name: str) -> list[dict]:
    cards_json = json.loads(path.read_text(encoding="utf-8"))
    cards = cards_json.get("cards")
    if not isinstance(cards, list):
        raise ValueError(f"{name} has no cards array")
    return cards


def load_committed_id_list(path: Path) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines or any(line != line.strip() or not line for line in lines):
        raise ValueError(f"{path} must contain one non-empty untrimmed card id per line")
    if len(set(lines)) != len(lines):
        raise ValueError(f"{path} contains duplicate card ids")
    if any(not re.fullmatch(r"PB-[A-Z]\d+", line) for line in lines):
        raise ValueError(f"{path} contains an invalid card id")
    return lines


def validate_macos_note_lists(
    cards: list[dict], flagged: list[str], reviewed: list[str]
) -> set[str]:
    if len(flagged) != 17 or len(reviewed) != 28:
        raise ValueError(
            f"macOS note list counts must be 17 flagged and 28 reviewed, got {len(flagged)}/{len(reviewed)}"
        )
    flagged_set = set(flagged)
    reviewed_set = set(reviewed)
    overlap = sorted(flagged_set & reviewed_set)
    if overlap:
        raise ValueError(f"macOS note lists overlap: {overlap}")
    retired_flagged = sorted(flagged_set & set(RETIRED_DUPLICATES))
    if retired_flagged:
        raise ValueError(f"retired cards cannot be macOS-note flagged: {retired_flagged}")
    ids = {card["id"] for card in cards}
    missing = sorted((flagged_set | reviewed_set) - ids)
    if missing:
        raise ValueError(f"macOS note list ids do not exist: {missing}")
    uncovered = sorted(
        card["id"]
        for card in cards
        if ("{app}" in card.get("if_blocked", "")
            or any("block" in step.lower() for step in card.get("steps", [])))
        and card["id"] not in flagged_set
        and card["id"] not in reviewed_set
    )
    if uncovered:
        raise ValueError(f"macOS text-rule cards are in neither committed list: {uncovered}")
    return flagged_set


def load_inputs() -> tuple[
    list[dict], list[dict], list[dict], list[dict], dict[str, list[str]], str, str, str, str, str, str, str
]:
    cards = load_cards(CARDS_PATH, "cards.json")
    catalog_cards = load_cards(CATALOG_CARDS_PATH, "catalog-cards.json")
    baseline_purpose_cards = load_cards(BASELINE_PURPOSE_CARDS_PATH, "baseline-purpose-cards.json")
    batch3_cards = load_cards(BATCH3_CARDS_PATH, "batch3-cards.json")
    deferred = {}
    deferred.update(deferred_inventory(RULES_PATH))
    deferred.update(deferred_inventory(THREATS_PATH))
    return (
        cards,
        catalog_cards,
        baseline_purpose_cards,
        batch3_cards,
        deferred,
        production_source(RULES_PATH),
        production_source(THREATS_PATH),
        production_source(CATALOG_EVALUATOR_PATH),
        production_source(BASELINE_PURPOSE_EVALUATOR_PATH),
        production_source(APP_HEALTH_EVALUATOR_PATH),
        STORE_PATH.read_text(encoding="utf-8")
        + BASELINE_PATH.read_text(encoding="utf-8")
        + NETWORK_HISTORY_PATH.read_text(encoding="utf-8"),
        PLAYBOOKS_PATH.read_text(encoding="utf-8"),
    )


def validate(
    cards: list[dict],
    catalog_cards: list[dict],
    baseline_purpose_cards: list[dict],
    batch3_cards: list[dict],
    deferred: dict[str, list[str]],
    production: str,
    playbooks_source: str,
) -> None:
    source_retired_duplicates(playbooks_source)
    ids = [card.get("id") for card in cards]
    if len(ids) != 150 or len(set(ids)) != 150 or any(not isinstance(x, str) for x in ids):
        raise ValueError(f"original embedded inventory must contain exactly 150 unique string ids, got {len(ids)}")
    grouped: dict[str, list[int]] = defaultdict(list)
    for card_id in ids:
        match = re.fullmatch(r"PB-([A-Z])(\d+)", card_id)
        if not match:
            raise ValueError(f"invalid playbook id {card_id}")
        grouped[match.group(1)].append(int(match.group(2)))
    if set(grouped) != set(EXPECTED_MAXIMUM):
        raise ValueError(f"unexpected original playbook family set {sorted(grouped)}")
    for letter, maximum in EXPECTED_MAXIMUM.items():
        numbers = sorted(grouped[letter])
        if numbers != list(range(1, maximum + 1)):
            raise ValueError(f"PB-{letter} ids are not contiguous 1..{maximum}")

    catalog_ids = [card.get("id") for card in catalog_cards]
    if catalog_ids != EXPECTED_CATALOG_IDS:
        raise ValueError(f"catalog card inventory mismatch: {catalog_ids}")
    baseline_purpose_ids = [card.get("id") for card in baseline_purpose_cards]
    if baseline_purpose_ids != EXPECTED_BASELINE_PURPOSE_IDS:
        raise ValueError(f"baseline/purpose card inventory mismatch: {baseline_purpose_ids}")
    batch3_ids = [card.get("id") for card in batch3_cards]
    if batch3_ids != EXPECTED_BATCH3_IDS:
        raise ValueError(f"batch3 card inventory mismatch: {batch3_ids}")
    all_ids = ids + catalog_ids + baseline_purpose_ids + batch3_ids
    if len(all_ids) != 179 or len(set(all_ids)) != 179:
        raise ValueError("combined embedded inventory must contain exactly 179 unique cards")

    if set(deferred) != EXPECTED_DEFERRED:
        missing = sorted(EXPECTED_DEFERRED - set(deferred))
        extra = sorted(set(deferred) - EXPECTED_DEFERRED)
        raise ValueError(f"deferred inventory mismatch: missing={missing} extra={extra}")
    unknown = sorted(set(deferred) - set(ids))
    if unknown:
        raise ValueError(f"deferred ids are not original embedded cards: {unknown}")
    if set(deferred) & set(RETIRED_DUPLICATES):
        raise ValueError("retired duplicate cards must not remain in the deferred inventory")
    for retired, replacement in RETIRED_DUPLICATES.items():
        if retired not in all_ids:
            raise ValueError(f"retired card {retired} is missing from the embedded inventory")
        if replacement not in all_ids:
            raise ValueError(f"replacement card {replacement} is missing from the embedded inventory")
        if replacement in deferred or replacement in RETIRED_DUPLICATES:
            raise ValueError(f"replacement card {replacement} is not an implemented active card")
    not_in_production = [
        card_id
        for card_id in all_ids
        if card_id not in deferred
        and card_id not in RETIRED_DUPLICATES
        and card_id not in batch3_ids
        and card_id not in production
    ]
    if not_in_production:
        raise ValueError(
            "implemented-card ids missing from production evaluator source: "
            + ", ".join(not_in_production)
        )


def generate() -> str:
    (
        cards,
        catalog_cards,
        baseline_purpose_cards,
        batch3_cards,
        deferred,
        rules_production,
        threats_production,
        catalog_production,
        baseline_purpose_production,
        app_health_production,
        bounded_source,
        playbooks_source,
    ) = load_inputs()
    all_card_rows = cards + catalog_cards + baseline_purpose_cards + batch3_cards
    macos_note_flagged = validate_macos_note_lists(
        all_card_rows,
        load_committed_id_list(MACOS_FLAGGED_PATH),
        load_committed_id_list(MACOS_REVIEWED_PATH),
    )
    production = (
        rules_production
        + "\n"
        + threats_production
        + "\n"
        + catalog_production
        + "\n"
        + baseline_purpose_production
        + "\n"
        + app_health_production
    )
    validate(
        cards,
        catalog_cards,
        baseline_purpose_cards,
        batch3_cards,
        deferred,
        production,
        playbooks_source,
    )

    baseline_destinations = usize_constant(
        BASELINE_PATH.read_text(encoding="utf-8"), "BASELINE_MAX_DESTINATIONS_PER_APP"
    )
    baseline_min_connections = int(
        re.search(
            r"pub const BASELINE_MIN_CONNECTIONS: u64 = (\d+);",
            BASELINE_PATH.read_text(encoding="utf-8"),
        ).group(1)
    )
    baseline_min_age = seconds_constant(
        BASELINE_PATH.read_text(encoding="utf-8"), "BASELINE_MIN_AGE_SECS"
    )
    destination_retention = seconds_constant(
        BASELINE_PATH.read_text(encoding="utf-8"), "BASELINE_DESTINATION_RETENTION_SECS"
    )
    hourly_retention = seconds_constant(
        BASELINE_PATH.read_text(encoding="utf-8"), "BASELINE_HOURLY_RETENTION_SECS"
    )
    size_limit = u64_constant(
        STORE_PATH.read_text(encoding="utf-8"), "ASSISTANT_DATA_SIZE_LIMIT_BYTES"
    )
    if size_limit != 10 * 1024 * 1024:
        raise ValueError(f"unexpected assistant logical size limit {size_limit}")
    status_history_source = STATUS_HISTORY_PATH.read_text(encoding="utf-8")
    status_history_retention_match = re.search(
        r"pub const STATUS_HISTORY_RETENTION_MS: i64 = (\d+) \* 24 \* 60 \* 60 \* 1000;",
        status_history_source,
    )
    if not status_history_retention_match:
        raise ValueError("missing Store A retention constant")
    status_history_retention_days = int(status_history_retention_match.group(1))
    status_history_max_rows = usize_constant(
        status_history_source, "STATUS_HISTORY_MAX_ROWS"
    )
    if status_history_retention_days != 90 or status_history_max_rows != 2_000:
        raise ValueError("unexpected Store A retention or row cap")
    network_history_source = NETWORK_HISTORY_PATH.read_text(encoding="utf-8")
    for name, days in (
        ("NETWORK_HISTORY_APP_RETENTION_MS", 90),
        ("NETWORK_HISTORY_PORT_RETENTION_MS", 90),
        ("NETWORK_HISTORY_DEVICE_RETENTION_MS", 180),
    ):
        match = re.search(
            rf"pub const {name}: i64 = (\d+) \* 24 \* 60 \* 60 \* 1000;",
            network_history_source,
        )
        if not match or int(match.group(1)) != days:
            raise ValueError(f"unexpected Store B retention constant {name}")
    for name, cap in (
        ("NETWORK_HISTORY_MAX_APPS", 5_000),
        ("NETWORK_HISTORY_MAX_PORTS_PER_APP", 50),
        ("NETWORK_HISTORY_MAX_COUNTRIES", 300),
        ("NETWORK_HISTORY_MAX_DEVICES", 500),
    ):
        if usize_constant(network_history_source, name) != cap:
            raise ValueError(f"unexpected Store B cap constant {name}")
    rolling_source = ROLLING_WINDOWS_PATH.read_text(encoding="utf-8")
    rolling_max_apps = usize_constant(rolling_source, "ROLLING_DESTINATION_MAX_APPS")
    rolling_ring_entries = usize_constant(
        rolling_source, "ROLLING_DESTINATION_RING_ENTRIES_PER_APP"
    )
    rolling_blocked_pairs = usize_constant(
        rolling_source, "ROLLING_BLOCKED_ATTEMPT_MAX_PAIRS"
    )
    rolling_blocked_minutes = usize_constant(
        rolling_source, "ROLLING_BLOCKED_ATTEMPT_MINUTES"
    )
    if (
        rolling_max_apps,
        rolling_ring_entries,
        rolling_blocked_pairs,
        rolling_blocked_minutes,
    ) != (300, 600, 2_000, 60):
        raise ValueError("unexpected DT21 rolling-window memory bounds")
    if "LENGTH(CAST(finding_kind AS BLOB))+16" not in bounded_source:
        raise ValueError("assistant_coverage logical-size formula is missing kind+16 bytes")
    for table in (
        "assistant_coverage",
        "assistant_baseline_apps",
        "assistant_baseline_destinations",
        "assistant_baseline_hourly",
        "assistant_status_history",
        "assistant_app_seen",
        "assistant_app_port",
        "assistant_country_seen",
        "assistant_device_history",
        "assistant_domain_daily",
        "assistant_threat_daily",
    ):
        if table not in bounded_source:
            raise ValueError(f"expected bounded local table {table} missing from source")

    counts = Counter()
    group_counts: dict[str, Counter] = defaultdict(Counter)
    rows = []
    for card in all_card_rows:
        card_id = card["id"]
        letter = card_id[3]
        group = "Rules" if card_id == "PB-N27" else GROUPS[letter]
        is_deferred = card_id in deferred
        is_retired = card_id in RETIRED_DUPLICATES
        status = (
            "retired-duplicate"
            if is_retired
            else "deferred"
            if is_deferred
            else "pending-wiring"
            if card_id in EXPECTED_BATCH3_IDS and card_id not in production
            else "implemented"
        )
        counts[status] += 1
        group_counts[group][status] += 1
        if letter == "C":
            series = "catalog batch"
        elif letter in {"B", "U"}:
            series = "baseline/purpose batch"
        elif letter in {"Y", "K", "H"} or card_id in {"PB-N26", "PB-N27", "PB-N28"}:
            series = "batch 3"
        elif int(card_id[4:]) <= ORIGINAL_MAXIMUM[letter]:
            series = "original 44"
        else:
            series = "batch 2"
        rows.append(
            {
                "id": card_id,
                "group": group,
                "series": series,
                "title": str(card.get("title", "")),
                "status": status,
                "missing": deferred.get(card_id, []),
                "replacement": RETIRED_DUPLICATES.get(card_id),
                "macos_note": "yes" if card_id in macos_note_flagged else "no",
            }
        )

    implemented = counts["implemented"]
    retired_count = counts["retired-duplicate"]
    deferred_count = counts["deferred"]
    pending_count = counts["pending-wiring"]
    total_cards = len(cards) + len(catalog_cards) + len(baseline_purpose_cards) + len(batch3_cards)
    if (implemented, retired_count, deferred_count, pending_count, total_cards) != (169, 2, 8, 0, 179):
        raise ValueError(
            "unexpected coverage count "
            f"{implemented}/{retired_count}/{deferred_count}/{pending_count}/{total_cards}"
        )

    input_hashes = [
        (CARDS_PATH, "original embedded playbook cards"),
        (CATALOG_CARDS_PATH, "catalog embedded playbook cards"),
        (BASELINE_PURPOSE_CARDS_PATH, "baseline/purpose embedded playbook cards"),
        (BATCH3_CARDS_PATH, "batch3 embedded playbook cards"),
        (MACOS_FLAGGED_PATH, "owner-reviewed macOS no-program-rule note cards"),
        (MACOS_REVIEWED_PATH, "reviewed heuristic matches not macOS-note flagged"),
        (RULES_PATH, "rules/policy evaluator and deferred inventory"),
        (THREATS_PATH, "threats/DNS/network/TLS evaluator and deferred inventory"),
        (CATALOG_EVALUATOR_PATH, "catalog evaluator"),
        (BASELINE_PURPOSE_EVALUATOR_PATH, "baseline/purpose evaluator"),
        (APP_HEALTH_EVALUATOR_PATH, "app-health evaluator wired by DT28b"),
        (PLAYBOOKS_PATH, "embedded inventory and retired-duplicate evaluation guard"),
        (STORE_PATH, "local coverage/store bound"),
        (BASELINE_PATH, "normal-behaviour baseline bound"),
        (STATUS_HISTORY_PATH, "Store A status-history bound"),
        (NETWORK_HISTORY_PATH, "Store B network-history bound"),
        (DAILY_COUNTERS_PATH, "Store C daily-counter bounds"),
        (ROLLING_WINDOWS_PATH, "in-memory rolling-window bounds"),
        (DNS_DETECTORS_PATH, "pure DNS analysis helpers wired by the DT26b evaluator"),
        (
            NETWORK_DEVICE_DETECTORS_PATH,
            "pure network/device analysis helpers wired by the DT27b evaluator",
        ),
        (
            APP_HEALTH_DETECTORS_PATH,
            "pure app-health analysis helpers wired by the DT28b evaluator",
        ),
        (
            PROTECTION_CHECKLIST_PATH,
            "read-only protection-checklist projection with no evaluator wiring",
        ),
    ]

    lines = [
        "# Assistant coverage report",
        "",
        "<!-- Generated by `.devin/generate-assistant-coverage.py`; do not edit manually. -->",
        "",
        "This closeout report is generated only from repository source data. It is a coverage inventory for finding kinds and embedded playbook cards, not an export of user data. Runtime `assistant_coverage` rows remain local SQLite rows containing only a playbook kind, an occurrence count, and a last-seen timestamp; they never contain a rule, application, hostname, device, destination, subject, or free-form finding text and are never uploaded.",
        "",
        "## Input digests",
        "",
        "| Input | Purpose | SHA-256 |",
        "|---|---|---|",
    ]
    for path, purpose in input_hashes:
        lines.append(f"| `{path.relative_to(ROOT)}` | {purpose} | `{sha256(path)}` |")

    lines.extend(
        [
            "",
            "## Coverage summary",
            "",
            "| Result | Count |",
            "|---|---:|",
            f"| Embedded owner-approved cards | {total_cards} |",
            f"| Implemented deterministic evaluator kinds | {implemented} |",
            f"| Retired duplicate cards not evaluated | {retired_count} |",
            f"| Deferred cards with exact missing facts | {deferred_count} |",
            f"| Batch-3 cards pending evaluator wiring | {pending_count} |",
            f"| Implemented-card coverage of the embedded inventory | {implemented / total_cards * 100:.1f}% |",
            "",
            "Implemented means the card id is present in production evaluator source outside test-only code and the embedded card schema/lint inventory contains exactly one card for the same kind. This generated syntactic cross-check is necessary consistency evidence, not semantic proof by itself; the focused evaluator and workspace tests are the behavioral evidence. Implemented does not mean the finding can fire in every installation: bounded, unavailable, platform-specific, or negative evidence still suppresses findings honestly. Retired-duplicate means the owner retired the embedded card as a duplicate of an implemented batch-2 card; its approved bytes remain embedded, but the central playbook-reference guard refuses it as a finding kind, so normal evaluator construction cannot emit it. Deferred means no evaluator ships for the card because the exact facts needed to prove its condition are absent; inference from weak evidence is deliberately forbidden.",
            "",
            "The pure DNS helper source listed in the input digests is a wired DT26b dependency, while DNS card coverage is still determined only by the production evaluator source. The pure network/device helper source is likewise a wired DT27b dependency, while Network/Rules card coverage is still determined only by the production evaluator source. The pure app-health helper source is likewise a wired DT28b dependency, while Hygiene card coverage is still determined only by the production evaluator source. The protection-checklist projection is also not evaluator coverage even though the panel uses it: it only reclassifies already received firewall/adblock/TLS status into six read-only display rows and creates no fact, finding kind, coverage row, SQLite row, or embedded card.",
            "",
            "| Finding group | Implemented | Retired duplicates | Deferred | Pending wiring | Total |",
            "|---|---:|---:|---:|---:|---:|",
        ]
    )
    for group in ("Rules", "Threats", "DNS", "Network", "TLS", "Catalog", "Baseline", "Purpose", "Hygiene"):
        values = group_counts[group]
        total = values["implemented"] + values["retired-duplicate"] + values["deferred"] + values["pending-wiring"]
        lines.append(
            f"| {group} | {values['implemented']} | {values['retired-duplicate']} | {values['deferred']} | {values['pending-wiring']} | {total} |"
        )

    lines.extend(
        [
            "",
            "The Protocol group intentionally has zero rows in this table. hygiene row DT17 is done as deferred because exact historical prompt-count facts are unavailable and PB-S03 remains a removed duplicate. The Hygiene group contains the six DT25 batch-3 cards wired by DT28b. Protocol is not silently counted as either implemented or deferred playbook coverage, and its Settings checkbox remains an honest no-op until owner-approved cards and evaluators ship. The Catalog group contains the five owner-approved DT15 cards. The Baseline group contains PB-B03/PB-B04 and the Purpose group contains PB-U01/PB-U02/PB-U03 from DT16; PB-B01/PB-B02 were never approved as card ids. PB-C02 was never approved as a card id, while PB-P02/PB-P05 remain deferred outside the embedded inventory and PB-P03 remains removed as a duplicate.",
            "",
            "## Retired duplicate cards",
            "",
            "The owner canonical decision is retirement from the original card to the implemented batch-2 duplicate: PB-T08 → PB-T16 and PB-T11 → PB-T23. The retired rows remain in the embedded inventory only because the owner-approved `cards.json` and golden renders are byte-locked; `playbook_reference_for_finding` refuses those ids, so they are not evaluatable finding kinds.",
            "",
            "| Retired card | Title | Kept implemented duplicate |",
            "|---|---|---|",
        ]
    )
    for row in rows:
        if row["status"] == "retired-duplicate":
            lines.append(
                f"| {row['id']} | {markdown_cell(row['title'])} | {row['replacement']} |"
            )

    lines.extend(
        [
            "",
            "## Batch-3 cards pending evaluator wiring",
            "",
            "These owner-approved DT25 cards are embedded and byte-locked. PB-Y01 through PB-Y06 are wired by DT26b, PB-K01 through PB-K04 plus PB-N26 through PB-N28 are wired by DT27b, and PB-H01 through PB-H06 are wired by DT28b. No batch-3 card remains pending; any future pending row would be neither implemented coverage nor deferred because of missing facts.",
            "",
            "| Card | Title | Wiring row |",
            "|---|---|---|",
        ]
    )
    for row in rows:
        if row["status"] == "pending-wiring":
            wiring = "DT26b" if row["id"].startswith("PB-Y") else "DT27b" if row["id"].startswith(("PB-K", "PB-N")) else "DT28b"
            lines.append(f"| {row['id']} | {markdown_cell(row['title'])} | {wiring} |")

    lines.extend(
        [
            "",
            "## Deferred cards and exact missing facts",
            "",
            "| Card | Title | Exact missing facts |",
            "|---|---|---|",
        ]
    )
    for row in rows:
        if row["status"] != "deferred":
            continue
        missing = "<br>".join(markdown_cell(fact) for fact in row["missing"])
        lines.append(
            f"| {row['id']} | {markdown_cell(row['title'])} | {missing} |"
        )

    lines.extend(
        [
            "",
            "These are the 8 remaining original deferred cards inventoried in `docs/assistant-fact-report.md`; that report additionally explains possible future homes, owner decisions, and the two retired duplicates. No batch-2 card is deferred: all 106 owner-approved batch-2 kinds are implemented. The five catalog-batch cards and five baseline/purpose-batch cards are implemented. PB-R07/PB-R08/PB-R09/PB-D02 are implemented through DT19 Store A status history. PB-T05/PB-T06 are implemented through DT20 Store B network history. PB-T07 is implemented through the DT21 bounded in-memory rolling destination window. PB-D03, PB-T01, PB-T02, and PB-T10 are implemented through DT22 Store C exact UTC-day counters; PB-T04 remains deferred because no unthrottled per-attempt blocked-event origin is available to the app without forbidden daemon/IPC changes. PB-T09 is implemented through DT23 schema-verified cleartext port metadata plus existing local classification; PB-T12 is implemented through DT23 SX02 UTC-day history and exact feedback timestamps; PB-R14 is implemented through DT23 bounded review-worker filesystem metadata. PB-R16 remains deferred because the owner-required verified high-risk port list does not exist in rules_policy.rs. PB-T08 and PB-T11 are neither implemented nor deferred after DT24: they are retired duplicates of PB-T16 and PB-T23 respectively. The pre-DT24 owner forecast of 152 implemented, 2 retired, and 6 deferred is therefore not the verified source reality; exact evidence leaves PB-T04 and PB-R16 deferred, so the pre-DT26b implemented/deferred inventory was 150 implemented, 2 retired, and 8 deferred. DT26b added PB-Y01 through PB-Y06, DT27b added PB-K01 through PB-K04 plus PB-N26 through PB-N28, and DT28b added PB-H01 through PB-H06, leaving no batch-3 cards pending wiring.",
            "",
            "## Runtime coverage data boundary",
            "",
            "Runtime coverage is a quality counter, not a report of user behavior. A completed review increments `assistant_coverage.count` once per observed finding occurrence for a playbook kind and updates `last_seen`. There is one row per kind at most, so the current embedded inventory bounds coverage rows to 179 independent of subject count. The logical-size contribution is the kind bytes plus 16 bytes per row. The table is included in the assistant-local 10 MiB logical SQLite-content bound; eviction order is residual legacy cache rows, oldest baseline rows, oldest network-history rows, oldest daily-counter rows, oldest status-history rows, oldest feedback, derived coverage/first-seen state, least-persistent dismissals, then oldest app mutes.",
            "",
            "Normal-behaviour baseline bounds used by the same local store are:",
            "",
            "| Boundary | Value |",
            "|---|---:|",
            f"| Destinations per application | {baseline_destinations} |",
            f"| Baseline maturity minimum age | {baseline_min_age // 86_400} days |",
            f"| Baseline maturity minimum connections | {baseline_min_connections} |",
            f"| Destination retention after last observation | {destination_retention // 86_400} days |",
            f"| Hourly byte-row retention | {hourly_retention // 86_400} days |",
            f"| Status-history retention | {status_history_retention_days} days |",
            f"| Status-history row cap | {status_history_max_rows} |",
            "| Network-history application/port retention | 90 days |",
            "| Network-history device retention | 180 days |",
            "| Network-history caps | 5,000 apps; 50 ports/app; 300 countries; 500 devices |",
            "| Store C daily-counter retention/caps | 7 days; 20,000 DNS rows/day; 5,000 threat rows/day |",
            f"| Rolling-window memory bounds | {rolling_max_apps} apps; {rolling_ring_entries} destination entries/app; {rolling_blocked_pairs} blocked-attempt pairs |",
            f"| Assistant logical-content cap | {size_limit // (1024 * 1024)} MiB |",
            "",
            "Baseline learning is local-only, default-on by owner decision, aggregated in the existing maintenance batch, and adds no polling, network access, or executable hashing. Store A records only the app's own protection/update state transitions, is not gated by baseline learning, is batched at most once per 60 seconds in one transaction, and is emptied by clear/reset paths. Store B records local application network-use, country, port, and inventory-device history only while Learn normal behaviour is on, uses the same at-most-60-second transaction boundary, never reads executable contents for its metadata-only mtime field, and is emptied by clear/reset paths. Store C records exact UTC-day DNS/query and threat-hit counters only while Learn normal behaviour is on, uses the same transaction boundary, and is emptied by clear/reset paths. Coverage, baseline, status-history, network-history, and daily-counter rows are not telemetry.",
            "",
            "The **macOS note shown** column is `yes` only for the 17 owner-flagged cards whose macOS rendering appends the exact sentence `On this computer, rules cannot target a single program, so blocking applies to the destination instead.`; `no` means Linux, Windows, and macOS rendering do not append that sentence for the card.",
            "",
            "## Complete card inventory",
            "",
            "| Card | Group | Series | Title | Status | macOS note shown | Missing facts or retirement pointer |",
            "|---|---|---|---|---|---|---|",
        ]
    )
    for row in rows:
        missing = "<br>".join(markdown_cell(fact) for fact in row["missing"])
        if row["replacement"] is not None:
            missing = f"retired duplicate of {row['replacement']}"
        missing = missing or "—"
        lines.append(
            "| {id} | {group} | {series} | {title} | {status} | {macos_note} | {missing} |".format(
                id=row["id"],
                group=row["group"],
                series=row["series"],
                title=markdown_cell(row["title"]),
                status=row["status"],
                macos_note=row["macos_note"],
                missing=missing,
            )
        )
    lines.extend(
        [
            "",
            "## Interpretation limits",
            "",
            "- This is source and Linux-test evidence only unless a platform-specific runtime test is separately cited; it is not Windows/macOS/FreeBSD runtime validation.",
            "- Positive evaluator coverage does not claim complete network visibility. Bounded query logs, blocked-history rows, inventory rows, TLS flow rows, capture permission, daemon availability, and platform process-attribution differences remain explicit evidence limitations.",
            "- Expected-domain, domain-purpose, port, and catalog profile metadata are explanatory local data only. They are not firewall, Scorecard, automatic-rule, auto-allow, or default-decision inputs.",
            "- No cloud model, telemetry, automatic fix, chat, language-model runtime, model download, or non-English scope is part of the Assistant.",
        ]
    )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="fail if the committed report differs")
    parser.add_argument("--output", type=Path, default=REPORT_PATH)
    args = parser.parse_args()
    try:
        content = generate()
    except Exception as error:
        print(f"assistant-coverage: generation failed: {error}", file=sys.stderr)
        return 1
    if args.check:
        if not args.output.is_file():
            print(f"assistant-coverage: missing {args.output}", file=sys.stderr)
            return 1
        current = args.output.read_text(encoding="utf-8")
        if current != content:
            print(f"assistant-coverage: {args.output} is stale; regenerate it", file=sys.stderr)
            return 1
        print("assistant-coverage: report is current")
        return 0
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(content, encoding="utf-8")
    print(f"assistant-coverage: wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
