#!/usr/bin/env python3
"""Read-only DT25 batch-3 owner-input and embedding consistency checks."""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORDING = ROOT / ".devin/task-inputs/assistant/dt25-batch3/batch3-approved-wording.txt"
DECISION = ROOT / ".devin/task-inputs/assistant/dt25-batch3/adjust-target-decision.md"
CARDS = ROOT / "crates/snm-app/src/assistant/playbooks/batch3-cards.json"
GOLDEN = ROOT / "crates/snm-app/src/assistant/playbooks/batch3-golden-renders.txt"
EXPECTED_WORDING_SHA256 = "194faa4ae590772b5ada968c54a086eddfa17550761e5947acb91576fa9cfea1"
EXPECTED_DECISION_SHA256 = "a9c3bdf4e56df7da205305b0721333d47bb9c2572d5bbfd79567d4caeb82e7ad"
EXPECTED_IDS = [
    "PB-Y01", "PB-Y02", "PB-Y03", "PB-Y04", "PB-Y05", "PB-Y06",
    "PB-K01", "PB-K02", "PB-K03", "PB-K04",
    "PB-N26", "PB-N27", "PB-N28",
    "PB-H01", "PB-H02", "PB-H03", "PB-H04", "PB-H05", "PB-H06",
]
EXPECTED_ADJUST = {
    "PB-Y01": ("assistant_settings", ["app", "finding_group"], ["mute_application", "edit_sensitivity"]),
    "PB-Y02": ("assistant_settings", ["app", "finding_group"], ["mute_application", "edit_sensitivity"]),
    "PB-Y03": ("assistant_settings", [], ["edit_sensitivity"]),
    "PB-Y04": ("assistant_settings", ["app", "finding_group"], ["mute_application", "edit_sensitivity"]),
    "PB-Y05": ("assistant_settings", [], ["edit_sensitivity"]),
    "PB-Y06": ("assistant_settings", ["app"], ["mute_application"]),
    "PB-K01": ("assistant_settings", ["app"], ["mute_application"]),
    "PB-K02": ("assistant_settings", ["app"], ["mute_application"]),
    "PB-K03": ("assistant_settings", ["group"], ["edit_assistant_group"]),
    "PB-K04": ("assistant_settings", [], ["edit_sensitivity"]),
    "PB-N26": ("assistant_settings", ["group"], ["edit_assistant_group"]),
    "PB-N27": ("forwarded_device_rule_editor", ["device_id", "device_name", "address"], ["edit_identity"]),
    "PB-N28": ("assistant_settings", ["group"], ["edit_assistant_group"]),
    "PB-H02": ("assistant_settings", ["group"], ["edit_assistant_group"]),
    "PB-H03": ("assistant_settings", ["group"], ["edit_assistant_group"]),
    "PB-H04": ("assistant_settings", ["group"], ["edit_assistant_group"]),
}
NO_ADJUST_IDS = {"PB-H01", "PB-H05", "PB-H06"}
FIXED_LABELS = {
    "if_allowed_label": "If you allow it",
    "if_blocked_label": "If you block it",
    "if_ignored_label": "If you ignore this",
}
SCALAR_FIELDS = [
    "title", "fires_when", "not_when", "meaning", "why",
    "if_allowed", "if_blocked", "if_ignored", "false_positive",
]
BEHAVIOUR_STRONG_VARS = {
    "count", "minutes", "blocked", "total", "duration", "port", "days",
    "age_days", "used", "limit", "checked_at", "free",
}
IDENTITY_STRONG_VARS = {"app", "device", "rule"}

errors: list[str] = []


def error(message: str) -> None:
    errors.append(message)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_wording(text: str) -> dict[str, dict[str, object]]:
    cards: dict[str, dict[str, object]] = {}
    current_id: str | None = None
    for line in text.splitlines():
        header = re.fullmatch(r"=== (PB-[YKNH]\d\d) ===", line)
        if header:
            current_id = header.group(1)
            if current_id in cards:
                error(f"duplicate owner wording block {current_id}")
            cards[current_id] = {"steps": {}, "adjust_instructions": {}}
            continue
        if current_id is None or not line.strip():
            continue
        step = re.fullmatch(r"step (\d+): (.*)", line)
        if step:
            cards[current_id]["steps"][int(step.group(1))] = step.group(2)  # type: ignore[index]
            continue
        adjust = re.fullmatch(r"adjust (\d+) instruction: (.*)", line)
        if adjust:
            cards[current_id]["adjust_instructions"][int(adjust.group(1))] = adjust.group(2)  # type: ignore[index]
            continue
        key, separator, value = line.partition(": ")
        if separator and re.fullmatch(r"[a-z0-9_]+", key):
            cards[current_id][key] = value
    return cards


if sha256(WORDING) != EXPECTED_WORDING_SHA256:
    error("batch3 approved wording input sha256 drifted")
if sha256(DECISION) != EXPECTED_DECISION_SHA256:
    error("batch3 adjust-target decision input sha256 drifted")
if not CARDS.is_file():
    error("batch3-cards.json is missing")
    cards_document = {"schema_version": 2, "cards": []}
else:
    try:
        cards_document = json.loads(CARDS.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        error(f"batch3-cards.json does not parse: {exc}")
        cards_document = {"schema_version": 2, "cards": []}
if not GOLDEN.is_file():
    error("batch3-golden-renders.txt is missing")
    golden_text = ""
else:
    golden_text = GOLDEN.read_text(encoding="utf-8")

if cards_document.get("schema_version") != 2:
    error(f"batch3 schema_version is {cards_document.get('schema_version')!r}, not 2")
embedded = cards_document.get("cards")
if not isinstance(embedded, list):
    error("batch3 cards field is not a list")
    embedded = []
ids = [card.get("id") for card in embedded if isinstance(card, dict)]
if ids != EXPECTED_IDS:
    error(f"batch3 embedded id order/inventory mismatch: {ids}")

owner_cards = parse_wording(WORDING.read_text(encoding="utf-8"))
if list(owner_cards) != EXPECTED_IDS:
    error(f"owner wording id order/inventory mismatch: {list(owner_cards)}")

for card in embedded:
    card_id = card.get("id", "<missing>")
    owner = owner_cards.get(card_id)
    if owner is None:
        continue
    expected_severity = "Low" if owner.get("severity_hint") == "informational" else str(owner.get("severity_hint", "")).capitalize()
    if card.get("severity_hint") != expected_severity:
        error(f"{card_id}: severity_hint {card.get('severity_hint')!r} does not implement owner severity {owner.get('severity_hint')!r}")
    for field in SCALAR_FIELDS:
        if card.get(field) != owner.get(field):
            error(f"{card_id}: {field} differs from owner-approved bytes")
    if card.get("vars") != str(owner.get("vars", "")).split(","):
        error(f"{card_id}: vars differ from owner-approved list")
    if card.get("evidence") != str(owner.get("evidence", "")).split(","):
        error(f"{card_id}: evidence differs from owner-approved list")
    owner_steps = owner.get("steps", {})
    expected_steps = [owner_steps[index] for index in sorted(owner_steps)]  # type: ignore[index]
    if card.get("steps") != expected_steps:
        error(f"{card_id}: ordered steps differ from owner-approved bytes")
    for field, expected in FIXED_LABELS.items():
        if owner.get(field) != expected:
            error(f"{card_id}: owner input label {field} drifted from the schema-fixed label")
    adjust = card.get("adjust")
    if not isinstance(adjust, list):
        error(f"{card_id}: adjust is not a list")
        adjust = []
    if card_id in NO_ADJUST_IDS:
        if adjust:
            error(f"{card_id}: must have no adjust entries")
    else:
        expected_target, expected_prefill, expected_actions = EXPECTED_ADJUST[card_id]
        if len(adjust) != 1:
            error(f"{card_id}: expected exactly one adjust entry")
        else:
            entry = adjust[0]
            if entry.get("target") != expected_target:
                error(f"{card_id}: adjust target {entry.get('target')!r}, expected {expected_target!r}")
            if entry.get("prefill_keys") != expected_prefill:
                error(f"{card_id}: adjust prefill keys {entry.get('prefill_keys')!r}, expected {expected_prefill!r}")
            if entry.get("actions") != expected_actions:
                error(f"{card_id}: adjust actions {entry.get('actions')!r}, expected {expected_actions!r}")
            owner_adjusts = owner.get("adjust_instructions", {})
            expected_instruction = owner_adjusts.get(1) if isinstance(owner_adjusts, dict) else None
            if entry.get("instruction") != expected_instruction:
                error(f"{card_id}: adjust instruction differs from owner-approved bytes")
    confidence = card.get("confidence_rule")
    if not isinstance(confidence, dict):
        error(f"{card_id}: confidence_rule is missing or not an object")
        confidence = {}
    for variable in card.get("vars", []):
        rule = confidence.get(variable)
        if not isinstance(rule, dict):
            error(f"{card_id}: confidence_rule lacks variable {variable}")
            continue
        if variable in IDENTITY_STRONG_VARS and (rule.get("group"), rule.get("strength")) != ("identity", "strong"):
            error(f"{card_id}: {variable} is not identity/strong")
        if variable in BEHAVIOUR_STRONG_VARS and (rule.get("group"), rule.get("strength")) != ("behaviour", "strong"):
            error(f"{card_id}: {variable} is not behaviour/strong")

if golden_text.count("=== PB-") != 19:
    error(f"batch3 golden render does not contain exactly 19 card sections: {golden_text.count('=== PB-')}")
for card_id in EXPECTED_IDS:
    if f"=== {card_id} ===" not in golden_text:
        error(f"batch3 golden render lacks section {card_id}")

if errors:
    print("dt25-batch3: FAIL", file=sys.stderr)
    for item in errors:
        print(f"- {item}", file=sys.stderr)
    raise SystemExit(1)
print("dt25-batch3: owner input, embedded card, adjust mapping, confidence, and golden inventory checks PASS")
