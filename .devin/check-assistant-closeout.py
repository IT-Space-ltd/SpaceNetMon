#!/usr/bin/env python3
"""Read-only deterministic Assistant closeout consistency checks."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
errors: list[str] = []


def error(message: str) -> None:
    errors.append(message)


def tracked_files() -> list[Path]:
    result = subprocess.run(
        ["git", "ls-files"],
        cwd=ROOT,
        check=True,
        text=True,
        capture_output=True,
    )
    return [Path(line) for line in result.stdout.splitlines() if line]


# 1. No removed model/runtime crate can remain in any Cargo manifest or lockfile.
forbidden_names = re.compile(
    r'(?m)^name = "(?:candle(?:-[\w]+)?|tokenizers|snm-ai|assistant-engine|hf-hub|ort|tch)"'
)
lock = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
match = forbidden_names.search(lock)
if match:
    error(f"forbidden model/runtime package remains in Cargo.lock: {match.group(0)}")

manifest_key = re.compile(
    r'(?m)^\s*(?:candle(?:-[\w]+)?|tokenizers|snm-ai|assistant-engine|hf-hub|ort|tch)\s*='
)
for manifest in ROOT.glob("crates/*/Cargo.toml"):
    text = manifest.read_text(encoding="utf-8")
    match = manifest_key.search(text)
    if match:
        error(f"forbidden model/runtime dependency remains in {manifest}: {match.group(0).strip()}")

# 2. The Assistant module must not contain a network/model-runtime path. The
# exact legacy model-directory cleanup constant is intentionally not matched.
assistant_pattern = re.compile(
    r"\b(?:ureq|reqwest|tokio|TcpStream|UdpSocket|download_model|candle|tokenizers)\b",
    re.IGNORECASE,
)
for path in sorted((ROOT / "crates/snm-app/src/assistant").rglob("*.rs")):
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if assistant_pattern.search(line):
            error(f"forbidden runtime/network reference in {path}:{line_number}: {line.strip()}")

# 3. Packaging and CI must not carry a model/helper artifact. Negative prose in
# product documentation is outside this scan.
artifact_pattern = re.compile(
    r"\b(?:flan-t5|models\.json|snm-ai|assistant-engine|assistant-model)\b",
    re.IGNORECASE,
)
for relative in tracked_files():
    parts = relative.parts
    if not (
        parts[0] == ".github"
        or (parts[0] == ".devin" and relative.name.startswith(("package", "release")))
        or parts[0] in {"scripts", "packaging"}
    ):
        continue
    path = ROOT / relative
    if not path.is_file():
        continue
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        continue
    for line_number, line in enumerate(text.splitlines(), 1):
        if artifact_pattern.search(line):
            error(f"model/helper artifact reference in packaging file {relative}:{line_number}")

# 4. Candle/tokenizer documentation must be gone outside the explicitly
# archived model-evaluation evidence. Negative statements about the old FLAN
# evaluation are allowed, but these two implementation dependency names are not.
dependency_doc_pattern = re.compile(r"\b(?:candle|tokenizers)\b", re.IGNORECASE)
for relative in tracked_files():
    parts = relative.parts
    if not (
        relative in {Path("README.md"), Path("REQUIREMENTS.md")}
        or (parts and parts[0] == "docs")
    ):
        continue
    if len(parts) >= 2 and parts[1] == "archive":
        continue
    path = ROOT / relative
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        continue
    for line_number, line in enumerate(text.splitlines(), 1):
        if dependency_doc_pattern.search(line):
            error(f"removed dependency documentation remains in {relative}:{line_number}")

# 5. Runtime coverage schema stays kind/count/timestamp only.
db_source = (ROOT / "crates/snm-app/src/db.rs").read_text(encoding="utf-8")
schema_match = re.search(
    r"CREATE TABLE IF NOT EXISTS assistant_coverage \(\s*(.*?)\s*\);",
    db_source,
    re.S,
)
if not schema_match:
    error("assistant_coverage schema is missing")
else:
    columns = [
        line.strip().rstrip(",")
        for line in schema_match.group(1).splitlines()
        if line.strip()
    ]
    expected = [
        "finding_kind TEXT PRIMARY KEY",
        "count INTEGER NOT NULL",
        "last_seen INTEGER NOT NULL",
    ]
    if columns != expected:
        error(f"assistant_coverage schema drifted from kind/count/last_seen: {columns}")

# 6. Embedded card inventory has exactly the owner-approved families/counts.
cards = json.loads(
    (ROOT / "crates/snm-app/src/assistant/playbooks/cards.json").read_text(encoding="utf-8")
)["cards"]
ids = [card["id"] for card in cards]
if len(ids) != 150 or len(set(ids)) != 150:
    error(f"original embedded playbook inventory is not exactly 150 unique cards: {len(ids)}")
letters = {card_id[3] for card_id in ids}
if letters != {"R", "T", "D", "N", "L"}:
    error(f"unexpected original embedded playbook families: {sorted(letters)}")
catalog_cards = json.loads(
    (ROOT / "crates/snm-app/src/assistant/playbooks/catalog-cards.json").read_text(
        encoding="utf-8"
    )
)["cards"]
catalog_ids = [card["id"] for card in catalog_cards]
if catalog_ids != ["PB-C01", "PB-C03", "PB-C04", "PB-C05", "PB-C06"]:
    error(f"catalog playbook inventory mismatch: {catalog_ids}")
baseline_purpose_cards = json.loads(
    (ROOT / "crates/snm-app/src/assistant/playbooks/baseline-purpose-cards.json").read_text(
        encoding="utf-8"
    )
)["cards"]
baseline_purpose_ids = [card["id"] for card in baseline_purpose_cards]
if baseline_purpose_ids != ["PB-B03", "PB-B04", "PB-U01", "PB-U02", "PB-U03"]:
    error(f"baseline/purpose playbook inventory mismatch: {baseline_purpose_ids}")
batch3_cards = json.loads(
    (ROOT / "crates/snm-app/src/assistant/playbooks/batch3-cards.json").read_text(
        encoding="utf-8"
    )
)["cards"]
batch3_ids = [card["id"] for card in batch3_cards]
expected_batch3_ids = [
    "PB-Y01", "PB-Y02", "PB-Y03", "PB-Y04", "PB-Y05", "PB-Y06",
    "PB-K01", "PB-K02", "PB-K03", "PB-K04",
    "PB-N26", "PB-N27", "PB-N28",
    "PB-H01", "PB-H02", "PB-H03", "PB-H04", "PB-H05", "PB-H06",
]
if batch3_ids != expected_batch3_ids:
    error(f"batch3 playbook inventory mismatch: {batch3_ids}")
all_ids = ids + catalog_ids + baseline_purpose_ids + batch3_ids
if len(all_ids) != 179 or len(set(all_ids)) != 179:
    error("combined embedded playbook inventory is not exactly 179 unique cards")

# 7. AI16 documentation, evidence, harness, and verification wiring remain
# present. These checks intentionally validate committed aggregate evidence and
# script wiring only; heavyweight harness execution belongs to verify-task.sh.
for relative in [
    "docs/assistant-coverage-report.md",
    "docs/assistant-dependencies.md",
    "docs/assistant-budgets.md",
    ".devin/gui-assistant-budget.sh",
    ".devin/ai16-assistant-budget-driver.py",
]:
    if not (ROOT / relative).is_file():
        error(f"required AI16 artifact is missing: {relative}")

budget_doc_path = ROOT / "docs/assistant-budgets.md"
if budget_doc_path.is_file():
    budget_doc = budget_doc_path.read_text(encoding="utf-8")
    for needle_text in [
        "bc6e6c5d5fdcf509b41f60f7297f7d0ae4da828673f55a5acd606055ad2d7efe",
        "57.087 ms",
        "276,011 bytes",
        "10,485,760 bytes",
        "whole-process",
        "Linux/Xvfb evidence only",
        "Assistant-specific polling timer",
    ]:
        if needle_text not in budget_doc:
            error(f"docs/assistant-budgets.md missing required evidence text: {needle_text}")

for relative, needle_text in [
    ("README.md", "docs/assistant-coverage-report.md"),
    ("README.md", "docs/assistant-budgets.md"),
    ("README.md", "docs/assistant-dependencies.md"),
    ("REQUIREMENTS.md", "exactly 179 embedded owner-approved cards, 169 implemented deterministic evaluator kinds, 2 retired duplicates, no batch-3 cards pending evaluator wiring, and the 8 original cards still deferred"),
    ("docs/assistant.md", "docs/assistant-coverage-report.md"),
    ("docs/assistant.md", "docs/assistant-budgets.md"),
    ("HANDOVER.md", "AI16 is complete and externally verified"),
]:
    path = ROOT / relative
    if not path.is_file() or needle_text not in path.read_text(encoding="utf-8"):
        error(f"{relative} is missing required AI16 documentation text: {needle_text}")

help_source = (ROOT / "crates/snm-app/src/help_format.rs").read_text(encoding="utf-8")
for needle_text in [
    "179 embedded owner-approved cards: 169 implemented deterministic kinds, 2 retired duplicates, no batch-3 cards pending evaluator wiring, and 8 original cards still deferred",
    "docs/assistant-budgets.md records exact numbers",
]:
    if needle_text not in help_source:
        error(f"in-app Assistant help is missing AI16 closeout text: {needle_text}")

wrapper_path = ROOT / ".devin/gui-assistant-budget.sh"
if wrapper_path.is_file():
    wrapper = wrapper_path.read_text(encoding="utf-8")
    if "target/release/spacenetmon" not in wrapper:
        error("budget harness does not require the externally built release binary")
    if re.search(r"\bcargo\b", wrapper):
        error("budget harness must not compile the application")

verify_source = (ROOT / ".devin/verify-task.sh").read_text(encoding="utf-8")
ai16_block = re.search(r'if \[ "\$ID" = "AI16" \]; then(?P<body>.*?)\nfi', verify_source, re.S)
if not ai16_block:
    error("verify-task.sh has no AI16 verification block")
else:
    for needle_text in [
        "./.devin/check-assistant-closeout.sh",
        "cargo run -p snm-app --bin playbook-lint",
        "assistant::store::tests::size_eviction_reaches_app_mutes_only_after_every_earlier_category",
        "./.devin/gui-assistant-budget.sh",
        "./.devin/check-security.sh",
        "git diff --exit-code HEAD -- crates/snm-app/src/assistant/playbooks/cards.json",
    ]:
        if needle_text not in ai16_block.group("body"):
            error(f"AI16 verification block is missing: {needle_text}")

if errors:
    print("assistant-closeout: FAIL", file=sys.stderr)
    for item in errors:
        print(f"- {item}", file=sys.stderr)
    sys.exit(1)
print("assistant-closeout: static dependency/schema/packaging checks PASS")
