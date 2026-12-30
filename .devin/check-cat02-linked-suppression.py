#!/usr/bin/env python3
"""Read-only CAT02 static boundary checks."""
from pathlib import Path
import re
import subprocess
import sys

FAILURES = []


def fail(message: str) -> None:
    FAILURES.append(message)


def require(condition: bool, message: str) -> None:
    if not condition:
        fail(message)


root = Path(__file__).resolve().parent.parent
catalog_eval = (root / "crates/snm-app/src/assistant/catalog.rs").read_text()
facts = (root / "crates/snm-app/src/assistant/facts.rs").read_text()
scorecard = (root / "crates/snm-app/src/scorecard/ui_glue.rs").read_text()
assistant_glue = (root / "crates/snm-app/src/assistant/ui_glue.rs").read_text()
fact_report = (root / "docs/assistant-fact-report.md").read_text()
assistant_docs = (root / "docs/assistant.md").read_text()

require('("PB-C06", Severity::Medium)' in catalog_eval, "PB-C06 medium mapping missing")
require('("PB-C01", Severity::Low)' in catalog_eval, "PB-C01 low mapping missing")
require(
    "catalog_linked_service_domain_matches_destination" in catalog_eval,
    "catalog evaluator does not collect the linked-service match fact",
)
suppression = re.search(
    r"fn evaluate_expected_destination\([\s\S]*?\n}\n\nfn evaluate_install_folder",
    catalog_eval,
)
require(suppression is not None, "could not isolate evaluate_expected_destination")
if suppression:
    body = suppression.group(0)
    require(
        "host_matches_exact_or_dot_boundary" in body,
        "expected suffixes do not use the exact/dot-boundary matcher",
    )
    require(
        "catalog_expected_domain_suffixes" in body
        and "catalog_linked_service_domain_matches_destination" in body,
        "suppression body does not name both the expected list and linked match fact",
    )

require(
    "pub catalog_linked_service_domain_suffixes: Arc<Vec<String>>" in scorecard,
    "ScoredItem does not carry post-scoring linked-service suffixes",
)
require(
    "linked_service_domains(&catalog_entry_name)" in scorecard,
    "scorecard worker does not copy Catalog::linked_service_domains",
)
require(
    '"catalog_linked_service_domain_matches_destination"' in facts
    and "host_matches_exact_or_dot_boundary" in facts
    and "item.catalog_linked_service_domain_suffixes" in facts,
    "fact collector does not derive the linked-service match fact with the shared matcher",
)
require(
    '"catalog_linked_service_domain_suffixes"' not in facts,
    "broad linked-service suffix lists must not be copied into the fact snapshot",
)
require(
    "item.catalog_linked_service_domain_suffixes" in assistant_glue,
    "review signature does not include linked-service suffixes",
)
require(
    "catalog_linked_service_domain_matches_destination" in fact_report,
    "assistant fact report does not document the new fact",
)
require(
    "PB-C01" in fact_report and "PB-C06" in fact_report,
    "assistant fact report does not record the exact CAT02 card ids",
)
require(
    "PB-T16/T17/T18" in assistant_docs and "never creates a finding" in assistant_docs,
    "assistant documentation does not state the narrow suppress-only boundary",
)

changed = subprocess.run(
    ["git", "diff", "--name-only", "HEAD", "--"],
    cwd=root,
    check=True,
    text=True,
    stdout=subprocess.PIPE,
).stdout.splitlines()
protected_prefix = "crates/snm-app/src/assistant/playbooks/"
protected_changed = [
    name
    for name in changed
    if name.startswith(protected_prefix)
    and (name.endswith(".json") or name.endswith("golden-renders.txt"))
]
require(
    not protected_changed,
    "CAT02 changed protected playbook/golden files: " + ", ".join(protected_changed),
)

if FAILURES:
    for failure in FAILURES:
        print(f"FAIL: {failure}", file=sys.stderr)
    raise SystemExit(1)
print("CAT02 linked-service suppression static boundary checks passed")
