# Archived Assistant model evaluation evidence

This directory preserves the maintainer-only FLAN-T5-small evaluation produced before the model path was closed. It is historical evidence only: it is not application runtime code, not part of CI, and not a supported way to rebuild or reintroduce a model.

Owner decision, 2026-12-21: FLAN-T5-small passed the numeric shape/latency/memory gates but was not approved for meaning preservation or practical simplification value. The separate non-integrated FLAN-T5-base experiment exceeded the resource budget and mostly copied its input. Deterministic playbook cards are therefore the only source of **In plain words** text in Space Net Monitor.

Files:

- `inputs.jsonl` — the unchanged comparable set of 60 hand-written synthetic masked inputs, 12 per playbook group, covering original and batch-2 cards plus platform-sensitive wording;
- `run_evaluation.py` — the standard-library-only harness used at the time with an already-built `spacenetmon-ai` helper;
- `check_evaluation.py` — the consistency checker used while the evaluation was being prepared;
- `results/plain-v1/` — baseline prompt outputs, aggregate metrics, and owner-review samples;
- `results/plain-v2/` — corrected-prompt outputs, aggregate metrics, and owner-review samples;
- `REPORT.md` — exact commands, artifact hashes, measurements, hard-gate position, limitations, package-contract caveat, and the final owner-decision outcome;
- `owner-decision.json` — machine-readable closure record; exact row-by-row wrong counts are null because the owner rejected the overall meaning/value rather than adjudicating every row.

The helper, model packaging tooling, model package contract, and product rewrite path were removed in DT02. The scripts remain only so the archived measurements can be audited; they are expected to reference paths and binaries that no longer exist in the product tree.
