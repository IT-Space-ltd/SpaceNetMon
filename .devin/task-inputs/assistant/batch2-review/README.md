# Playbook batch 2 — owner wording review material (AI15)

Status: **proposal only — not approved, not shipped**. No text in this
directory is part of the embedded playbook or any product code path. The
embedded `crates/snm-app/src/assistant/playbooks/cards.json` and its golden
renders are untouched (the wording diff below is purely additive: 0 deletions,
3417 insertions). Do not treat this material as approved until owner wording
approval is explicitly recorded in `.devin/SpaceNetMon-Task.md`.

## What is being reviewed

106 new playbook cards growing the embedded playbook from 44 toward 150 cards
(44 + 106 = 150 total in the merged candidate). Families:

- PB-R17..PB-R50 — 34 rules/firewall/system-state cards
- PB-T13..PB-T32 — 20 threat/scorecard cards
- PB-D09..PB-D30 — 22 DNS/resolver/adblock cards
- PB-N06..PB-N25 — 20 network-inventory cards
- PB-L04..PB-L13 — 10 TLS-inspection cards

## File inventory

- `batch2-cards.json` — the 106 proposed cards in the exact playbook schema.
- `batch2-merged-candidate.json` — embedded 44 cards + batch 2, the exact file
  that would replace `cards.json` if approved unchanged.
- `batch2-wording.diff` — unified diff of embedded `cards.json` vs the merged
  candidate. Purely additive; no existing card wording is modified.
- `batch2-golden-renders.txt` — golden render of each batch-2 card with sample
  fact values, in the same render format the product uses.
- `batch2-merged-golden-renders.txt` — golden renders of all 150 merged cards;
  the first 44 render byte-identically to the existing embedded renders.
- `batch2-fact-matrix.tsv` — per-card positive fact evidence, negative/not-when
  evidence, and adjust target. This is the no-invented-facts audit trail.

## How to review

Read the wording diff (`batch2-wording.diff`) or, faster, the golden renders
(`batch2-golden-renders.txt`), which show exactly what a user would see. The
fact matrix shows why each card is allowed to exist. If you prefer
sample-plus-diff review for future batches instead of full review, say so
explicitly; that change of review mode must itself be recorded in the task
file per the AI15 detail section.

Outcomes to record in the task row notes:

- approve all 106 verbatim, or
- approve with edits (edit `batch2-cards.json` or list per-card edits; the
  implementation agent then regenerates the merged candidate, diff, renders,
  and validation), or
- reject/defer specific cards by id — they will be dropped or recorded as
  deferred with exact missing-fact evidence.

## Validation already performed

Lint-equivalent validation of all 106 cards passes with zero issues, using a
faithful replication of every rule in
`crates/snm-app/src/assistant/playbooks/mod.rs` `validate_document`:

- required text fields present and within the 80-word limit (including
  `not_when`)
- severity hints valid
- variable names valid, unique, and every declared variable is used in a
  template text or declared prefill key; no undeclared placeholders; no
  malformed placeholders
- adjust targets all registered in `KNOWN_ADJUST_TARGETS`; adjust instructions
  within word limits; prefill keys/actions valid unique lower-keys
- negation consistency (`meaning` negations do not contradict
  `if_allowed`/`if_blocked`/`if_ignored`)

Additional consistency checks performed:

- Every adjust prefill key is one the typed `plan_adjustment` planner in
  `crates/snm-app/src/assistant/adjust.rs` actually consumes, and every
  planner-required key (`address` for forwarded-device rules, `item_key` for
  scorecard details, `domain`/`pattern` for personal adblock lists, `app` for
  app details) is present where required, so no adjust action can fail with
  `MissingFact` at runtime.
- Matrix ids, titles, and adjust targets match the card files exactly
  (machine-checked).
- The golden renderer reproduces the existing 44 embedded renders exactly,
  so batch-2 renders are representative of product output.

## Fact feasibility audit (no invented facts)

Every one of the 106 cards is implementable from facts the existing
collectors in `crates/snm-app/src/assistant/facts.rs` already emit; no card
was deferred. Notable evidence decisions:

- **Saturation vs truncation.** Collector-side `*_rows_truncated` counters
  only count rows dropped when a source exceeds the collector cap. Where the
  daemon/source bound is below the collector cap (blocked history 100 < 512,
  resolver query log 500 = 500, network inventory 512 = 512, TLS scopes
  256 = 256), a truncation counter can never fire. Those cards were therefore
  written as **capacity-reached** findings instead (PB-T29, PB-D17, PB-N24,
  PB-L12), comparing row counts against documented capacities. Implementation
  must centralize/share those capacity constants (daemon blocked retention,
  resolver log bound, network inventory bound, TLS scope validation bound)
  rather than hard-coding numbers in the evaluator.
- PB-T28 (scorecard rows), PB-T31 (threat-hit rows), PB-D21 (adblock lists),
  PB-D22 (personal list lines), and PB-L13 (TLS flows, daemon bound 512 >
  collector 256) keep truncation-counter evidence because the source can
  genuinely exceed the collector bound. PB-D21 is honest but practically
  rare: it requires more than 256 enabled/known adblock lists.
- **Open-port cards (PB-N15..PB-N22)** are deliberately worded as positive
  historical active-discovery observations ("was seen open"), never as
  current-state or scan-completeness claims, because inventory never records
  closed-port negative evidence.
- **PB-T30** is platform-honest: it only fires where outbound process
  attribution is implemented, never on platforms that honestly lack it.
- **PB-R31/PB-R32** pin facts (`program_sha256_present`,
  `program_script_sha256_present`) are already collected per firewall rule.
- **PB-D18** uses the existing `adblock.paused_until` timestamp fact.

## What happens after approval

Once owner approval is explicitly recorded in the task file, implementation
proceeds in a later phase: embedded cards replaced with the approved merged
candidate, `STARTING_PLAYBOOK_COUNT`/`STARTING_PLAYBOOK_IDS` inventory
reworked, evaluators added per the fact matrix, focused positive/negative
finding tests, golden renders regenerated, and `playbook-lint` plus workspace
verification run in the external verification phase. If cards were edited or
dropped during review, the evaluation set for AI14/AI16 must record the exact
gap per the sequencing amendment.
