# DT14 new Assistant card wording — owner-approved input

Status: **owner wording approved on 2026-12-22; approved input exists, but no
new card is embedded or shipped yet**. The existing embedded
`crates/snm-app/src/assistant/playbooks/cards.json` and `golden-renders.txt`
remain untouched.

## Owner approval

Owner approval record, verbatim:

> Owner approved 2026-12-22 verbatim: PB-C01, C03, C04, C05, C06 and PB-B03,
> B04, U01, U02, U03; shared labels If you allow it / If you block it / If you
> ignore this for PB-C, PB-B, PB-U; PB-C06 suppresses PB-C01 for the same
> security-category row; two short batches of five accepted; PB-P03 and PB-S03
> stay removed; PB-P02, PB-P05, PB-S01 deferred (facts unavailable).

Consequences:

- two short batches of five are accepted;
- shared consequence labels for PB-C, PB-B and PB-U are exactly `If you allow
  it`, `If you block it`, and `If you ignore this`;
- PB-C06 suppresses PB-C01 for the same security-category row;
- PB-P03 and PB-S03 remain removed as duplicates;
- PB-P02, PB-P05 and PB-S01 are deferred because facts are unavailable;
- DT17 is closed as deferred rather than implemented.

## Approved implementation input

- `batch-01-catalog-approved.json` — PB-C01, PB-C03, PB-C04, PB-C05, PB-C06;
  SHA-256 `e6d61777829eb09f381efab5cf2545fe237dcc61f89e9c40fbd62ae45ee2a194`.
- `batch-02-baseline-purpose-approved.json` — PB-B03, PB-B04, PB-U01, PB-U02,
  PB-U03; SHA-256 `9b78f2e1cb4ea5a16743955a8e5b65e7d476cabd653e7d8b4e87165114d37b12`.

The JSON files are the authoritative owner-approved wording input. Their prose
must be embedded verbatim. Implementation-only machine fields may be derived
later, but approved prose bytes must not be rewritten.

Where an owner `adjust_spec` only names a target, implementation must use only
existing approved target/instruction wording or report the exact gap; it must
not invent additional user-visible prose.

## Historical review material retained for context

- `existing-rd-card-titles.tsv` — generated inventory of existing PB-R/PB-D
  titles and firing conditions used for deduplication.
- `dedup-report.md` — duplicate audit supporting removal of PB-P03 and PB-S03.
- `fact-availability.md` — evidence audit supporting deferral of PB-P02,
  PB-P05, PB-S01 and PB-S03.
- `batch-01-catalog-protocol-template.md` — obsolete blank owner-wording
  template retained only for audit history.
- `batch-02-baseline-purpose-hygiene-template.md` — obsolete blank
  owner-wording template retained only for audit history.

Do not use the obsolete blank templates as implementation input.

## Implementation constraints repeated for DT15/DT16

- Existing `cards.json` prose and `golden-renders.txt` for the 150 approved
  cards remain byte-locked.
- New card golden renders go in a separate new golden file.
- PB-C04, PB-C05 and all implemented PB-U cards are fixed informational Low and
  hidden when Sensitivity is Low.
- PB-C01 must not fire when PB-C06 owns the same security-category row.
- PB-B03 and PB-B04 fire only when baseline learning is on and the app's
  baseline is ready.
- Catalog and baseline facts are copied only to `ScoredItem` or a sibling
  display-only struct after scoring. They must never enter `ItemContext`,
  preference features, firewall decisions, or score weights.
- Host matching uses one shared exact-or-dot-boundary function.
- Every implemented card needs positive, negative and not-when fixtures.
