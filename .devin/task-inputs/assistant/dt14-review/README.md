# DT14 new Assistant card wording — owner review material

Status: **template/dedup package only — owner wording has not been supplied, no
new card is approved, and nothing in this directory is embedded or shipped**.
The existing embedded `crates/snm-app/src/assistant/playbooks/cards.json` and
`golden-renders.txt` are untouched.

DT14's manual blocker is exact: section D of the deterministic-assistant
requirements says the owner prepares all new card text in batches of 8 and
approves it verbatim, while the implementation agent prepares no card wording.
No owner-written wording batch is present in the repository on 2026-12-22. This
directory contains only the deduplication audit, fact audit, and blank templates
needed for that manual step.

## File inventory

- `existing-rd-card-titles.tsv` — exact generated inventory of the existing
  PB-R/PB-D titles and firing conditions used for deduplication.
- `dedup-report.md` — duplicate audit. PB-P03 and PB-S03 are removed before
  wording templates because they overlap existing PB-D04 and PB-R09 respectively;
  both existing cards remain deferred for missing facts rather than implemented.
- `fact-availability.md` — exact evidence audit, especially the required
  PB-P02/PB-P05/PB-S01/PB-S03 verification. Those four cannot be implemented
  honestly from current facts as written.
- `batch-01-catalog-protocol-template.md` — blank owner-wording template for the
  seven retained catalog/protocol candidates.
- `batch-02-baseline-purpose-hygiene-template.md` — blank owner-wording template
  for the six retained baseline/purpose/hygiene candidates.

No filler cards were invented. The two batch files are shorter than eight because
deduplication left 13 candidates and the implementation-row families are kept
together. This is only a review packaging proposal, not a reinterpretation of the
owner's “batches of 8” requirement: the owner must explicitly accept short
batches, choose a different split, or supply additional complete requirements.

## Owner decisions needed before any implementation row can use a batch

1. Fill the blank card prose in one or both batch templates, or provide the same
   fields in another exact machine-readable/document form. Every user-visible
   word must be owner-written or explicitly owner-approved verbatim.
2. Supply or explicitly approve consequence-label text for the new families
   PB-C, PB-P, PB-B, PB-U, and PB-S. The current renderer has labels only for
   PB-R/PB-T/PB-D/PB-N/PB-L; without this decision the new ids cannot render.
   These labels are shared group UI text, so they are owner wording even though
   they are not inside one card.
3. Decide the PB-C01/PB-C06 precedence described in `dedup-report.md`: either
   PB-C01 must not fire when security-category-specific PB-C06 represents the
   same row, or the owner intentionally accepts both findings in a merged case.
4. Decide whether the fact-gap cards PB-P02, PB-P05, and PB-S01 should have
   wording prepared now for later use only if minimal honest facts are added, or
   be deferred before wording review. Preparing wording does not authorize a
   daemon schema/collection change.
5. Unless the owner explicitly overrides the deduplication report with a precise
   boundary/suppression rule, PB-P03 and PB-S03 remain removed. “Override” does
   not mean silently re-adding them to a batch.
6. Explicitly accept the two short family-preserving batches, choose a different
   split, or supply additional complete requirements. Dedup leaves 13 candidates,
   so the implementation agent cannot make two exact eight-card batches without
   inventing scope.

## Wording constraints for the owner-visible fields

These constraints come from the existing playbook lint/requirements and are
repeated here so the blank templates are self-contained:

- required prose fields: `title`, `fires_when`, `not_when`, `meaning`, `why`,
  `if_allowed`, `if_blocked`, `if_ignored`, and ordered `steps`;
- optional schema-v2 prose field: `false_positive` (one sentence only when
  supplied);
- adjust instructions are user-visible/verbatim text and must also be owner
  supplied when a card has an adjust action;
- each text field has the existing 80-word maximum; keep the plain explanatory
  voice used by the approved inventory;
- `not_when` must name important negative evidence explicitly rather than saying
  “not when this does not apply”;
- variables use `{snake_case}` placeholders in prose. The implementation agent
  may derive the machine `vars` list and evidence/confidence metadata from the
  approved placeholders/facts, but may not add or rewrite prose;
- do not use the judgmental words `safe`, `secure`, `dangerous`, `malware`,
  `hacked`, `infected`, `trusted`, or `virus` in new prose;
- do not claim completeness that bounded evidence cannot prove. In particular,
  PB-P02 cannot currently say more than the evidence supports, and PB-P05/S01
  cannot claim exact rolling-window counts until those facts exist;
- catalog domain-purpose and port metadata are descriptive infrastructure facts,
  never block/allow recommendations or enforcement inputs;
- C04, C05, and all U cards are informational severity Low and hidden when
  Sensitivity is Low. The sensitivity control itself is later DT18 work.

## How approval should be recorded

When the owner supplies wording, record the exact outcome in the DT14 task row
before implementation starts: approved verbatim, approved with exact edits, or
partially approved by card id. The implementation agent must then regenerate a
machine-readable candidate and golden renders in a **separate** new-card golden
file. Existing `golden-renders.txt` remains byte-locked.

Approval of wording is not approval of missing daemon facts. DT15/DT16/DT17
still must verify facts first, implement only the minimal deterministic fact
source allowed by the owner/queue guidance, or honestly defer the exact card.
