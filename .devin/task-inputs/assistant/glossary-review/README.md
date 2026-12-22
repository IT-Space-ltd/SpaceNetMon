# Assistant glossary — owner definition review material (DT05)

Status: **approved with edits — shipped in DT05**.
The approved table is embedded verbatim in the application as
`crates/snm-app/src/assistant/glossary.json`. The embedded playbook and golden
renders remain untouched:

- `crates/snm-app/src/assistant/playbooks/cards.json` SHA-256
  `9382d1b171cd236874a1ddfc452c53b9b1d5c21010f731c364009f7bcb27aacf`
- `crates/snm-app/src/assistant/playbooks/golden-renders.txt` SHA-256
  `da82efac79ef8487479791f8654dbb19422bd7399dda14513b087610f72a68c3`

Owner approval with exact edits was recorded in `.devin/SpaceNetMon-Task.md`
on 2026-12-21. The approved machine-readable table is `glossary-candidate.json`;
its approved SHA-256 is
`9741b3963fffe0161eed35914c294fb4d7f6df78925ca7188724fe0862a23f10`.

## What is being reviewed

A candidate table of **44 glossary terms**, each with one concise definition of
at most 25 words. The DET-10 required terms are all present: DNS, resolver,
TLS, port, listener, beaconing, cleartext, threat list, baseline, ASN, and CDN.
The remaining entries cover protocol, firewall, Scorecard, network-inventory,
identity, and pin terms that occur in the approved card text.

The exact approved user-visible definitions are easiest to review in
`glossary-review.tsv`. `glossary-candidate.json` is the exact machine-readable
term table approved for embedding; its approved SHA-256 is
`9741b3963fffe0161eed35914c294fb4d7f6df78925ca7188724fe0862a23f10`.

## File inventory

- `glossary-review.tsv` — flattened review sheet: id, display term, proposed
  match aliases, definition word count, and definition.
- `glossary-candidate.json` — schema-versioned machine-readable approved term
  table. The shipped embedded glossary is byte-identical to this file.
- `glossary-match-audit.tsv` — informational count of exact canonical/alias
  matches in the currently rendered card fields (title, meaning, why,
  consequences, and steps), plus matching card ids.
- `glossary-validation.txt` — implementation-phase validation summary.

## Proposed non-shipping matching contract

The aliases and matching contract are implementation proposals; the owner is
specifically asked to approve or edit the **definitions**. They are included in
the same package so review can show how the terms would be recognized without
changing approved card bytes.

Proposed deterministic matching after approval:

1. Match only the canonical terms and explicit aliases in the approved term
   table. There is no stemming, fuzzy matching, or invented pluralization.
2. Scanning is left-to-right and case-insensitive for ASCII term text, with
   Unicode alphanumeric boundaries. At each position the longest matching key
   wins, so overlapping aliases resolve deterministically.
3. Only approved static playbook template prose is eligible for decoration.
   Template placeholders, and substituted fact values such as application
   names, device names, domains, addresses, paths, and daemon error strings,
   must not be treated as glossary source text, even if they happen to contain
   a term.
4. Existing approved card JSON and golden-render bytes remain unchanged.
   Decoration happens at display time through the term table.
5. If implementation uses styled markup, every static or substituted plain-text
   piece must be escaped so fact values cannot inject markup, links, or fake
   glossary decoration.
6. Local Slint 1.19.1 API inspection shows `StyledText` underline support and
   a native `Tooltip` element, but the tooltip is hover-triggered and therefore
   cannot be the only access path. Implementation may use styled markup,
   glossary-specific links, or segmented text, paired with a bounded in-panel
   definition callout available on keyboard focus and click or activation.
   Reduced-width text wrapping must remain readable.

## Validation already performed

Implementation-phase validation used a small local Python audit plus read-only
local Slint 1.19.1 API inspection; no heavyweight compile or test command was
run, and no product Rust code changed.

Validation results recorded in `glossary-validation.txt`:

- 44 terms;
- definition lengths 8–22 words against the 25-word limit;
- all 11 DET-10 explicitly named concepts present;
- unique lowercase hyphenated ids;
- unique case-insensitive canonical/alias keys;
- single-line definitions ending in a sentence terminator;
- none of the playbook forbidden judgmental words (`safe`, `secure`,
  `dangerous`, `malware`, `hacked`, `infected`, `trusted`, `virus`) appears in
  a proposed definition.

The match audit is informational rather than a completeness proof. `asn` has
no exact current visible-card canonical/alias match even though DET-10 names it
explicitly and network-owner/country evidence is ASN-derived. `plaintext DNS`
is recognized through the visible alias `plaintext upstream resolver` as well
as direct plaintext/unencrypted-DNS wording. Current approved cards often use
synonyms such as `unencrypted`, `blocklist`, `listening`, `daemon`, or
`routed traffic`; those aliases are visible in `glossary-review.tsv` for
review.

## How to review

Please review the definition column in `glossary-review.tsv` for meaning,
plain-language clarity, and whether any term should be removed or added. The
aliases are not independently written user explanations, but please flag any
alias that would be misleading when underlined in card text.

Outcomes to record explicitly in the DT05 task notes:

- approve all 44 definitions verbatim; or
- approve with edits, listing exact replacement definitions/terms; or
- reject/defer specific ids while approving the rest, if partial approval is
  acceptable to the owner.

## What happens after approval

Only after explicit approval may implementation embed the approved term table
and add the display-time matcher/UI. That implementation must add focused
coverage for glossary schema/id uniqueness and references, the 25-word lint,
deterministic matching/overlap/alias/boundary behavior, protection of
substituted fact values, and reduced-width Assistant panel behavior where
practical. It must not edit approved playbook card bytes or golden renders.
