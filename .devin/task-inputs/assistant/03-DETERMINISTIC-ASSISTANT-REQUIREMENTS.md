# Deterministic Assistant: final requirements for feature/2.0.0

Owner-supplied requirements, 2026-12-21. These requirements were originally provided in chat and are preserved here as the authoritative input for the DT rows.

These requirements are written for the branch as of `df5b116`, in chat only. The branch has already changed the owner's plan in four ways:

1. **Cards already there.** The branch has 150 owner-approved cards. About half of the cards the owner had proposed already exist, for example new destination (T08, T16), beaconing (T21), cleartext (T09, T22), listening on all interfaces (T11, T23) and local-baseline deviation (T26).
2. **Wording stays untouched.** Approved wording is byte-locked by `golden-renders.txt`. So there are no wording variants and no "Detailed" text. Everything below is additive.
3. **No CB01j to CB01l or CB07 rows in the queue.** The owner found none. `docs/threat-feed-research.md` exists, dated 2026-12-19 with 24 candidates, so TI-R looks done. It has not been re-read.
4. **The earlier SEC specs are not queued.** If the antivirus, monitoring and security-tool batches are still wanted, they need to be added to the queue separately.

## A. Close the model path

**DET-01** The product has no language model. Decision date 2026-12-21, based on the FLAN-T5-small and FLAN-T5-base evaluations (the FLAN-T5-base report is outside the repo, on the developer's machine). Deterministic cards remain the only source of "In plain words".

**DET-02** Queue bookkeeping first, with no code change. Use `taskfile.sh`:

- AI14 → done, "closed by owner decision 2026-12-21, model path dropped, evidence kept". Remove the sentence that authorizes the retry.
- AI10 to AI13 stay done, with the note "superseded, code removed in DT02".
- AI16 and QL07 become pending, with the scope rewritten as "deterministic assistant final docs, budgets and gate".
- AI-GATE keeps its record.

**DET-03** Remove the code (DT02). Remove the crates `snm-ai` and `snm-ai-helper`; `assistant/model_helper.rs`, `model_package.rs`, `rewrite.rs`; `models/`, `models.json`; `tools/quantize-model.sh`, `tools/tensor-tools/`, `tools/check-ai-no-network.sh`, `.devin/check-ai10-helper.sh`. Also remove their entries in workspace `Cargo.toml`, `snm-app/Cargo.toml`, `Cargo.lock`, `deny.toml`, `THIRD-PARTY.md`, CI, the installers and release packaging. The assistant-engine feature goes too. After removal, `Cargo.lock` should be back near the main package count (717), and the doc text about candle and tokenizers is gone.

**DET-04** Keep: the 150 cards, evaluators, dismissals, feedback, coverage, thresholds, retention and reset, and the review panel. Move the evaluation evidence (`eval/` and the reports) into `docs/archive/model-evaluation/`, with one paragraph saying why the model path was dropped.

**DET-05** User-visible changes (DT03):

- The top-bar button and the Settings category are both Assistant. The word "AI" no longer appears in the UI, docs or help.
- Remove the "Enable AI summaries" link, the Download and Remove model controls, the thread and idle settings, the model-quality note and the "AI-generated summary" label.
- The `assistant_cache` rewrite rows are no longer used. On first start of 2.0 the app drops those rows and removes the app-owned model directory `<data dir>/models/flan-t5-small-v1/` if it exists. It deletes nothing else, and unknown stored setting keys are ignored.

**DET-06** GitHub release. The tag `model-flan-t5-small-q6k-v1` and its release assets are outside the repo. Whether to delete them is the owner's decision.

**DET-07** Gates after removal: `cargo fmt`, `cargo check --workspace`, `cargo test --workspace`, `playbook-lint` (150 cards, `golden-renders.txt` byte-identical), `check-static.sh` and `check-security.sh`.

## B. Playbook and display extensions (additive)

**DET-08** Card schema version 2 with optional fields only. Existing cards stay valid and unchanged. New optional fields: `evidence` (fact ids shown under "What we saw", max 5), `confidence_rule`, `related` (max 3 card ids), `false_positive` (one sentence), and `suggest` (ordered option ids). The lint rules for existing fields stay, and unknown fields still fail.

**DET-09** Forbidden-word lint applies to new or changed text only. Words: safe, secure, dangerous, malware, hacked, infected, trusted, virus. The approved 150 cards use several of these in negated or explanatory sentences (about 25 cards), and they are not reworded.

**DET-10** Glossary. About 40 terms, each with a definition of 25 words or fewer (DNS, resolver, TLS, port, listener, beaconing, cleartext, threat list, baseline, ASN, CDN, and similar). The panel underlines matching words in card text and shows the definition as a tooltip. Matching is done by a term table at display time, so no card text changes. Terms: owner approves the definitions.

**DET-11** "What we saw" and confidence. If the panel doesn't already show finding facts, add a block listing the card's evidence facts in plain formatted lines (sizes, times, port with service name). Confidence is shown as Low, Medium or High:

- High: facts from two or more groups agree. The groups are identity, destination, behaviour and protocol.
- Medium: one strong fact, or two weak facts from one group.
- Low: one weak fact.

Confidence never changes severity, ordering or approved wording.

**DET-12** Suggested next step. A short, ordered list of at most 3 options built only from the card's existing adjust actions plus Keep watching (the existing dismissal) and Mute for this app. Each option shows the matching consequence line from `if_allowed` or `if_blocked`. Rules:

- nothing is applied without a click, and Adjust still only navigates to the existing editor;
- if the app matches the protected system path or is in a catalog operating-system or security category, the Block and Delete options are not offered first, and the card shows "Check the app's details first";
- if the user decided on the same app and destination before, the panel says so under "What we saw" and puts the same choice first.

**DET-13** Expected-destination suppression (owner decision, default yes). When a known app connects to a domain on its catalog expected-domain list, the evaluators of PB-T08, T16, T17 and T18 do not fire. This is an evaluator condition only and does not change approved card text. It is recorded in `docs/assistant.md`.

## C. Data extensions

All additions are CC0 project-curated facts with sources, added through the catalog builder lint, and are not inputs to firewall or scorecard decisions (the existing test stays).

**DET-14** Catalog tables (additive schema bump): `entry_expected_domains` (domain suffix plus purpose: sync, update, licence, telemetry, auth, api, cdn, crash-report); `entry_location_hints` (usual install folders per OS); `if_blocked` (≤ 120 characters, effect only, no advice); `background_class` (always-on, on-demand, scheduled, updater, interactive); `dual_use` flag.

**DET-15** Domain purpose tags for about 300 well-known suffixes: update, telemetry, crash-report, ads, cdn, cloud-api, auth, ocsp-crl, time-sync, captive-portal, push, package-registry, dns-resolver.

**DET-16** Port table. Add per port: purpose, cleartext, usually_internal, one factual note, for about 120 ports. `MALWARE_PORTS` stays as is.

**DET-17** Local baseline, additive local tables. Per app: first seen, destinations (max 200, with counts and last seen), hourly byte totals for 14 days, and file size plus modified time. Updated from events the daemon already handles, aggregated when the Assistant opens or in the existing maintenance tick. No new polling and no hashing.

**DET-18** Baseline rules. Baseline findings need at least 7 days and 200 connections for that app. Retention: 30 days for destinations, 14 days for hourly totals. A Learn normal behaviour switch (default on) and a Clear learned data button live in Settings. Baseline data counts inside the existing 10 MiB assistant bound. Eviction order is cache, then oldest baseline rows, then feedback, then coverage.

**DET-19** Every expected domain, purpose tag and `if_blocked` line comes from official docs or real installs. Items without a source are skipped and listed in the report.

## D. New cards

New series, to avoid colliding with existing ids. All text is prepared by the owner in batches of 8, approved verbatim by the owner, then embedded, the same process as AI15. The implementation agent prepares nothing itself and does not ship unapproved wording.

| Card | Fires when | Needs |
|---|---|---|
| PB-C01 | Known app connects to a domain outside its expected list (app has at least one) | DET-14 |
| PB-C03 | Name matches a catalog entry that has location hints, but the file is in another folder | DET-14 |
| PB-C04 | Tool marked dual-use makes an outbound connection | DET-14 |
| PB-C05 | Remote-access-category app has an active connection | catalog category |
| PB-C06 | Security-category app connects outside its expected list | DET-14 |
| PB-P02 | Connection to an IP address with no preceding DNS lookup | DNS facts (verify) |
| PB-P03 | App uses its own encrypted DNS instead of the system resolver | port and domain tags |
| PB-P05 | Many refused connections to the same port on different hosts | existing counters (verify) |
| PB-B03 | Interactive-class app has traffic in an hour with none in 14 days | DET-14, DET-17 |
| PB-B04 | Program file size or modified time changed since last seen | DET-17 |
| PB-U01 | Connection looks like an update service | DET-15 |
| PB-U02 | Connection looks like telemetry or crash reporting | DET-15 |
| PB-U03 | Connection to time, certificate-check or captive-portal service | DET-15 |
| PB-S01 | Same app caused 5 or more prompts in a day | prompt data (verify) |
| PB-S03 | A temporary allow expired and the app is still active | rule data (verify) |

Dropped because the branch already covers them: new destination (T08, T16, T17, T18), cleartext (T09, T22), listening on all interfaces (T11, T23), temporary or download folder (T24), volume spike (T20), beaconing (T21), baseline deviation (T26), unused and shadowed rules (R01, R03). Devin lists the existing R and D card titles first, and any new card that duplicates one is removed from the table before approval material is made.

Informational cards (the U cards, C04, C05) have severity Low and are hidden when Sensitivity is Low.

## E. Settings → Assistant

**DET-20** Keep the existing items (restore dismissed, reset assistant data). Add:

- Sensitivity: Low, Normal, High. A multiplier on the values in `thresholds.rs`: Low ×2, High ×0.5.
- Finding groups: checkboxes for Rules, Threats, DNS, Network, TLS, Catalog, Protocol, Baseline, Purpose, Hygiene.
- Learn normal behaviour and Clear learned data (DET-18).
- A Muted list with Unmute.

**DET-21** Threshold numbers live only in `thresholds.rs`. Defaults for new rules at Normal: unusual hour 14 days with no traffic, refused connections 20 per minute, prompt fatigue 5 per day.

## F. Quality

**DET-22** Every new card has fixtures for fires, does not fire, and not-when, plus a golden render added to a separate file. The existing `golden-renders.txt` is not touched.

**DET-23** Tests for: determinism (same facts, same output in any order), coverage (every finding kind has a card, every evidence, related and glossary id exists), the DET-12 safety rule, expected-destination suppression (DET-13), baseline thresholds, and catalog builder lint for the new tables.

**DET-24** Budgets measured in the final row: Assistant open time, memory change, CPU gate, baseline store size. No new continuous work.

**DET-25** Honest limits stay in the docs: Linux evidence only unless tested elsewhere, and the 24 original deferred cards remain deferred.

## G. Queue rows (in order)

| Row | Task |
|---|---|
| DT01 | Queue bookkeeping (DET-02). Do this first so the retry cannot start. |
| DT02 | Remove model code, crates, tooling, packaging and dependencies (DET-03, DET-04, DET-07). |
| DT03 | UI, Settings, docs and startup cleanup (DET-05). |
| DT04 | Card schema v2 (optional fields), lint changes (DET-08, DET-09). Existing cards and goldens untouched. |
| DT05 | Glossary and tooltips (DET-10). |
| DT06 | "What we saw" and confidence (DET-11), if not already shown. |
| DT07 | Suggested next step (DET-12). |
| DT08 | Catalog table additions, builder and lint, no data (DET-14). |
| DT09 | Catalog data, batch 1: about 150 common apps. |
| DT10 | Catalog data, batch 2: about 150 apps and about 300 domain tags (DET-15). |
| DT11 | Port table extension (DET-16). |
| DT12 | Local baseline store, switch and clear (DET-17, DET-18). |
| DT13 | Expected-destination suppression (DET-13). Needs DT09. |
| DT14 | New card wording batches: review material, blocked-manual until owner approval. |
| DT15 | Evaluators and cards for groups C and P. |
| DT16 | Evaluators and cards for groups B and U. |
| DT17 | Evaluators and cards for group S. |
| DT18 | Settings additions (DET-20, DET-21). |
| AI16 | Rescoped: coverage report, budgets (DET-24), final docs. |
| QL07 | Final assistant quality gate, run once. |

DT05 to DT07 and DT08 to DT12 are independent groups and can run in either order.

## H. Verify first (nothing here is confirmed)

- Whether the review panel already shows finding facts and a confidence label (DT06 may reduce to nothing).
- Whether the catalog schema number and builder have changed on this branch since main.
- Whether rule hit counters, prompt counts and DNS-before-connect facts exist for PB-S01, PB-S03, PB-P02 and PB-P05.
- Existing R and D card titles, to remove duplicates before approval material (DET, section D).
- How `taskfile.sh` handles setting AI10 to AI13 notes and unblocking AI16 and QL07 together.
- Whether any other file refers to `snm-ai` or `models.json` (installers, CI, `deny.toml`, `AGENTS.md`).
- Whether `main.rs` (20,854 lines) can stay untouched by this work.

## I. Owner decisions (defaults if not answered)

- Delete the GitHub release assets for the model tag. (default: yes, after DT02 merges)
- Expected-destination suppression of T08, T16, T17 and T18 (DET-13). (default: yes)
- Baseline learning on by default. (default: on)
- Hungarian text: not now. (default)
- Whether to add the earlier SEC batches (security-tool catalog rows CB01j to CB01l) to this queue. (default: yes, after DT10, as separate rows)
