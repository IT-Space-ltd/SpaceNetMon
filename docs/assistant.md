# Space Net Monitor Assistant

The Assistant is a local deterministic review feature and does not use a cloud service, language model, helper inference process, model package, or model download. Its findings, severity, ordering, plain-words explanations, consequences, steps, and adjustment navigation all come from deterministic facts and embedded owner-reviewed playbook cards.

## What it does

The **Assistant** button opens a review panel with findings derived from facts already held by the application:

- firewall status, rules, groups, blocked rows, forwarding information, DNS-bypass configuration, forwarded-device rules, and threat-indicator hits;
- adblock status, lists, personal lists, and the bounded recent-query evidence already available to the UI;
- TLS inspection status and scoped configuration cached by the firewall UI;
- published Scorecard items and factors;
- passive or opt-in active local network inventory.

Collection runs on a worker thread. It does not add daemon polling, read raw packet data, contact a network service, or block the UI thread. Reviews run on application start, manual **Re-run**, and firewall/adblock/Scorecard state changes, throttled to at most one per minute. Findings are deterministic: the same facts produce the same findings. They are ordered by severity, then age; findings about the same subject can merge into one case. At most 200 findings are retained and at most 50 cases are presented, initially 10 with **Show more** steps.

Expected-destination suppression is an evaluator-only negative condition. When the existing lightweight catalog identity path matches an application entry and the Scorecard item's destination is exactly one of that entry's curated expected-domain suffixes, or a dot-boundary subdomain of one, PB-T08, PB-T16, PB-T17, and PB-T18 do not fire. Matching is case-normalized; a string suffix without a dot boundary (for example `badexample.com` for `example.com`), a different parent domain, an unknown application, an entry without expected-domain rows, or a network-prefix destination does not suppress anything. This does not change approved card text, catalog data, Scorecard factors or scores, firewall behavior, enforcement, or default decisions. PB-T08 remains deferred for its other missing evidence; the suppression predicate already covers it if enough facts later exist.

Normal-behaviour learning is separate from review evaluation. It is aggregated only inside the existing local maintenance/history batch from connection events and optional capture byte counters the application already processes. It does not add network polling, daemon polling, continuous filesystem scanning, or executable hashing. Executable file size and modification time are sampled only when a newly observed connection event makes that application evidence necessary.

Each finding has a stable key made from its finding kind plus subject kind and subject identifier. Subject text is sanitized before display. Missing evidence is explicit; it is not treated as safe.

## What it does not do

The Assistant does not:

- chat, accept free-text questions, or execute generated commands;
- make blocking, firewall, adblock, TLS, Scorecard, or settings decisions;
- save, apply, or roll back a change by itself;
- upload finding text, feedback, coverage, connection data, hostnames, device data, or rule data;
- train a model on user data;
- claim that unsupported cards or platforms are covered.

There is no optional model path in this build: no helper executable, inference runtime, package download/removal control, model thread/idle setting, generated-text cache writer, or generated-output label. The **In plain words** paragraph is embedded playbook card text with deterministic variable substitution.

## Findings and playbook cards

Playbooks are embedded JSON data in `crates/snm-app/src/assistant/playbooks/cards.json`. The embedded set contains 150 owner-reviewed cards: the original 44 cards PB-R01–R16, PB-T01–T12, PB-D01–D08, PB-N01–N05, and PB-L01–L03, plus the 106 batch-2 cards PB-R17–R50, PB-T13–T32, PB-D09–D30, PB-N06–N25, and PB-L04–L13 approved verbatim on 2026-12-20.

A card declares its variables, firing intention, negative conditions, explanation, consequence blocks, ordered steps, and adjustment targets. Consequences and steps are rendered verbatim. Variables are filled only from typed deterministic facts, never from generated text. The lint target validates schema shape, duplicate identifiers, variable use, word limits, adjustment metadata, required negative conditions, and conservative direct contradictions.

The loader accepts legacy schema version 1 and additive schema version 2. The embedded owner-approved 150-card inventory remains schema version 1 and byte-identical; schema v2 is available for later owner-approved additions. Schema v2 adds only optional fields: `evidence` (up to five valid fact ids), `confidence_rule` (an object keyed by evidence fact id, with up to five entries containing group `identity`, `destination`, `behaviour`, or `protocol` plus strength `strong` or `weak`), `related` (up to three existing non-self card ids), `false_positive` (one sentence ending in `.`, `!`, or `?`, within the normal word limit), and `suggest` (up to three ordered ids drawn from the card's adjust actions or the reserved `keep_watching`/`mute_app` options). Using any of those fields in a schema-v1 document is a lint error, as are unknown fields.

The lint also rejects the judgmental words `safe`, `secure`, `dangerous`, `malware`, `hacked`, `infected`, `trusted`, and `virus` in new or changed card prose. Exact owner-approved legacy field text is grandfathered through card-id/field/text-hash exemptions, so the approved 150 cards are not reworded or retroactively failed; altered text, reuse on another card or field, and new schema-v2 prose are checked normally.

## Evidence facts and confidence

An expanded finding case includes a **What we saw** block when the card declares displayable evidence. Schema-v2 cards use their optional `evidence` fact ids and explicit `confidence_rule` metadata. Because the owner-approved embedded schema-v1 inventory is byte-locked and cannot be annotated retroactively, those legacy cards use their already declared `vars` as the bounded evidence-id list and a deterministic compatibility mapping for group/strength. Missing values are shown as `unavailable`; they are displayed honestly but do not contribute to confidence. Values are formatted locally and deterministically with units where the typed fact carries that meaning: byte sizes use binary units, timestamps use UTC, durations use day/hour/minute/second/millisecond terms, percentages keep `%`, and numeric ports gain a service label from the bundled offline service table when one is known.

The row also carries a **Low**, **Medium**, or **High** confidence chip when enough present evidence exists. High means present evidence agrees across at least two of the identity, destination, behaviour, and protocol groups. Medium means one present strong fact or two present weak facts from one group. Low means one present weak fact. Facts that are absent or have no classification contribute nothing. This label describes only the breadth of the displayed deterministic evidence; it is not a probability, a malware verdict, or a guarantee that independent investigations would agree. It never changes severity, case ordering, dismissal, feedback, approved wording, consequences, steps, or adjustment behavior.

## Glossary terms

The Assistant embeds the owner-approved 44-term glossary verbatim in `crates/snm-app/src/assistant/glossary.json` (sha256 `9741b3963fffe0161eed35914c294fb4d7f6df78925ca7188724fe0862a23f10`). It is display data only: the embedded playbook cards and `golden-renders.txt` keep their exact approved bytes, and no severity, ordering, consequence, step, or enforcement behavior depends on it.

Underlining happens at display time. A deterministic matcher scans only the static template prose — never substituted fact values — left to right, case-insensitively for ASCII, with Unicode alphanumeric boundaries, longest match winning. Matched terms render as underlined clickable spans in the review panel's explanation, consequences, and steps. Clicking a term opens a bounded in-panel callout with the exact approved definition text. The row's keyboard-focusable **Glossary** button opens the same bounded callout with up to four definitions used in that finding; if a merged finding uses more terms, the callout says how many more and those definitions remain individually available through their underlined terms. Substituted fact values are escaped so no host name, application name, or other fact text can introduce markup or spoof a glossary link. The term `asn` currently matches no approved card text and stays available for later approved additions; zero matches for a term are acceptable rather than a lint failure.

## Suggested next steps

An expanded finding case can show **Suggested next step**, a short ordered list of at most three click-only choices. The list is deterministic. Schema-v2 cards may declare the order explicitly with their `suggest` ids; the unchanged schema-v1 inventory falls back to the card's declared adjust-action order followed by **Keep watching** and **Mute for this app**. Duplicate ids in a merged case are shown once. Every row pairs the choice with the matching consequence text: change-oriented choices such as block, delete, disable, restrict, protection repair, update, or editor corrections use `if_blocked`, while pure review actions, explicit allow-or-trust choices, keep-watching, and mute use `if_allowed`.

Nothing in the list is applied without a click. An adjust choice only opens the existing editor path already exposed by the card; the normal editor review and confirmation remain necessary. **Keep watching** uses the existing local dismiss-once behavior. **Mute for this app** instead writes one row to the local `assistant_app_mutes` table after the explicit click. It does not create a firewall, catalog, Scorecard, or general-settings mutation.

The mute key is deterministic but deliberately weak identity: the application name or executable path is reduced to its basename, lowercase normalized, a trailing `.exe` suffix is ignored, and the key is bounded at 253 bytes. Scorecard app subjects/item keys contribute their `app_key` portion before the first `|`; findings can also correlate through exact `app_key`, executable/program, script-path, or application-name facts. Filtering uses exact key equality only — never substrings, wildcards, destinations, or hostnames — and suppresses a finding when any evidenced candidate intersects a stored mute. This is what hides later findings for the same application across destinations and related finding kinds. It is not signature-proof identity: two different programs with the same normalized basename share the Scorecard-style key, while a renamed or differently keyed installation is not matched. Cases without a correlatable application identity must not invent an app-wide key: the normal fallback is **Mute this item**, which retains the exact always-for-item dismissal behavior, and any residual generic/unkeyable case fails closed rather than storing an app mute. The granular recovery surface is the **Muted applications** list in Settings → Assistant, where up to 200 stored keys are shown with individual **Unmute** controls that remove only the selected row. If more keys are stored, an overflow row states the count honestly and Restore dismissed remains the broad recovery path for those additional rows; it clears every dismissal and app mute at once.

If the affected executable is in a protected system location, or offline catalog metadata available in the current local Scorecard context places the app in the operating-system/security category, restrictive choices such as Block, Delete, or Disable are not placed first and the panel shows **Check the app's details first**. This ordering guard is conservative presentation only; it does not prohibit the user from opening an editor or making a decision. When Scorecard feedback already contains a decision for the same app-and-destination item, that fact is stated under **What we saw**. A prior **Looks fine** decision puts **Keep watching** first; a prior **Suspicious** decision puts the first restrictive suggested choice first, unless the protected-app rule wins that conflict. If a future explicit schema-v2 list omits the safe choice needed for one of these hard ordering rules, **Keep watching** is reintroduced for that case rather than violating the rule.

A finding kind must have a card before it can ship. If current facts cannot prove a card honestly, that card is deferred rather than guessed. Deterministic evaluators currently cover all 106 batch-2 cards plus the 20 starting cards that AI02 found supportable, for 126 implemented kinds. The 24 remaining starting-card gaps are documented in `docs/assistant-fact-report.md`; that report is the original inventory of the first 44 cards, not a claim that batch 2 is deferred. `docs/assistant-coverage-report.md` is the machine-generated closeout inventory: 150 embedded cards, 126 implemented kinds, the same 24 deferred cards, exact missing facts, family totals, input hashes, and the local coverage-data boundary. Some implemented cards still carry narrower evidence limitations documented in finding facts and the handover, such as bounded recent-query windows, truncated row inventory, capacity-only visibility, or conditional Linux-only process attribution.

Batch-2 capacity findings use centralized shared bounds rather than hard-coded evaluator numbers: 100 firewall blocked-history rows, 500 DNS query-log rows, 512 network-inventory devices, and 256 TLS-inspection scope entries. Truncation-aware findings distinguish positive evidence from completeness evidence. When rows are omitted by a bounded collector, evaluators suppress conclusions that would require seeing those rows and instead surface the explicit truncation/capacity cards where the approved playbook calls for them. Active-discovery service cards describe positive historical port observations only; they do not claim that a complete scan just ran. Process-attribution and MAC-pin wording remains platform-honest, including Linux-only transparent/forwarded-path enforcement boundaries.

## Writing or changing a playbook card

Cards are deterministic project data, not model prompts. To add or change one:

1. Edit playbook JSON using the appropriate schema version and card shape. Existing owner-approved schema-v1 cards and `golden-renders.txt` remain byte-locked; schema-v2 optional metadata belongs only in later owner-approved additions. Keep the id stable, declare every `{variable}` in `vars`, and keep the prose in the same plain “you” voice. `fires_when` is the intended deterministic condition; `not_when` must name important negative evidence rather than leaving it implicit.
2. Provide the title, meaning, why, all three consequence blocks, ordered steps, and adjust metadata/instruction together. Consequences and steps are user-visible verbatim, so do not use generated or vague text. Variables may be filled only from typed facts.
3. Check fact availability first. If a required fact does not exist, defer the card and record the exact gap in `docs/assistant-fact-report.md`; do not infer it from weak evidence or add daemon polling/schema without owner approval.
4. Implement the deterministic evaluator in the appropriate assistant module, using centralized thresholds from `thresholds.rs` where applicable. Stable keys, first-seen reuse, case merging, and the 200/50 retention/presentation caps are shared review behavior.
5. Run the playbook lint target and focused tests in the normal external verification flow. The lint validates schema shape and versions, duplicate identifiers and references, variable use, word and sentence limits, adjustment metadata, schema-v2 optional-field bounds, required negative conditions, forbidden wording in new or changed prose, and conservative direct contradictions. It is structural validation, not proof that the English means something broader.

A card must never execute an action by itself. `adjust` metadata can only name an approved existing editor target, declared prefill keys, and declared non-automatic actions.

## Dismissal behavior

Each expanded finding case offers three local dismissal choices:

- **Dismiss once** suppresses the current occurrence. The dismissal is consumed by the first completed review in which that stable finding key is absent; if the same finding later recurs, it can appear again. Temporary evidence loss counts as absence, so this is an occurrence boundary rather than a permanent snooze.
- **For 30 days** suppresses the exact stable finding key until the stored local expiry time.
- **Always for item** suppresses the exact kind-plus-item stable key until the user restores dismissed findings.

When several findings are merged into one visible case, the chosen scope is stored for every current stable key in that case. It does not suppress future different finding kinds merely because they concern the same subject. The separate suggested **Mute for this app** action is the documented exception: it is not an item dismissal and uses the exact app-key correlation described above.

Dismissed or app-muted rows are hidden from open-finding counts and the badge. **Settings → Assistant → Restore dismissed** deletes all stored dismissal rows and app-mute rows; the next review can show the findings again. The **Muted applications** list in the same settings category shows up to 200 stored application mutes with display names and individual **Unmute** controls that remove only the selected key, plus an honest overflow row if more exist. Reset assistant data also removes them together with the other assistant-local tables, while preserving unrelated settings, history, firewall, Scorecard, and user-catalog data.

## Sensitivity and finding groups

Settings → Assistant offers **Sensitivity: Low, Normal, High**. The choice multiplies only the centralized detection thresholds in `crates/snm-app/src/assistant/thresholds.rs`: Low ×2 (fewer, more conservative findings), Normal ×1, High ×0.5 (earlier, more sensitive findings). Thresholds that fire when a measured count, age, duration, share, or port span reaches the centralized value scale directly; inverse-direction thresholds (confidence minimums, the TLS renewal-warning window, device/newness recency windows) scale in the opposite direction so the sensitivity meaning stays consistent. Halving rounds down but never below one, and multiplication saturates rather than overflowing. Evidence windows written verbatim into approved card text (such as the one-hour repeated-block or 24-hour heavy-blocking windows), sample-size adequacy minimums, and list-parser shape limits are fixed and never scale, because scaling them would make the approved card wording inaccurate. Sensitivity never changes fact collection, the underlying observations, severity ordering, enforcement, or card wording — it changes only when evaluators fire. When a recency-window parameter is itself shown as evidence, that parameter honestly reports the effective scaled window. The Normal defaults for the owner-approved new rules are centralized in the same file even though those evaluators remain blocked behind DT14 wording approval: unusual hour 14 days with no traffic, refused connections 20 per minute, prompt fatigue 5 per day.

The purely informational approved cards — the PB-U purpose series plus PB-C04 and PB-C05 — carry severity Low and are hidden entirely when Sensitivity is Low. Those cards are still deferred behind owner wording approval, so the rule is currently latent; it is implemented and tested against their stable ids so it takes effect unchanged when the cards ship.

The **finding-group checkboxes** (Rules, Threats, DNS, Network, TLS, Catalog, Protocol, Baseline, Purpose, Hygiene) filter evaluator emission only. An unchecked group is not emitted at all: its findings store no first-seen state and record no coverage, exactly as if the evaluator had not produced them. This is deliberately stronger than dismissal filtering, which hides findings after emission. Group visibility never changes facts, severity ordering, enforcement, or approved card wording. Groups whose cards are still deferred behind owner wording approval (Catalog, Protocol, Baseline, Purpose, Hygiene at the time of writing) are honest no-ops until their evaluators ship. Both sensitivity and the group checkboxes persist as ordinary local settings; missing or invalid values fail to the documented defaults (Normal, every group enabled), which is the migration behavior for databases written before these settings existed.

## Feedback, coverage, and normal-behaviour baseline

The thumbs-up and thumbs-down controls store one local vote per stable finding key in `assistant_feedback`. For a merged case, the chosen vote is applied to every current key in that visible case. Feedback never leaves the device and does not change finding order, enforcement, firewall rules, or whether a finding fires. Feedback rows are retained for at most 365 days and are included in the assistant-local 10 MiB logical-content bound.

Coverage is a local quality metric in `assistant_coverage`. A completed review increments the count for each finding occurrence of a playbook kind observed in that review and updates the kind's last-seen time. It is an observation count, not a count of unique rules, applications, devices, or domains; repeated reviews of a persistent finding can increase it. Coverage rows contain only the playbook kind, count, and timestamp — no subject, hostname, application, device, or rule identity.

**Learn normal behaviour** is on by default in Settings → Assistant. While enabled, the local baseline stores per application: first-seen and last-seen times, total observed connection count, a bounded executable-path display value, file size and modification time when readable, up to 200 destination keys with per-destination count/last-seen, and hourly receive/transmit byte totals plus connection counts when the already enabled capture evidence supplies byte counters. Destination keys are hostnames when passively known, otherwise bounded local network-prefix keys; they are not uploaded or resolved through a new service. The store is evidence for later deterministic baseline findings, not a trust decision or enforcement input by itself.

Baseline maturity is deliberately conservative: baseline findings must not use an application baseline until it covers at least seven days and 200 connections for that application. Baseline destination rows are retained for at most 30 days after their last observation. Hourly byte rows retain exactly the current hourly slot plus the preceding 335 hourly slots (14 days total). The per-application destination cap retains the 200 most recently seen rows deterministically.

Turning **Learn normal behaviour** off takes effect immediately for new learning and discards unflushed in-memory observations; already written rows remain until they age out or the user clears them. **Clear learned data** is a confirmed Settings control that deletes only `assistant_baseline_apps`, `assistant_baseline_destinations`, and `assistant_baseline_hourly`. It does not delete dismissals, app mutes, feedback, coverage, first-seen finding state, ordinary traffic history, Scorecard learning, settings, firewall data, or user-catalog data. Reset assistant data includes those baseline tables in its broader assistant-only reset.

Assistant baselines, feedback, coverage, first-seen state, dismissal content, app-mute rows, and any residual legacy cached rows share the 10 MiB logical SQLite-content bound. Historical generated-text cache rows are deleted by first-start cleanup and new reviews never write them. If eviction is necessary, any residual regenerable legacy cached rows are removed first, then oldest baseline rows, oldest feedback, derived coverage/first-seen state, the least persistent dismissals, and finally the oldest app mutes. Deleting a baseline application row also removes its child destination and hourly rows so no orphan baseline evidence is kept merely to satisfy the size bound.

## First-start deterministic cleanup

The first startup of the deterministic-only Assistant performs a one-time local migration. Because the legacy `assistant_cache` table existed only for generated-text rewrites, every row in that table is obsolete and is deleted. The migration also removes only the exact app-owned `<data dir>/models/flan-t5-small-v1/` directory when that path is a real directory. Partial-download, backup, sibling, unrelated application-data, and user files are outside that exact path and are not removed. If the exact model path exists but is not a directory, it is preserved rather than followed or deleted.

The cleanup is recorded in a dedicated local setting so it does not run again. Valid settings are preserved. Old model preference keys and unknown future keys are not interpreted by this build and are not deleted merely because they are unknown. Dismissed findings, app mutes, feedback, coverage, first-seen state, firewall data, scorecard data, history, and user catalog data are outside the cleanup boundary.

## Privacy boundary

All Assistant state, including the normal-behaviour baseline, is stored in the application's local SQLite database. There is no telemetry or upload channel. Threat-feed refresh, GeoIP import/update, or other unrelated application network features are not Assistant data paths. The Assistant itself has no model download or inference network path. Baseline learning does not perform network lookups, executable hashes, cloud reputation checks, or continuous filesystem polling.

## Closeout budgets, dependencies, and platform evidence

`docs/assistant-budgets.md` records the reproducible Linux Xvfb budget harness and the recorded run: populated panel pixel-open times, whole-process memory/CPU measurements with their quantization and attribution caveats, baseline logical/physical store sizes, alternating paused open/closed CPU windows, local coverage shape, retention/eviction boundaries, and the no-new-Assistant-polling architecture. The recorded evidence does not claim zero open/closed CPU difference, assistant-only kernel attribution, leak-gate completion, or runtime validation outside Linux.

`docs/assistant-dependencies.md` is the generated target-aware normal-dependency/license inventory for the `snm-app` closure. It records exact lock/manifest hashes, Linux/Windows/macOS/FreeBSD target closures, direct dependencies, license posture, the deliberate Slint triple-license exception, the MPL-2.0 `option-ext` exception, and proof-scanned absence of the removed model/runtime dependency families. The Slint GPL versus royalty-free distribution-route decision remains a documented unresolved licensing decision rather than something this engineering inventory silently chooses.

Current Assistant evidence is Linux compile/unit/Xvfb evidence unless a later platform-specific runtime test is explicitly cited. Windows, macOS, and FreeBSD dependency rows describe compile-time dependency closure only. The 24 original deferred cards remain deferred; Catalog/Protocol/Baseline/Purpose/Hygiene settings groups remain honest no-ops because owner-approved DT14 wording is absent.

## Adjust safety

**Adjust** buttons navigate to existing editors with deterministic prefill from declared playbook keys and typed facts. They never use generated text. The Assistant does not press Save, Apply, Disable, Delete, or any daemon-mutating control.

Where an existing editor has draft/preview/safe-apply behavior, the user must still review and confirm through that normal path. Some existing settings surfaces apply immediately or do not yet have a specialized editor; those targets are navigation-only and are documented as such rather than being represented as safe drafts. Unknown, stale, or unavailable targets are disabled or report why no editor was opened.


## Historical model evaluation

The former optional FLAN-T5 language-model experiment is closed historical evidence, not product functionality. Owner decision on 2026-12-21: FLAN-T5-small was not approved for meaning/value, and FLAN-T5-base exceeded the acceptable resource cost while mostly copying its input. The retained measurement material is archived in `docs/archive/model-evaluation/`; do not use it as implementation or rebuild documentation.
