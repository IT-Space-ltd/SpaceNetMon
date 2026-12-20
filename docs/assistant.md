# Space Net Monitor Assistant

The Assistant is a local review feature. In the current build it is deterministic: it does not contain a language-model runtime, does not download a model, and does not use a cloud service.

## What it does

The **AI** button opens a review panel with findings derived from facts already held by the application:

- firewall status, rules, groups, blocked rows, forwarding information, DNS-bypass configuration, forwarded-device rules, and threat-indicator hits;
- adblock status, lists, personal lists, and the bounded recent-query evidence already available to the UI;
- TLS inspection status and scoped configuration cached by the firewall UI;
- published Scorecard items and factors;
- passive or opt-in active local network inventory.

Collection runs on a worker thread. It does not add daemon polling, read raw packet data, contact a network service, or block the UI thread. Reviews run on application start, manual **Re-run**, and firewall/adblock/Scorecard state changes, throttled to at most one per minute. Findings are deterministic: the same facts produce the same findings. They are ordered by severity, then age; findings about the same subject can merge into one case. At most 200 findings are retained and at most 50 cases are presented, initially 10 with **Show more** steps.

Each finding has a stable key made from its finding kind plus subject kind and subject identifier. Subject text is sanitized before display. Missing evidence is explicit; it is not treated as safe.

## What it does not do

The Assistant does not:

- chat, accept free-text questions, or execute generated commands;
- make blocking, firewall, adblock, TLS, Scorecard, or settings decisions;
- save, apply, or roll back a change by itself;
- upload finding text, feedback, coverage, connection data, hostnames, device data, or rule data;
- train a model on user data;
- claim that unsupported cards or platforms are covered.

In this build there is no model package, helper process, inference engine, tokenizer, or AI rewrite path. The paragraph shown as **In plain words** is embedded playbook card text and therefore carries no “AI-generated summary” label. Settings → Assistant contains honest disabled Download/Remove placeholders and stored future-helper preferences only; those controls do not start a download or network request.

## Findings and playbook cards

Playbooks are embedded JSON data in `crates/snm-app/src/assistant/playbooks/cards.json`. The embedded set contains 150 owner-reviewed cards: the original 44 cards PB-R01–R16, PB-T01–T12, PB-D01–D08, PB-N01–N05, and PB-L01–L03, plus the 106 batch-2 cards PB-R17–R50, PB-T13–T32, PB-D09–D30, PB-N06–N25, and PB-L04–L13 approved verbatim on 2026-12-20.

A card declares its variables, firing intention, negative conditions, explanation, consequence blocks, ordered steps, and adjustment targets. Consequences and steps are rendered verbatim. Variables are filled only from typed deterministic facts, never from generated text. The lint target validates schema shape, duplicate identifiers, variable use, word limits, adjustment metadata, required negative conditions, and conservative direct contradictions.

A finding kind must have a card before it can ship. If current facts cannot prove a card honestly, that card is deferred rather than guessed. Deterministic evaluators currently cover all 106 batch-2 cards plus the 20 starting cards that AI02 found supportable, for 126 implemented kinds. The 24 remaining starting-card gaps are documented in `docs/assistant-fact-report.md`; that report is an AI02 inventory of the original 44 cards, not a claim that batch 2 is deferred. Some implemented cards still carry narrower evidence limitations documented in finding facts and the handover, such as bounded recent-query windows, truncated row inventory, capacity-only visibility, or conditional Linux-only process attribution.

Batch-2 capacity findings use centralized shared bounds rather than hard-coded evaluator numbers: 100 firewall blocked-history rows, 500 DNS query-log rows, 512 network-inventory devices, and 256 TLS-inspection scope entries. Truncation-aware findings distinguish positive evidence from completeness evidence. When rows are omitted by a bounded collector, evaluators suppress conclusions that would require seeing those rows and instead surface the explicit truncation/capacity cards where the approved playbook calls for them. Active-discovery service cards describe positive historical port observations only; they do not claim that a complete scan just ran. Process-attribution and MAC-pin wording remains platform-honest, including Linux-only transparent/forwarded-path enforcement boundaries.

## Writing or changing a playbook card

Cards are deterministic project data, not model prompts. To add or change one:

1. Edit `crates/snm-app/src/assistant/playbooks/cards.json` using the existing schema version and card shape. Keep the id stable, declare every `{variable}` in `vars`, and keep the prose in the same plain “you” voice. `fires_when` is the intended deterministic condition; `not_when` must name important negative evidence rather than leaving it implicit.
2. Provide the title, meaning, why, all three consequence blocks, ordered steps, and adjust metadata/instruction together. Consequences and steps are user-visible verbatim, so do not use generated or vague text. Variables may be filled only from typed facts.
3. Check fact availability first. If a required fact does not exist, defer the card and record the exact gap in `docs/assistant-fact-report.md`; do not infer it from weak evidence or add daemon polling/schema without owner approval.
4. Implement the deterministic evaluator in the appropriate assistant module, using centralized thresholds from `thresholds.rs` where applicable. Stable keys, first-seen reuse, case merging, and the 200/50 retention/presentation caps are shared review behavior.
5. Run the playbook lint target and focused tests in the normal external verification flow. The lint validates schema shape, duplicate identifiers, variable use, word limits, adjustment metadata, required negative conditions, and conservative direct contradictions. It is structural validation, not proof that the English means something broader.

A card must never execute an action by itself. `adjust` metadata can only name an approved existing editor target, declared prefill keys, and declared non-automatic actions.

## Dismissal behavior

Each expanded finding case offers three local dismissal choices:

- **Dismiss once** suppresses the current occurrence. The dismissal is consumed by the first completed review in which that stable finding key is absent; if the same finding later recurs, it can appear again. Temporary evidence loss counts as absence, so this is an occurrence boundary rather than a permanent snooze.
- **For 30 days** suppresses the exact stable finding key until the stored local expiry time.
- **Always for item** suppresses the exact kind-plus-item stable key until the user restores dismissed findings.

When several findings are merged into one visible case, the chosen scope is stored for every current stable key in that case. It does not suppress future different finding kinds merely because they concern the same subject.

Dismissed rows are hidden from open-finding counts and the badge. **Settings → Assistant → Restore dismissed** deletes all stored dismissal rows; the next review can show the findings again. Reset assistant data also removes them together with the other assistant-local tables, while preserving unrelated settings, history, firewall, Scorecard, and user-catalog data.

## Feedback and coverage

The thumbs-up and thumbs-down controls store one local vote per stable finding key in `assistant_feedback`. For a merged case, the chosen vote is applied to every current key in that visible case. Feedback never leaves the device and does not change finding order, enforcement, firewall rules, or whether a finding fires. Feedback rows are retained for at most 365 days and are included in the assistant-local 10 MiB logical-content bound.

Coverage is a local quality metric in `assistant_coverage`. A completed review increments the count for each finding occurrence of a playbook kind observed in that review and updates the kind's last-seen time. It is an observation count, not a count of unique rules, applications, devices, or domains; repeated reviews of a persistent finding can increase it. Coverage rows contain only the playbook kind, count, and timestamp — no subject, hostname, application, device, or rule identity.

The cache retention limit is 90 days. Assistant cache, feedback, coverage, first-seen state, and dismissal content share the 10 MiB logical SQLite-content bound. If eviction is necessary, regenerable cache is removed first, then oldest feedback, derived coverage/first-seen state, and finally the least persistent dismissals.

## Privacy boundary

All Assistant state is stored in the application's local SQLite database. There is no telemetry or upload channel. Threat-feed refresh, GeoIP import/update, or other unrelated application network features are not Assistant data paths. The only network use ever permitted for the optional future model path is a later explicit user-approved model download; that download is not implemented in this build.

## Adjust safety

**Adjust** buttons navigate to existing editors with deterministic prefill from declared playbook keys and typed facts. They never use generated text. The Assistant does not press Save, Apply, Disable, Delete, or any daemon-mutating control.

Where an existing editor has draft/preview/safe-apply behavior, the user must still review and confirm through that normal path. Some existing settings surfaces apply immediately or do not yet have a specialized editor; those targets are navigation-only and are documented as such rather than being represented as safe drafts. Unknown, stale, or unavailable targets are disabled or report why no editor was opened.

## Optional future model work

The owner requirements describe a possible later optional local model that would rewrite only the short plain-words paragraph. That work is deliberately separate and is not present now. Do not treat Settings placeholders or this section as model support. Deterministic findings, cards, dismissal, feedback, coverage, and editor navigation remain fully available without a model.

### How the model is built and verified

It is not built or verified in this build. There is no model helper crate/binary, inference engine, tokenizer, prompt pipeline, evaluation set, pass/fail result, memory/latency measurement, or runtime verification artifact. Any statement otherwise would be false. The deterministic playbook path is therefore the only implemented path.

### How to rebuild the model package

There is currently no model package to rebuild. No pinned model revision, quantization input/output, hash manifest, download URL, release asset, package layout, removal procedure, or rebuild command exists yet. Settings → Assistant intentionally leaves Download and Remove disabled.

If model work is approved later, its documentation must separately cover the exact model revision/license, tokenizer and dependency tree, quantization/reproduction, validation, failure fallback, memory/latency measurements, installer size, package removal, and the fact that card consequences/steps and adjustment actions remain deterministic. Those artifacts must be verified before the feature can be described as working.
