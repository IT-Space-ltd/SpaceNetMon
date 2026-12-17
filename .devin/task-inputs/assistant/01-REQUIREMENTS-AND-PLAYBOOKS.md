# SpaceNetMon: Assistant (AI) — Final Requirements and Playbook Cards

**Status:** final for development. This file replaces every earlier AI requirement document and every earlier AI-xx numbering.
**Part A:** requirements (AI-01 to AI-101). **Part B:** the 44 starting playbook cards. **Part C:** queue rows and verify-first list.

Repository: `IT-Space-ltd/SpaceNetMon` (Rust, Slint, MIT, open source). Code was checked at commit `8d2a525`. Re-fetch the repo before starting; facts below can drift.

Nothing in this file is confirmed by running code. Items that need checking are collected in section C2 "Verify first".

---

# PART A — REQUIREMENTS

## A0. Locked decisions

| # | Decision |
|---|---|
| D1 | Engine: `candle` only, one engine. No mistral.rs, llama.cpp or other runtimes. |
| D2 | Model: FLAN-T5-small (Google, Apache-2.0, 77M parameters), quantized by us to GGUF. One model only. |
| D3 | The engine ships inside the app. The model files are downloaded after the user consents. |
| D4 | No chat window, no text input. The user cannot ask the model anything. |
| D5 | The model only rewrites one short "In plain words" paragraph per finding. Consequences and steps always come from the cards, word for word. |
| D6 | The deterministic review (findings and playbooks) works fully without the model. |
| D7 | Everything is local. Nothing is uploaded. English only. |
| D8 | The model cannot trigger actions. Every change goes through the existing editors with a preview and a user confirmation. |
| D9 | No mention of any other product's name in code, docs or UI. |
| D10 | Names: the top-bar button is labelled **AI**. The Settings category is named **Assistant**. |

## A1. Purpose and non-goals

- **AI-01** Help the user understand their rules, threats and network state, and decide what to adjust.
- **AI-02** Non-goals: no chat or free text; no real-time detection or blocking decisions; no model training on the user's data; no cloud calls; no automatic changes.

## A2. User experience

- **AI-03** An **AI** button sits in the top bar, in the same style as the other `AppButton`s. It shows a badge with the number of open findings (0 hides the badge).
- **AI-04** Clicking it opens a **Review panel** (a Slint popover or side panel, same style as the details panel). It has no input field.
- **AI-05** The panel lists findings sorted by severity, then by age. Each item shows a severity chip (High, Medium or Low), a short title, and one line of context (rule, app, domain or device).
- **AI-06** Expanding a finding shows:
  - "In plain words" (the model paragraph, or the card text if the model is off or rejected);
  - "Why it matters";
  - the three consequence blocks (labels depend on the card group, see AI-100);
  - "What you can do" (steps);
  - **Adjust** buttons.
- **AI-07** Each **Adjust** button opens the existing editor (rule editor, list settings, TLS settings and so on), prefilled, with a preview of the change. Nothing applies until the user confirms there.
- **AI-08** Each finding has **Dismiss**, with a choice of "this once", "for 30 days" or "always for this item". Dismissed findings can be restored in Settings, Assistant.
- **AI-09** Each finding has a **thumbs up/down** control, stored locally only.
- **AI-10** If the model is used, the paragraph carries the label "AI-generated summary, may be wrong". If the card text is shown, there is no such label.
- **AI-11** The panel header shows the last review time and a Re-run button. The review also runs on app start and when the firewall, adblock or scorecard state changes, throttled to at most once per minute.
- **AI-12** Empty state: "No issues found", with the time of the last review.
- **AI-13** Keyboard and accessibility: all controls are focusable and have labels. The panel closes with Esc.
- **AI-99** When the model is not downloaded (or is switched off), the panel footer shows an **Enable AI summaries** link that opens Settings, Assistant. It is a link only; it never starts a download by itself.

## A3. Architecture

- **AI-14** The workspace gets a new crate `snm-ai` (library) and a new binary `spacenetmon-ai` (the model helper), described in A7.
- **AI-15** The findings engine (no model) lives in `snm-app/src/assistant/`:
  - `facts.rs`: collectors;
  - `findings.rs`: finding rules;
  - `playbooks/`: cards in embedded data files;
  - `review.rs`: ordering and cases;
  - `store.rs`: local tables;
  - `ui_glue.rs`: Slint bindings.
- **AI-16** Data flow: facts, then findings, then cases (findings about the same item merge), then a card is picked per finding, then variables are filled, then the optional model rewrites "In plain words", then the validator, then the UI.
- **AI-17** The findings engine has no network access and never blocks the UI thread. Collectors run on a worker thread and reuse existing data. They must not add new daemon polling beyond what exists.
- **AI-18** The model helper is never linked into the GUI binary. Only `snm-app` talks to it, through JSON lines on the helper's stdin and stdout.

## A4. Facts and findings

- **AI-19** Facts come only from existing data:
  - `FirewallRule` (hit_count, last_hit_unix_ms, created_unix_ms, lifetime_hit_baseline, group, priority, lifetime, note);
  - `FirewallStatus`;
  - `AdblockStatus` and `recent_queries`;
  - `DaemonStatus`;
  - `TlsInspectionStatus`;
  - `DnsBypassConfig`;
  - `ForwardedDeviceRule`;
  - scorecard `FACTORS` and `ScoredItem`s, including `decided_by`;
  - `threat_indicator_hits`;
  - network inventory (`snm-app/src/network/`);
  - the daemon AUDIT table (read-only, through the existing IPC).
- **AI-20** No schema change is needed for "unused rule".
- **AI-21** Each finding has: `id`, `kind`, `severity`, `subject` (rule, app, domain, device or list), `facts` (key/value, typed), `first_seen`, `playbook_id`. Findings are deterministic. The same facts always give the same findings.
- **AI-22** Finding kinds for the first release are the 44 cards in Part B. Each card has a `fires_when` line that states the intended rule.
- **AI-23** A finding has a stable key (kind + subject) so dismissals and feedback stay attached to it.
- **AI-24** Cap: at most 200 findings are kept. The panel shows the top 50 and a "show more" control.
- **AI-25** Before building the DNS findings, the developer verifies whether `AdblockQueryLogEntry` records the asking process. If it does not, findings must not claim which app asked.
- **AI-101** Some cards need facts that may not exist yet (for example "first seen", "listening address", "plain-text connection"). For each card the developer checks whether the fact is available from existing data. If it is not, the card is **deferred**, not guessed: it is listed in the AI02 report with the missing fact, and the owner decides whether to add the data. No new daemon polling or schema change is added for this without the owner's approval.

## A5. Playbooks

- **AI-26** A playbook card is a data file with these fields:
  - `id`, `title`, `severity_hint`;
  - `vars` (declared variables);
  - `fires_when`, `not_when`;
  - `meaning`, `why`, `if_allowed`, `if_blocked`, `if_ignored`;
  - `steps` (ordered);
  - `adjust` (the editors to open, with prefill keys).
- **AI-27** Each text field is 80 words at most (the starting cards are 15–55 words), in plain English, with no jargon unless the card explains it. Variables use `{name}` and must be declared. Cards are stored as embedded files (RON, TOML or JSON, the developer's choice), loaded at startup.
- **AI-28** A **playbook lint tool** (`cargo run -p snm-app --bin playbook-lint`) fails the build on:
  - an undeclared or unused variable;
  - a missing field;
  - a field over the word limit;
  - an unknown `adjust` target;
  - a duplicate id;
  - an empty `not_when` where the kind needs one;
  - any `meaning` that contains a negation while the matching `if_*` field says the opposite.
- **AI-29** The initial set is the **44 cards** in Part B:
  PB-R01–R16 rules and policy, PB-T01–T12 threats, PB-D01–D08 DNS and Adblock, PB-N01–N05 network, PB-L01–L03 TLS.
- **AI-30** The wording in Part B is the owner-reviewable draft. The owner approves it before AI05 closes. The developer may fix only typos and variable names, and reports any other change.
- **AI-31** Growth path: families first, then 150 or more cards by AI15. A new finding kind must not ship without a card.
- **AI-32** The three consequence blocks and the steps are shown verbatim in every case, with no model involved.
- **AI-100** The three consequence blocks keep the same field names in every card, but the UI labels depend on the card group:

| Group | `if_allowed` label | `if_blocked` label | `if_ignored` label |
|---|---|---|---|
| R (rules and policy) | If you keep it as it is | If you change or remove it | If you ignore this |
| T (threats) | If you allow it | If you block it | If you ignore this |
| D (DNS and Adblock) | If you leave it as it is | If you change it | If you ignore this |
| N (network) | If you trust it | If you restrict it | If you ignore this |
| L (TLS) | If you keep it on | If you change it | If you ignore this |

## A6. The model: FLAN-T5-small, quantized

- **AI-33** Base model: `google/flan-t5-small`, pinned to one exact upstream revision (commit hash). The developer records the revision and the SHA-256 of the source files in `models/SOURCES.md`.
- **AI-34** Licence: Apache-2.0. Required:
  - a `MODEL-NOTICE.txt` with the licence text;
  - the upstream copyright;
  - a statement that the file was modified (quantized);
  - a link to the upstream.
  This ships in the model package and is shown in Settings, Assistant, About model.
- **AI-35** Quantization is done by us, reproducibly: `tools/quantize-model.sh` downloads the pinned source, checks its SHA-256, runs candle's `tensor-tools quantize`, and writes the GGUF plus a hash file. The script, the candle version and the quantization type are recorded in `models/SOURCES.md`.
- **AI-36** Quantization type: start with **Q6_K**. Also build **Q8_0**. The evaluation (A12) picks the smaller one that passes. My size estimate is about 60–85 MB (not measured). The developer reports the real sizes.
- **AI-37** Model package (one download, all files hashed):
  - `model.gguf`;
  - `tokenizer.json` (or the SentencePiece file, if the tokenizer check in C2 requires it);
  - `config.json`;
  - `MODEL-NOTICE.txt`;
  - `manifest.json` (file names, sizes, SHA-256, model version, quantization type, candle version, prompt version).
- **AI-38** Hosting: the package is a release asset in the project's GitHub repository (a separate tag such as `model-flan-t5-small-q6k-v1`). The URL and per-file SHA-256 are compiled into the app (`models.json`). There is no mirror and no other host.
- **AI-39** Role of the model: it rewrites exactly one paragraph per finding, "In plain words", from `meaning` + `why` with the variables filled in. It never writes consequences, steps or advice.
- **AI-40** Prompt: one fixed template per prompt version (`prompt.rs`), in T5 instruction style, for example "Rewrite in simple English: <text>". The template has a version number, and the version is part of the cache key. Golden tests cover it.
- **AI-41** **Entity masking.** Before the model sees the text, every domain, IP, port, number, date, app name and rule name is replaced by an alphanumeric placeholder (`X1`, `X2`, …). After generation, the placeholders are restored. The validator requires each placeholder to appear in the output exactly as many times as in the input. Reason: T5's vocabulary has gaps and can mangle such strings, and a small model might alter them.
- **AI-42** The prompt text uses plain sentences only: no braces, no angle brackets, no newlines, no JSON, no markup. A tokenizer check counts unknown tokens. If more than 2% of the input maps to `<unk>`, the model is skipped for that finding and the card text is shown.
- **AI-43** Input limit: at most 300 tokens (the target; the developer confirms how the model behaves above 512). Output limit: at most 96 new tokens.
- **AI-44** Decoding: greedy, no sampling, no randomness. The same input always gives the same output. A simple repetition guard stops a loop.
- **AI-45** Cache: key = hash of (masked input + prompt version + model version). Results are stored in `assistant_cache`, so a finding is rewritten once, not on every review.
- **AI-46** The model is not used for severity, ordering, or deciding what is a finding.
- **AI-47** Named fallback: SmolLM2-135M-Instruct (Q4_K_M, about 105 MB) through candle's quantized llama path. It is **not** implemented now. The developer implements it only if the AI-GATE evaluation fails for FLAN-T5-small and the owner approves. Same validator, same masking.

## A7. Helper process and engine

- **AI-48** `spacenetmon-ai` is built with `candle` (CPU only, pure Rust where possible), using candle's quantized T5 path as in its quantized-t5 example. No GPU backends, no extra runtimes.
- **AI-49** It is a **default workspace member** and is built and installed with every installer (Windows, Linux, macOS) next to `spacenetmon`. A Cargo feature `assistant-engine` (default on) allows building without it, for developers.
- **AI-50** A version and build-id check makes the app refuse to start a helper from a different build.
- **AI-51** Lifecycle:
  - the app starts the helper lazily, on the first rewrite request, only if the model is enabled and downloaded;
  - the helper loads the model on the first request;
  - after **60 s idle** it unloads the model and exits;
  - it exits when its parent exits;
  - one helper per app instance.
- **AI-52** Protocol: JSON lines on stdin/stdout. Messages: `hello` (version, build-id), `rewrite` (id, masked_text, prompt_version, limits), `result` (id, text, tokens, ms), `error` (id, code). Maximum message size: 64 KiB. Unknown fields are ignored. Unknown message types give an error.
- **AI-53** The helper has **no network access**: no network crates in `snm-ai`; on Linux a seccomp filter (or equivalent) blocks sockets; Windows and macOS use the best available equivalent. The developer documents what was implemented per platform. Where it cannot be enforced, the dependency audit (AI-84) is the safeguard.
- **AI-54** The helper reads only the model package folder (read-only). It writes nothing except to stderr.
- **AI-55** Timeouts: model load 20 s; one rewrite 15 s. On timeout, the app kills the helper, marks the finding "card text", and backs off for 10 minutes. After 3 failures in a row, the model is switched off until the user turns it back on.
- **AI-56** Resource limits: one thread by default, configurable up to the core count minus one; a lower scheduling priority than the GUI; the helper must not start new work while the app is minimized, except for a request already started.
- **AI-57** Memory: the developer measures peak resident memory. My estimate is about 150–400 MB. The target is at most 400 MB, and the numbers go into the docs.
- **AI-58** Download (done by `snm-app`, not by the helper): runs only after the user clicks **Download model** and sees the size and source; uses the existing `ureq` stack; writes to `.part` files, checks the SHA-256 of every file, then renames; resumes or restarts cleanly after failure; shows progress and can be cancelled.
- **AI-59** The model folder is `<data dir>/models/flan-t5-small-<version>/`. A **Remove model** button in Settings deletes it. Removing it switches the model off and keeps the deterministic review.
- **AI-60** If the model package fails hash verification at any start, it is treated as missing, and the user is told.

## A8. Validator

- **AI-61** Every model output goes through the validator before display. If any check fails, the card's own text is shown instead.
- **AI-62** Checks:
  1. every placeholder from the input is present the same number of times, and no unknown placeholder appears;
  2. no digit, domain-like string, IP-like string or date appears that is not in the input;
  3. the count of negations (not, no, never, cannot, n't, without) is the same as in the input;
  4. output length is between 0.5x and 1.5x the input length (in words);
  5. no repeated sentence;
  6. no characters outside printable ASCII plus common punctuation;
  7. it contains none of: "I", "you can ask", "as an AI", a question mark;
  8. a copy-ratio check: at least 40% of the output words come from the input.
- **AI-63** A failed check is logged locally (counts only), never the text. The finding shows card text, and the panel does not mention the failure.
- **AI-64** If more than 30% of rewrites fail in a rolling window of 20, the model is switched off and a note appears in Settings, Assistant: "Model disabled because output quality was low. Re-enable to try again."
- **AI-65** Model output is displayed as plain text. It is never interpreted as markup, links, commands or Slint expressions.

## A9. Settings, storage, privacy

- **AI-66** New Settings category **7: Assistant**. Titles and subtitles go into the `settings_titles` array and `ui_glue`. `settings_category_safe` must accept index 7.
- **AI-67** Settings:
  - **Review** on/off (default **on**);
  - **Use AI model for plain-words text** on/off (default **off**);
  - **Download model** / **Remove model** / model status (not downloaded, ready, disabled);
  - **Threads** (1…N);
  - **Idle unload** seconds (default 60);
  - **Restore dismissed findings**;
  - **About model** (name, version, licence, source, size);
  - **Reset assistant data**.
- **AI-68** Local tables, in the app's existing SQLite store: `assistant_dismissals` (finding key, scope, until), `assistant_cache` (key, text, created), `assistant_feedback` (finding key, vote, created), `assistant_coverage` (finding kind, count, last seen).
- **AI-69** Cache and feedback have a retention limit (cache 90 days, feedback 365 days) and a size limit (10 MB for the whole assistant data).
- **AI-70** The model sees only masked, templated card text. It never sees raw connection logs, full domain lists, usernames, file paths or packet data.
- **AI-71** No telemetry. Feedback and coverage stay on the device. Nothing is uploaded, and the only network use is the one explicit model download.
- **AI-72** `REQUIREMENTS.md` non-goals get a clarifying line: the optional local assistant runs on the device, uploads nothing, and is not a cloud assistance service.

## A10. Security and safety

- **AI-73** Untrusted strings (domains, app names, rule notes, device names) are sanitised before they enter any text: strip control characters, cap length, and mask as placeholders for the model. This prevents prompt injection through names.
- **AI-74** Model output can never create, change or delete a rule, list or setting, and can never open a link or run a command.
- **AI-75** Adjust prefill values come from the playbook and facts, never from the model.
- **AI-76** The helper's JSON parser rejects oversized or malformed lines without crashing, and the app does the same for helper output.
- **AI-77** A helper crash must not affect the GUI or the daemon.
- **AI-78** No finding text or log may include secrets (keys, tokens, passwords).

## A11. Performance budgets

- **AI-79** Review with the model off: open the panel in under 200 ms after facts are loaded. A review run costs under 100 ms CPU on a normal rule set (a few hundred rules).
- **AI-80** With the model on: at most 3 findings are rewritten at once in the background, starting with the top ones. Others are rewritten when expanded. The UI never waits for the model.
- **AI-81** Targets (to be measured, not assumed): one rewrite p95 under 5 s on a 4-core laptop CPU from around 2019, under 400 MB peak memory for the helper, and zero helper memory while idle (it has exited).
- **AI-82** Installer growth from the helper stays under 15 MB. The developer reports the real number.
- **AI-83** `check-cpu.sh` and `check-leaks.sh` must cover the assistant and the helper lifecycle (start, idle, exit, no orphan process).

## A12. Dependencies, licences, CI, testing

- **AI-84** New crates must pass `cargo deny` with the current `deny.toml` allow-list (MIT, Apache-2.0 and the others already listed). `candle-core`, `candle-nn`, `candle-transformers` and the tokenizer crate are expected to qualify, but the developer must verify the full tree, including build dependencies. A crate that needs a new licence is a blocker: stop and report.
- **AI-85** The tokenizer crate is added with default features off where possible (to avoid heavy C dependencies). If a C or C++ build dependency is unavoidable, stop and report.
- **AI-86** `check-static.sh` (clippy with warnings denied), `check-leaks.sh`, `check-cpu.sh`, `check-security.sh`, `quality-gate.sh` and `final-quality-gate.sh` must pass for the new crate and module.
- **AI-87** The helper crate gets its own `Cargo.toml` and is added to the workspace `default-members`. The release profile stays as it is.
- **AI-88** CI does not download the model. Tests that need it are marked `#[ignore]` and run by the evaluation step (AI14) manually.
- **AI-89** Unit tests: every finding rule (with and without the finding); `not_when` conditions; variable filling; the masker (round trip); every validator check, positive and negative; the IPC parser.
- **AI-90** Golden tests: the 44 starting cards, filled with sample facts, produce stable output.
- **AI-91** **Evaluation set** (`eval/`): at least **60** masked inputs, written by hand, across all card groups. For each, the developer runs the real quantized model (Q6_K and Q8_0) and records validator pass rate, rate of changed meaning (manual check), median and p95 latency, and peak memory.
- **AI-92** Pass criteria for FLAN-T5-small (all required): validator pass rate of at least **85%**; zero cases where the validator passes but the meaning is wrong, in a manual review of at least 30 passed outputs; p95 latency under 5 s; peak memory under 400 MB.
- **AI-93** If the criteria fail, the developer stops, reports the numbers, and waits for the owner's decision (see AI-47). The deterministic review stays shipped either way.
- **AI-94** Tests for the helper lifecycle: a missing model file, a corrupted file, a killed helper, an idle unload, a parent exit.

## A13. Documentation

- **AI-95** `docs/assistant.md`: what it does and doesn't, how findings work, how to write a playbook, how the model is built and verified, how to rebuild the model package.
- **AI-96** The app's sidebar Help gets an "Assistant" entry (Help is shown through `show_help_details`).
- **AI-97** The README gets a short Assistant section and states that the model is optional.
- **AI-98** `NOTICE` or `THIRD-PARTY` lists FLAN-T5-small and the other new dependencies with their licences.

## A14. Out of scope

- Any chat, question box or voice.
- Any model other than FLAN-T5-small (the fallback in AI-47 needs the owner's approval first).
- Cloud models, telemetry, remote updates of the model other than the explicit download.
- Automatic fixes.
- Languages other than English.

---

# PART B — PLAYBOOK CARDS (starting set, 44)

**How to read a card.** Every field below becomes one field in the card data file. `{name}` is a variable. Text fields are written in the "you" voice, plain English, and avoid claiming more than the facts show. UI labels for the three consequence fields depend on the group (AI-100).

**Rules for the developer:**
- Fill variables only from facts. A card whose facts do not exist is deferred (AI-101).
- `fires_when` states the intended rule. Exact thresholds are constants in one file (`thresholds.rs`) so the owner can tune them.
- Severity is the starting hint. The finding engine may raise it when several findings hit the same item.
- Do not rewrite card text into other words; the lint tool enforces the structure.

**Default thresholds (tunable):** unused rule = 30 days without a hit and rule older than 14 days; stale list = older than 14 days; many destinations = more than 50 distinct hosts in 10 minutes; repeated blocks = at least 20 blocks of one app or domain in 1 hour; broad port range = more than 1000 ports.

## B1. Rules and policy (PB-R01 to PB-R16)

Labels: keep it as it is / change or remove it / ignore this.

### PB-R01 Unused rule
- **severity_hint:** Low
- **vars:** rule_name, days
- **fires_when:** The rule has had no hit for the unused-rule threshold and is older than 14 days.
- **not_when:** The rule is temporary; the firewall was off for most of the period; the rule is in a group marked "keep" by the user.
- **meaning:** The rule {rule_name} has not matched any traffic for {days} days.
- **why:** Rules nobody uses make the list harder to read and can hide mistakes. It may be left over from an app or service you no longer use.
- **if_allowed:** Nothing changes. The rule stays and keeps waiting for matching traffic.
- **if_blocked:** Removing it shortens the list. If matching traffic ever returns, your default policy decides what happens.
- **if_ignored:** The rule stays. It does no harm, but the list may keep growing.
- **steps:**
  1. Open the rule and check the app or destination it was made for.
  2. If you still use that app or service, keep the rule.
  3. If you do not, disable it first and delete it later if nothing breaks.
- **adjust:** Open rule editor (rule_id). Offer Disable and Delete.

### PB-R02 Duplicate rule
- **severity_hint:** Low
- **vars:** rule_name, other_rule_name
- **fires_when:** Two rules have the same action, direction, protocol, ports, app and destination.
- **not_when:** The rules are in different groups that the user marked as separate.
- **meaning:** The rules {rule_name} and {other_rule_name} do exactly the same thing.
- **why:** Two copies can drift apart when you edit only one of them. Later you may not know which one is in charge.
- **if_allowed:** Both stay. Traffic is treated the same as today.
- **if_blocked:** Removing one copy keeps the same behaviour and makes the list clearer.
- **if_ignored:** Nothing breaks now. A later edit to one copy could cause confusing results.
- **steps:**
  1. Compare the two rules side by side.
  2. Keep the one with the better note or group.
  3. Delete the other.
- **adjust:** Open rule editor for {rule_name}; offer Delete for the second rule.

### PB-R03 Shadowed rule
- **severity_hint:** Medium
- **vars:** rule_name, shadow_rule_name
- **fires_when:** A higher-priority rule matches everything the rule matches, so the rule can never apply.
- **not_when:** The higher-priority rule is temporary and about to expire.
- **meaning:** The rule {rule_name} never takes effect because {shadow_rule_name} matches the same traffic first.
- **why:** You may think {rule_name} protects or allows something, but it does not. This is a common source of surprises.
- **if_allowed:** The rules stay as they are. The earlier rule keeps deciding for this traffic.
- **if_blocked:** Changing the order or narrowing the earlier rule lets {rule_name} work as intended.
- **if_ignored:** The unused rule still looks active in the list and gives a false sense of control.
- **steps:**
  1. Decide which of the two rules you actually want to apply.
  2. Move that rule up, or make the other one more specific.
  3. Delete the rule that is no longer needed.
- **adjust:** Open rule editor for {rule_name}; show priority controls.

### PB-R04 Allow-any rule
- **severity_hint:** High
- **vars:** rule_name, direction
- **fires_when:** An enabled allow rule has no app, no destination and no port limit in the given direction.
- **not_when:** The rule is the default "allow outgoing" rule shipped by the app and the user has not edited it.
- **meaning:** The rule {rule_name} allows all {direction} traffic with no limits.
- **why:** A rule that allows everything can make the rules after it pointless. Unwanted connections go through without a prompt.
- **if_allowed:** Every {direction} connection that reaches this rule is allowed. Other rules after it may never apply.
- **if_blocked:** Narrowing it to one app, port or destination lets other rules and prompts work again.
- **if_ignored:** The firewall behaves almost as if it were off for {direction} traffic.
- **steps:**
  1. Open the rule and check who created it and why.
  2. Limit it to the app, port or destination you really need.
  3. Check that your daily apps still work.
- **adjust:** Open rule editor for {rule_name}; prefill an app or port limit field.

### PB-R05 Inbound service open to all interfaces
- **severity_hint:** High
- **vars:** rule_name, port, protocol
- **fires_when:** An enabled inbound allow rule opens a port with no interface or source limit.
- **not_when:** The port is on a loopback interface only; the rule is limited to a trusted local zone.
- **meaning:** Port {port}/{protocol} accepts connections from every network this computer is on.
- **why:** Any device on those networks, including public Wi-Fi, can try to reach this service. Services can have bugs or weak logins.
- **if_allowed:** Anyone who can reach this computer can connect to this port.
- **if_blocked:** Limiting the rule to one interface or address range keeps the service for the people who need it.
- **if_ignored:** The port stays reachable from every network you join.
- **steps:**
  1. Check which service uses port {port}.
  2. If you do not need it from outside, remove the rule.
  3. If you do, limit it to your home network or one address.
- **adjust:** Open rule editor for {rule_name}; prefill the interface and source fields.

### PB-R06 Default policy is allow
- **severity_hint:** Medium
- **vars:** direction
- **fires_when:** The default policy for incoming (or outgoing) traffic is set to allow.
- **not_when:** The user has accepted this finding for 30 days or forever.
- **meaning:** The default for {direction} traffic is to allow whatever no rule covers.
- **why:** New or unknown traffic goes through without a decision from you. Only rules you wrote can stop it.
- **if_allowed:** New {direction} connections work without asking. Nothing changes.
- **if_blocked:** Setting the default to block or ask stops unknown traffic until you decide. Some apps may need new rules.
- **if_ignored:** Unknown traffic stays allowed and you only notice it after the fact.
- **steps:**
  1. Review your current allow rules and make sure the important ones exist.
  2. Change the default for {direction} traffic to ask or block.
  3. Watch the prompts for a day and add rules you need.
- **adjust:** Open firewall default policy settings.

### PB-R07 Firewall is off
- **severity_hint:** High
- **vars:** since
- **fires_when:** The firewall status shows it is disabled.
- **not_when:** The user turned it off less than 10 minutes ago on purpose (a timed pause).
- **meaning:** The firewall has been turned off since {since}.
- **why:** None of your rules apply while it is off. Traffic is not filtered, and no prompts appear.
- **if_allowed:** Keeping it off means no filtering at all, on any network.
- **if_blocked:** Turning it on again brings your rules back.
- **if_ignored:** The computer stays unprotected by the firewall.
- **steps:**
  1. Check whether you turned it off on purpose.
  2. If not, turn it on.
  3. If you needed a pause, use a timed pause next time.
- **adjust:** Open firewall on/off control.

### PB-R08 Firewall service is not running
- **severity_hint:** High
- **vars:** since
- **fires_when:** The background service (daemon) is unreachable or reports an error.
- **not_when:** The app has just started and the service is still connecting (first 30 seconds).
- **meaning:** The SpaceNetMon background service has not been reachable since {since}.
- **why:** Rules can only be changed and enforced through that service. The app may show old information.
- **if_allowed:** Nothing is enforced by this app until the service is back.
- **if_blocked:** Restarting the service restores filtering and live updates.
- **if_ignored:** Your settings may look active but are not applied.
- **steps:**
  1. Restart the service from the system service manager.
  2. If it fails to start, check the log for the reason.
  3. Reinstall the service if the problem stays.
- **adjust:** Open Settings, General, service status.

### PB-R09 Temporary rules expired
- **severity_hint:** Low
- **vars:** count
- **fires_when:** One or more temporary rules expired since the last review and the traffic is now blocked or prompting again.
- **not_when:** The expired rules were deleted by the user.
- **meaning:** {count} temporary rules ran out, so those apps or sites are under your normal rules again.
- **why:** An app that used to work may now be blocked or ask again. That can look like a bug.
- **if_allowed:** Making a rule permanent keeps the connection working without asking again.
- **if_blocked:** Leaving the rules expired keeps the stricter setting.
- **if_ignored:** Affected apps keep asking or stay blocked.
- **steps:**
  1. Open the expired rules list.
  2. Make permanent the rules you still need.
  3. Remove the rest.
- **adjust:** Open rule list filtered to expired rules.

### PB-R10 Priority conflict
- **severity_hint:** Medium
- **vars:** rule_name, other_rule_name
- **fires_when:** Two rules with opposite actions (allow and block) match the same traffic and have the same priority.
- **not_when:** The two rules are in different zones that never overlap.
- **meaning:** The rules {rule_name} and {other_rule_name} have the same priority but opposite actions.
- **why:** The order of equal rules may not be what you expect. The result may differ after a restart or an edit.
- **if_allowed:** The allow rule may win. Traffic you wanted blocked may go through.
- **if_blocked:** The block rule may win. Traffic you wanted allowed may stop.
- **if_ignored:** The outcome is unclear and can change when rules are edited.
- **steps:**
  1. Decide which rule should win.
  2. Give it a higher priority than the other.
  3. Test the affected app.
- **adjust:** Open rule editor for {rule_name}; show priority controls.

### PB-R11 Rule without a note
- **severity_hint:** Low
- **vars:** rule_name
- **fires_when:** A permanent rule has an empty note and is older than 7 days.
- **not_when:** The rule was created by a built-in profile or catalog entry that already explains it.
- **meaning:** The rule {rule_name} has no note explaining why it exists.
- **why:** Months later it is hard to know if a rule is still needed. People often delete rules by mistake or keep them forever.
- **if_allowed:** Nothing changes in behaviour.
- **if_blocked:** Adding a note costs a few seconds and makes later clean-ups safe.
- **if_ignored:** The rule works the same. It is harder to review later.
- **steps:**
  1. Open the rule.
  2. Write one short line: who it is for and why.
  3. Save.
- **adjust:** Open rule editor for {rule_name}; focus the note field.

### PB-R12 Rule not in a group
- **severity_hint:** Low
- **vars:** count
- **fires_when:** More than 10 rules have no group.
- **not_when:** The user has no groups at all and has dismissed this finding.
- **meaning:** {count} rules are not in any group.
- **why:** Groups let you switch several rules on or off together and keep the list tidy. A long flat list is easy to get wrong.
- **if_allowed:** Nothing changes in behaviour.
- **if_blocked:** Putting rules in groups makes the list easier to read and change.
- **if_ignored:** The list works but stays harder to manage.
- **steps:**
  1. Pick a few groups, for example Work, Games and Home.
  2. Drag or assign each rule to a group.
  3. Leave the rest as they are.
- **adjust:** Open rule list with a group assign action.

### PB-R13 Very broad port range
- **severity_hint:** Medium
- **vars:** rule_name, port_range
- **fires_when:** An enabled allow rule covers more than the broad-port-range threshold of ports.
- **not_when:** The rule is limited to one app and one destination.
- **meaning:** The rule {rule_name} allows the port range {port_range}.
- **why:** Wide ranges include ports you did not mean to open, and services may start on them later without you noticing.
- **if_allowed:** Every port in the range is allowed for this rule.
- **if_blocked:** Using only the ports you need keeps the rule short and safe.
- **if_ignored:** The rule stays wider than needed.
- **steps:**
  1. Check which ports the app really uses.
  2. Replace the range with those ports.
  3. Test the app.
- **adjust:** Open rule editor for {rule_name}; focus the ports field.

### PB-R14 Rule for an app that is gone
- **severity_hint:** Low
- **vars:** rule_name, app_path
- **fires_when:** An app-based rule points to a program file that no longer exists on this computer.
- **not_when:** The path is on a removable or network drive that is currently unavailable.
- **meaning:** The rule {rule_name} is for a program that cannot be found at {app_path}.
- **why:** If another program is later installed at that path, it would inherit the permission.
- **if_allowed:** The rule stays. Nothing uses it for now.
- **if_blocked:** Deleting it removes the leftover permission.
- **if_ignored:** The rule stays and may apply to a different program later.
- **steps:**
  1. Check that the program was really removed.
  2. If it moved, edit the path in the rule.
  3. If it is gone, delete the rule.
- **adjust:** Open rule editor for {rule_name}; offer Edit path and Delete.

### PB-R15 Forwarded device without rules
- **severity_hint:** Medium
- **vars:** device_name
- **fires_when:** Forwarding is on and a device on the local network has traffic forwarded but no device rule.
- **not_when:** Forwarding is off.
- **meaning:** Traffic from {device_name} is forwarded through this computer, but you have no rules for that device.
- **why:** Forwarded traffic is not covered by the normal app rules. Without a device rule, the default applies.
- **if_allowed:** The device keeps using the network through this computer as it does now.
- **if_blocked:** Adding a device rule lets you limit what the device can reach.
- **if_ignored:** The device stays unmanaged.
- **steps:**
  1. Check that you know {device_name}.
  2. Create a device rule that allows only what it needs.
  3. Block or remove it if you do not recognise it.
- **adjust:** Open device rule editor for {device_name}.

### PB-R16 High-risk service open
- **severity_hint:** High
- **vars:** rule_name, port, service_name
- **fires_when:** An enabled inbound allow rule opens a port known for remote access or file sharing (for example 23, 445, 3389, 5900, 21).
- **not_when:** The rule is limited to loopback or a single trusted address.
- **meaning:** The rule {rule_name} lets others connect to {service_name} on port {port}.
- **why:** This kind of service is a common target for attacks and for password guessing. Opening it to a wide range of addresses is risky.
- **if_allowed:** Those who can reach this computer can try to log in to {service_name}.
- **if_blocked:** Closing it or limiting it to your own address removes most of the risk.
- **if_ignored:** The service stays open for anyone who can reach it.
- **steps:**
  1. Check if you really use {service_name} from outside.
  2. If not, delete the rule.
  3. If yes, limit it to the address you connect from and use a strong login.
- **adjust:** Open rule editor for {rule_name}; prefill the source address field.

## B2. Threats (PB-T01 to PB-T12)

Labels: if you allow it / if you block it / if you ignore this.

### PB-T01 Connection to a listed bad address
- **severity_hint:** High
- **vars:** app, ip, list_name, count
- **fires_when:** A connection went to an IP address that is on an enabled threat list.
- **not_when:** The address is on the user's allowlist; the match came from a list marked "low confidence" and happened once.
- **meaning:** {app} connected to {ip}, which is on the list {list_name}. This happened {count} times.
- **why:** Addresses on these lists have been reported for attacks, malware control or scams. A match does not prove harm, but it deserves a look.
- **if_allowed:** The app keeps talking to {ip}. If the address is really harmful, data may leave or unwanted data may arrive.
- **if_blocked:** The app cannot reach {ip}. If the app needs it for a normal function, that function may stop.
- **if_ignored:** Connections to {ip} continue and are only recorded.
- **steps:**
  1. Check whether {app} is a program you know and use.
  2. Block {ip} for this app.
  3. If the app is unknown, consider removing it and running a security scan.
- **adjust:** Open rule editor with a block rule prefilled for {app} and {ip}.

### PB-T02 Lookup of a listed bad domain
- **severity_hint:** High
- **vars:** domain, list_name, count
- **fires_when:** A DNS lookup matched a domain on an enabled threat or malware list.
- **not_when:** The domain is on the user's allowlist.
- **meaning:** Your computer looked up {domain}, which is on the list {list_name}. This happened {count} times.
- **why:** Malware and scams often use such domains. A lookup alone does not mean an infection, but it can be an early sign.
- **if_allowed:** Lookups for {domain} succeed, and the program may connect to it.
- **if_blocked:** Lookups for {domain} fail, and the program cannot reach it.
- **if_ignored:** The domain stays reachable and lookups are only recorded.
- **steps:**
  1. Check which app or device asked, if the log shows it.
  2. Block the domain.
  3. If it keeps appearing, scan that computer or device.
- **adjust:** Open Adblock custom block list with {domain} prefilled.

### PB-T03 Low scorecard result
- **severity_hint:** Medium
- **vars:** item, score, factor
- **fires_when:** A scorecard item is in the "poor" band, and the main reason is a single factor.
- **not_when:** The item has been marked as trusted by the user.
- **meaning:** {item} got a low score of {score}. The main reason is {factor}.
- **why:** The score combines several signals about how the item behaves on the network. A low score means you should look more closely, not that harm is certain.
- **if_allowed:** The item keeps its current access and its score may stay low.
- **if_blocked:** Restricting the item removes the behaviour behind the score, but may stop features you use.
- **if_ignored:** The score stays low and is shown in the Scorecard.
- **steps:**
  1. Open the item in the Scorecard and read why it was scored this way.
  2. Decide if the behaviour is normal for this item.
  3. Restrict it or mark it as trusted.
- **adjust:** Open Scorecard details for {item}; offer a rule editor.

### PB-T04 Repeated blocked attempts
- **severity_hint:** Medium
- **vars:** app, destination, count, minutes
- **fires_when:** An app tried at least the repeated-blocks threshold of blocked connections to the same destination in 1 hour.
- **not_when:** The blocks came from the user's own deliberate block rule on a known tracker.
- **meaning:** {app} tried {count} times in {minutes} minutes to reach {destination}, and each time it was blocked.
- **why:** Programs retry when they are blocked. Heavy retrying can mean the program really needs this connection, or that it is trying to reach something unwanted.
- **if_allowed:** The program connects and stops retrying. You also allow whatever it wants to do there.
- **if_blocked:** The attempts continue to fail. Nothing reaches the destination.
- **if_ignored:** Blocks keep piling up in the log.
- **steps:**
  1. Check whether you know what {destination} is.
  2. If it is a service you want, allow it for this app only.
  3. If not, keep the block and think about removing the app.
- **adjust:** Open rule editor for {app} and {destination}.

### PB-T05 New app connecting out
- **severity_hint:** Medium
- **vars:** app, destination
- **fires_when:** An app that has never made a network connection before connects to an external address.
- **not_when:** The app is part of the operating system; the user installed or updated it in the last hour.
- **meaning:** {app} connected to {destination} for the first time.
- **why:** New programs sometimes call home right after install. Some are harmless updates. Others send data you did not expect.
- **if_allowed:** The program can connect to {destination} and later to other places if you allow more.
- **if_blocked:** The program cannot reach {destination}. It may not work online.
- **if_ignored:** The connection is recorded and the program continues.
- **steps:**
  1. Check that you installed or updated {app}.
  2. Look at the destination and its owner in the details.
  3. Allow only what the app needs.
- **adjust:** Open rule editor for {app}; prefill {destination}.

### PB-T06 Unusual port
- **severity_hint:** Medium
- **vars:** app, port, destination
- **fires_when:** An app made an outgoing connection to a port that is not common for web, mail, DNS or messaging, and the app has not used it before.
- **not_when:** The port is in the app's known profile; the port is in the user's allowed list.
- **meaning:** {app} connected to {destination} on port {port}, which is not a common port.
- **why:** Normal services use well-known ports. Unusual ports are used by games and tools, but also by some malware to avoid simple filters.
- **if_allowed:** The program can use port {port} to {destination}.
- **if_blocked:** The program cannot use that port. If it is a game or a tool, it may fail to connect.
- **if_ignored:** The connection is recorded and continues.
- **steps:**
  1. Check if {app} is a game, a tool or a program that you know uses custom ports.
  2. Allow the exact port only if you need it.
  3. Block it if you do not recognise the program.
- **adjust:** Open rule editor with a port rule for {app}.

### PB-T07 Many destinations in a short time
- **severity_hint:** Medium
- **vars:** app, count, minutes
- **fires_when:** An app contacted more than the many-destinations threshold of different hosts within 10 minutes.
- **not_when:** The app is a browser, a mail client or a known sync client.
- **meaning:** {app} contacted {count} different hosts in {minutes} minutes.
- **why:** Browsers do this normally. A program that is not a browser doing it may be scanning, syncing a lot of data, or acting oddly.
- **if_allowed:** The program continues to contact many hosts.
- **if_blocked:** A limit or block slows or stops this behaviour, and the program may lose some features.
- **if_ignored:** The activity is recorded.
- **steps:**
  1. Open the app's connection list and look at the hosts.
  2. If they look like normal services, mark the app as trusted.
  3. If not, block the app and check it for problems.
- **adjust:** Open app details for {app}.

### PB-T08 Known app talking to a new destination
- **severity_hint:** Low
- **vars:** app, destination
- **fires_when:** A trusted or known app contacts a destination it has never contacted in the past 30 days, and the destination is not in the app's catalog profile.
- **not_when:** The destination is a known CDN or update host for the app.
- **meaning:** {app} is now contacting {destination}, which it did not use before.
- **why:** Apps change servers when they update. A new destination can also mean that the app, or a library inside it, changed in an unexpected way.
- **if_allowed:** The app can use {destination}. Future connections to it are not flagged.
- **if_blocked:** The app cannot reach {destination}. The related function may fail.
- **if_ignored:** The new destination is recorded.
- **steps:**
  1. Look up the destination owner in the details.
  2. If it matches the app's company, allow it.
  3. If it does not, block it and watch what the app does.
- **adjust:** Open rule editor for {app} and {destination}.

### PB-T09 Unencrypted connection
- **severity_hint:** Medium
- **vars:** app, destination, port
- **fires_when:** An app sends data to an external host over a plain (not encrypted) protocol such as HTTP on port 80.
- **not_when:** The destination is on the local network; the app is a known updater that checks signatures.
- **meaning:** {app} is talking to {destination} without encryption on port {port}.
- **why:** Anyone on the path (for example on public Wi-Fi) can read or change unencrypted data.
- **if_allowed:** Data between {app} and {destination} can be read or changed on the way.
- **if_blocked:** The app cannot use the plain connection. Newer apps usually switch to an encrypted one.
- **if_ignored:** Data keeps travelling without protection.
- **steps:**
  1. Check if the site or service offers an encrypted address.
  2. Update the app or its settings to use it.
  3. Block the plain connection if the app keeps using it.
- **adjust:** Open rule editor for {app}; prefill the destination and port.

### PB-T10 Inbound attempts from a listed address
- **severity_hint:** Medium
- **vars:** ip, list_name, count
- **fires_when:** Incoming connection attempts came from an address on a threat list and were blocked or dropped.
- **not_when:** The count is below 3 in the review window.
- **meaning:** {ip}, which is on the list {list_name}, tried {count} times to connect to this computer.
- **why:** Listed addresses are often scanners or attack servers. Your firewall stopped the attempts, but repeated tries mean this computer is on someone's target list.
- **if_allowed:** The address can reach any service you have opened.
- **if_blocked:** A specific block for {ip} makes sure it stays blocked, even if you change rules later.
- **if_ignored:** The firewall keeps dropping the attempts as it does now.
- **steps:**
  1. Check that you do not run public services on this computer.
  2. Add a block rule for {ip}.
  3. Close ports you do not need.
- **adjust:** Open rule editor with an inbound block rule prefilled for {ip}.

### PB-T11 Program listening on all interfaces
- **severity_hint:** Medium
- **vars:** app, port
- **fires_when:** A program listens on a port on all addresses (0.0.0.0 or ::) and is not in the user's known server list.
- **not_when:** The program only listens on loopback.
- **meaning:** {app} is waiting for connections on port {port} from all networks.
- **why:** Programs that listen can be reached by other devices. Many only need to be reachable from this computer.
- **if_allowed:** Devices on your networks may connect to {app}, if your firewall rules also allow it.
- **if_blocked:** Blocking incoming connections for {app} makes it reachable only from this computer.
- **if_ignored:** The program keeps listening. Your firewall rules decide who can reach it.
- **steps:**
  1. Check if you meant to run a server with {app}.
  2. If not, add a block rule for incoming traffic to port {port}.
  3. If yes, limit it to your home network.
- **adjust:** Open rule editor for {app}; prefill inbound and port {port}.

### PB-T12 Score got worse
- **severity_hint:** Low
- **vars:** item, old_score, new_score
- **fires_when:** A scorecard item dropped by at least one band since the last review.
- **not_when:** The previous score is older than 30 days.
- **meaning:** The score of {item} went from {old_score} to {new_score}.
- **why:** A change often follows an update, a new setting or new network behaviour. It is useful to know what changed.
- **if_allowed:** The item keeps its access while you look at what changed.
- **if_blocked:** Restricting the item stops the new behaviour but may also stop a useful feature.
- **if_ignored:** The new score stays and may drop further.
- **steps:**
  1. Open the item in the Scorecard and look at the factors.
  2. Check if you updated or changed the item recently.
  3. Restrict or trust it based on what you find.
- **adjust:** Open Scorecard details for {item}.

---

## B3. DNS and Adblock (PB-D01 to PB-D08)

Labels: if you leave it as it is / if you change it / if you ignore this.

### PB-D01 Block list is out of date
- **severity_hint:** Low
- **vars:** list_name, days
- **fires_when:** An enabled list was last updated more than the stale-list threshold ago.
- **not_when:** The user has turned off automatic updates for that list on purpose.
- **meaning:** The list {list_name} was last updated {days} days ago.
- **why:** New ad and tracking domains appear every day. An old list misses them.
- **if_allowed:** The list stays as it is. New trackers may get through.
- **if_blocked:** Updating the list brings it up to date.
- **if_ignored:** The list slowly gets less effective.
- **steps:**
  1. Open the Adblock lists settings.
  2. Press Update now.
  3. Check that automatic updates are on.
- **adjust:** Open Settings, Adblock lists, {list_name}.

### PB-D02 List update failed
- **severity_hint:** Medium
- **vars:** list_name, reason, attempts
- **fires_when:** The last {attempts} update tries for an enabled list failed.
- **not_when:** The computer has been offline during the failures.
- **meaning:** The list {list_name} could not be updated {attempts} times in a row. The reason was: {reason}.
- **why:** The list may have moved, the address may be wrong, or the network blocks it. Until it is fixed, the list gets older.
- **if_allowed:** The old copy stays in use.
- **if_blocked:** Fixing the address or choosing another list restores updates.
- **if_ignored:** The list becomes stale (see the out-of-date card).
- **steps:**
  1. Open the list settings and check the address.
  2. Try Update now.
  3. If it still fails, replace the list.
- **adjust:** Open Settings, Adblock lists, {list_name}.

### PB-D03 Heavy blocking of one domain
- **severity_hint:** Low
- **vars:** domain, count, hours
- **fires_when:** One domain was blocked more than 200 times in 24 hours.
- **not_when:** The domain is on a known tracker list and the user has no allow rule for it.
- **meaning:** {domain} was blocked {count} times in {hours} hours.
- **why:** A lot of blocks means something keeps asking for it. That can be a tracker, an ad network, or a program that does not work without it.
- **if_allowed:** The domain is allowed, and the asking program works. You also allow what it tracks or shows.
- **if_blocked:** The block stays. If a site or app is broken, it may be because of this.
- **if_ignored:** Blocks keep being counted.
- **steps:**
  1. Check if something you use is broken.
  2. If yes, allow {domain} and see if it fixes it.
  3. If not, leave the block as it is.
- **adjust:** Open Adblock allow list with {domain} prefilled.

### PB-D04 DNS bypass is active
- **severity_hint:** Medium
- **vars:** app, resolver
- **fires_when:** An app sends DNS lookups directly to a resolver, instead of using the system or app resolver.
- **not_when:** DNS bypass protection is on and the lookup was redirected.
- **meaning:** {app} uses its own DNS server {resolver} instead of the one this computer is set to.
- **why:** Lookups sent this way skip your block lists. Some apps do this to avoid filtering.
- **if_allowed:** The app can look up any domain, even ones you block.
- **if_blocked:** Blocking or redirecting the lookups makes the app use your resolver and your lists.
- **if_ignored:** The app skips your DNS filtering.
- **steps:**
  1. Turn on DNS bypass protection, if it is off.
  2. Check that the app still works.
  3. If it breaks, add a rule only for that app.
- **adjust:** Open Settings, DNS bypass protection.

### PB-D05 Encrypted DNS is off
- **severity_hint:** Low
- **vars:** resolver
- **fires_when:** Encrypted DNS is available in the app but disabled, and the system uses a plain DNS resolver.
- **not_when:** The user dismissed this finding or the network requires its own DNS.
- **meaning:** Your DNS lookups go to {resolver} without encryption.
- **why:** Anyone on the network path can see which sites you look up. Encrypted DNS hides that from them.
- **if_allowed:** Lookups stay readable on the network.
- **if_blocked:** Turning on encrypted DNS hides your lookups from other people on the network. The resolver you choose still sees them.
- **if_ignored:** Nothing changes.
- **steps:**
  1. Open the encrypted DNS settings.
  2. Choose a resolver you trust.
  3. Check that browsing still works.
- **adjust:** Open Settings, encrypted DNS.

### PB-D06 Allow list is too broad
- **severity_hint:** Medium
- **vars:** pattern
- **fires_when:** An allow entry matches a whole top-level domain or a very short pattern.
- **not_when:** The pattern is a single full domain name.
- **meaning:** The allow entry {pattern} covers many domains.
- **why:** A broad entry lets through ads, trackers and bad domains that match it. It can undo your block lists.
- **if_allowed:** All matching domains are allowed.
- **if_blocked:** Replacing it with exact domains keeps what you need and blocks the rest.
- **if_ignored:** The block lists work less well than they should.
- **steps:**
  1. Find which domains you actually need.
  2. Replace {pattern} with those exact domains.
  3. Test the sites.
- **adjust:** Open Adblock allow list; edit {pattern}.

### PB-D07 Custom list has problems
- **severity_hint:** Low
- **vars:** list_name, bad_lines
- **fires_when:** A custom list has more than 5 lines the app could not read.
- **not_when:** The list is empty.
- **meaning:** The list {list_name} has {bad_lines} lines the app does not understand.
- **why:** Unreadable lines are skipped. That means some of the domains you wanted blocked are not blocked.
- **if_allowed:** The list stays as it is. Only the readable lines work.
- **if_blocked:** Fixing the lines makes the whole list work.
- **if_ignored:** Part of the list stays unused.
- **steps:**
  1. Open the list and look at the lines marked as invalid.
  2. Correct them or remove them.
  3. Save and update the list.
- **adjust:** Open Settings, Adblock lists, {list_name}.

### PB-D08 Resolver not reachable
- **severity_hint:** High
- **vars:** resolver, since
- **fires_when:** The configured DNS resolver failed to answer for the last 5 minutes while other traffic works.
- **not_when:** The computer is offline.
- **meaning:** The resolver {resolver} has not answered since {since}.
- **why:** Without DNS, names do not turn into addresses and most sites and apps stop working.
- **if_allowed:** Nothing changes. Lookups keep failing.
- **if_blocked:** Switching to another resolver restores lookups.
- **if_ignored:** Sites and apps stay broken.
- **steps:**
  1. Check your internet connection.
  2. Switch to a backup resolver.
  3. Try the old one again later.
- **adjust:** Open Settings, resolver choice.

---

## B4. Network (PB-N01 to PB-N05)

Labels: if you trust it / if you restrict it / if you ignore this.

### PB-N01 New device on the network
- **severity_hint:** Medium
- **vars:** device_name, ip, vendor
- **fires_when:** The network inventory sees a device that was not seen before.
- **not_when:** The device was approved earlier under a different address.
- **meaning:** A new device appeared: {device_name} at {ip}, made by {vendor}.
- **why:** You may know it (a new phone or TV) or not. Unknown devices on your network can see or reach other devices.
- **if_allowed:** The device is marked as known and stops being flagged.
- **if_blocked:** Restricting it limits what it can reach through this computer, but not what it does on the rest of the network.
- **if_ignored:** The device stays listed as new.
- **steps:**
  1. Check the name, address and vendor against your devices.
  2. If it is yours, give it a name.
  3. If not, change your Wi-Fi password and check your router.
- **adjust:** Open Network graph, device details for {device_name}.

### PB-N02 Device with many open services
- **severity_hint:** Medium
- **vars:** device_name, count
- **fires_when:** A scan or inventory shows a device with more than 5 open service ports.
- **not_when:** The device is a router, server or NAS the user marked as such.
- **meaning:** {device_name} has {count} open service ports.
- **why:** Each open service can be a way in. Printers and cameras often have more open than needed.
- **if_allowed:** The device stays as is and keeps all its services.
- **if_blocked:** Limiting access to the services you need reduces risk.
- **if_ignored:** The device keeps its services open to the network.
- **steps:**
  1. Open the device details and see which services are open.
  2. Turn off the ones you do not use in the device's own settings.
  3. Check for updates for the device.
- **adjust:** Open Network graph, device details for {device_name}.

### PB-N03 Unmanaged forwarded device
- **severity_hint:** Medium
- **vars:** device_name
- **fires_when:** A device uses this computer as a gateway and is not in the device list.
- **not_when:** Forwarding is off.
- **meaning:** {device_name} sends its traffic through this computer, but you did not add it as a managed device.
- **why:** Traffic from devices that are not managed does not follow your device rules.
- **if_allowed:** The device keeps its current access.
- **if_blocked:** Adding it as a managed device lets you set rules for it.
- **if_ignored:** Its traffic is handled by the default setting.
- **steps:**
  1. Check that you know the device.
  2. Add it as a managed device.
  3. Set its rules.
- **adjust:** Open device rule editor for {device_name}.

### PB-N04 Two devices share an address
- **severity_hint:** Medium
- **vars:** ip, device_name, other_device_name
- **fires_when:** Two different hardware addresses claim the same IP at the same time.
- **not_when:** One of them was last seen more than 1 hour ago.
- **meaning:** {device_name} and {other_device_name} both claim the address {ip}.
- **why:** It can be a simple setup mistake that breaks connections. It can also be a device pretending to be another one.
- **if_allowed:** Both keep claiming the address, and connections may be unreliable.
- **if_blocked:** Giving one a different address, or blocking the unknown one, fixes it.
- **if_ignored:** The conflict stays and may cause outages.
- **steps:**
  1. Check which of the two devices you recognise.
  2. Set a fixed address for it on your router.
  3. Investigate or remove the other.
- **adjust:** Open Network graph with both devices highlighted.

### PB-N05 Device with unknown vendor
- **severity_hint:** Low
- **vars:** device_name, mac
- **fires_when:** A device has no vendor in the local vendor list and no user name.
- **not_when:** The device uses a random (private) hardware address, which phones do on purpose.
- **meaning:** The vendor of {device_name} ({mac}) is not known.
- **why:** Many phones hide their hardware address, so this can be normal. For a fixed device it makes it harder to know what it is.
- **if_allowed:** You mark it as known and give it a name.
- **if_blocked:** You restrict it until you know what it is.
- **if_ignored:** It stays listed without a name.
- **steps:**
  1. Compare it to your devices.
  2. If you find it, give it a name.
  3. If you cannot, treat it as new and restrict it.
- **adjust:** Open Network graph, device details for {device_name}.

---

## B5. TLS inspection (PB-L01 to PB-L03)

Labels: if you keep it on / if you change it / if you ignore this.

### PB-L01 Inspection is on without a trusted certificate
- **severity_hint:** High
- **vars:** since
- **fires_when:** TLS inspection is enabled but the local certificate is not installed in the system trust store.
- **not_when:** Inspection is off.
- **meaning:** TLS inspection has been on since {since}, but the local certificate is not trusted by this computer.
- **why:** Sites will show certificate errors, and apps may refuse to connect. People often click through these warnings, which is a bad habit.
- **if_allowed:** Inspection stays on. Many connections may fail.
- **if_blocked:** Installing the certificate, or turning inspection off, stops the errors.
- **if_ignored:** The warnings keep appearing.
- **steps:**
  1. Open the TLS settings and check the certificate status.
  2. Install the certificate, or turn inspection off.
  3. Test a few sites.
- **adjust:** Open Settings, TLS inspection.

### PB-L02 Sensitive site is being inspected
- **severity_hint:** High
- **vars:** domain, category
- **fires_when:** Inspection is on for a domain in a sensitive category (banking, health, government, password manager).
- **not_when:** The user added this domain to the inspected list on purpose and confirmed the warning.
- **meaning:** TLS inspection is reading traffic to {domain}, which is in the category {category}.
- **why:** Inspection decrypts the traffic on this computer. For private sites, that creates a place where private data can be seen or leaked.
- **if_allowed:** The traffic stays inspected, and its content is visible to this app.
- **if_blocked:** Excluding the domain keeps its traffic private and unchanged.
- **if_ignored:** The domain stays inspected.
- **steps:**
  1. Open the inspection list.
  2. Add {domain} to the exclusions.
  3. Check that the site loads normally.
- **adjust:** Open Settings, TLS inspection exclusions with {domain} prefilled.

### PB-L03 Certificate errors
- **severity_hint:** Medium
- **vars:** domain, count
- **fires_when:** Inspection saw at least 5 certificate errors for one domain in 1 hour.
- **not_when:** The domain is already excluded from inspection.
- **meaning:** {count} certificate errors were seen for {domain}.
- **why:** It can mean the site is wrongly set up, that the app does not trust the local certificate, or that someone tampers with the connection.
- **if_allowed:** The connections continue to fail or warn.
- **if_blocked:** Excluding the domain from inspection removes our part in the error. If it still fails, the problem is elsewhere.
- **if_ignored:** The errors keep appearing.
- **steps:**
  1. Open the domain in a browser and read the error.
  2. If it is an app that pins its certificate, exclude it.
  3. If the browser also shows a real warning, do not continue and tell the site owner.
- **adjust:** Open Settings, TLS inspection exclusions with {domain} prefilled.

# PART C — QUEUE ROWS AND VERIFY-FIRST LIST

## C1. Queue rows

Same format as the existing queue (`.devin/SpaceNetMon-Task.md`). Rows are added with `.devin/taskfile.sh`. One task per run. Every task runs the quality gates it touches, and every commit body is detailed.

| ID | Task | Covers |
|---|---|---|
| AI01 | `assistant` module skeleton, finding and fact types, local tables | AI-15, AI-21, AI-23, AI-68 |
| AI02 | Fact collectors from existing data. Report which cards are deferred for missing facts | AI-19, AI-20, AI-25, AI-101 |
| AI03 | Findings for the rules and policy group (PB-R01 to PB-R16) | AI-22 |
| AI04 | Findings for threats, DNS and Adblock, network, TLS (PB-T, PB-D, PB-N, PB-L) | AI-22 |
| AI05 | Playbook format, loader, lint tool, the 44 cards from Part B (owner reviews wording first) | AI-26 to AI-32, AI-100 |
| AI06 | AI button, badge, Review panel UI, Enable AI summaries link | AI-03 to AI-13, AI-99 |
| AI07 | Adjust flow into the existing editors, with preview | AI-07, AI-75 |
| AI08 | Settings category 7 "Assistant", Restore, Reset | AI-66 to AI-69, AI-72 |
| AI09 | Dismiss, feedback, coverage; docs for the deterministic part | AI-08, AI-09, AI-95 to AI-98 |
| **AI-GATE** | **Decision row.** The owner uses the deterministic assistant and decides whether to continue to AI10. Nothing after this row starts without that decision. | — |
| AI10 | Helper crate `snm-ai`, binary `spacenetmon-ai`, IPC, lifecycle, no-network measures | AI-14, AI-18, AI-48 to AI-56, AI-77, AI-87, AI-94 |
| AI11 | candle quantized T5 inference, tokenizer, prompt, decoding. **Test tokenizer and GGUF loading first** | AI-40 to AI-44, AI-48 |
| AI12 | Quantize tooling, `models/SOURCES.md`, manifest, release asset, download and remove | AI-33 to AI-38, AI-58 to AI-60 |
| AI13 | Masker, validator, cache | AI-41, AI-45, AI-61 to AI-65 |
| AI14 | Evaluation set, runs, report; pass or fail against AI-92. Stops for the owner's decision on failure | AI-91 to AI-93 |
| AI15 | Playbook batch 2 (families, towards 150 cards) | AI-31 |
| AI16 | Coverage report, budgets, docs finish, `deny.toml` and NOTICE updates | AI-79 to AI-86, AI-98 |
| QL07 | Final quality gate for the whole assistant | AI-86 |

Order rule: AI01 to AI09 give a full working assistant with no model. AI10 to AI14 add the optional model. If the AI-GATE decision is "no model", AI10 to AI14 are closed as not needed and AI15, AI16 and QL07 continue.

## C2. Verify first (nothing here is confirmed)

The developer checks these before relying on them, and reports every result in the commit body.

1. FLAN-T5-small's exact licence file in the pinned revision, and whether the tokenizer files carry any extra terms.
2. That candle loads the GGUF we produce for flan-t5-small. Flan-T5 uses a gated feed-forward layer and an untied output layer, so check that candle's quantized T5 handles the flan-t5-small config.
3. Which candle version to pin, and that `tensor-tools quantize` works on the flan-t5-small safetensors.
4. The real sizes of the Q6_K and Q8_0 files (my 60–85 MB is only an estimate).
5. The tokenizer: `tokenizers` crate or SentencePiece, its licence tree under `cargo deny`, and that it builds on all three platforms without C dependencies.
6. How many characters in our card text map to `<unk>` in T5's vocabulary.
7. Behaviour above 512 input tokens.
8. Latency and memory on a real 4-core CPU.
9. Whether `AdblockQueryLogEntry` has the asking process (AI-25).
10. That a sandbox for the helper (no sockets) is possible on each platform (AI-53).
11. That project release assets can hold a file of this size.
12. For each card in Part B: that every variable and every `fires_when` fact exists in current data (AI-101).

## C3. Main risks

- A 77M model can still garble sentences. That is why it writes only one short paragraph, everything it writes is masked and validated, and the evaluation gate exists.
- The tokenizer and the candle loading (items 2 and 5) are the most likely surprises. They are tested first in AI11.
- Some cards need facts the app may not collect yet. These are deferred, not guessed.
