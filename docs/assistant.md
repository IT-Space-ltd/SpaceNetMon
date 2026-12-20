# Space Net Monitor Assistant

The Assistant is a local review feature and does not use a cloud service. Its findings, severity, ordering, consequences, steps, and adjustment navigation are deterministic. An optional local model path can now rewrite only the short **In plain words** paragraph after explicit user setup; it is default-off, masked, validated, cached on device, and still unevaluated for meaning quality, so deterministic card text remains the normal fallback and no quality guarantee is claimed.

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

The model package can be explicitly downloaded, resumed, verified, and removed. Release packages include a same-build `spacenetmon-ai` helper executable with a local candle runtime; it remains stopped until the model preference is on, a verified package is installed, and a background review has a cache-miss rewrite request. Opening Settings does not start it or make a network request. When model output is unavailable, rejected, or disabled, the paragraph shown as **In plain words** is embedded playbook card text. A validated model rewrite is labeled exactly **AI-generated summary, may be wrong**. Settings → Assistant contains functional Download/Remove controls plus thread/idle preferences for the lazy helper lifecycle. Download is never automatic: the source and total size are shown first, files are retrieved only after the button click, and no local finding or connection data is uploaded.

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

All Assistant state is stored in the application's local SQLite database. There is no telemetry or upload channel. Threat-feed refresh, GeoIP import/update, or other unrelated application network features are not Assistant data paths. The only Assistant network use is the explicit user-approved model download from the pinned GitHub release. That download retrieves package files only; it carries no finding, connection, feedback, hostname, device, or rule data.

## Adjust safety

**Adjust** buttons navigate to existing editors with deterministic prefill from declared playbook keys and typed facts. They never use generated text. The Assistant does not press Save, Apply, Disable, Delete, or any daemon-mutating control.

Where an existing editor has draft/preview/safe-apply behavior, the user must still review and confirm through that normal path. Some existing settings surfaces apply immediately or do not yet have a specialized editor; those targets are navigation-only and are documented as such rather than being represented as safe drafts. Unknown, stale, or unavailable targets are disabled or report why no editor was opened.

## Optional local model rewriting

The optional model rewrites exactly one paragraph per finding: **In plain words**, from the card's `meaning` plus `why` with variables already filled in. It never writes consequences, steps, adjustment instructions, severity, ordering, findings, blocking decisions, or advice. The preference is default-off. Even when enabled, rewriting starts only on the background review worker after a verified package exists, and only the top three findings receive proactive model attempts in one review; cache hits can still be used for other findings. Expansion-triggered lazy rewriting is not yet integrated and remains part of the later AI16 budget work, so other findings currently keep deterministic card text until a later cached/proactive path covers them. Missing/corrupt/incomplete packages, helper input rejection, helper failure, validation failure, minimization/backoff, or any other unavailable path also show the deterministic card text instead.

Validated model output is display text only. It is never interpreted as markup, links, commands, Slint expressions, or instructions to the application. AI14 still owns the evaluation set, meaning/quality measurements, and pass/fail owner decision. Until that gate completes, this path is an implemented but unevaluated optional rewrite path rather than a guaranteed quality feature. Deterministic findings, cards, dismissal, feedback, coverage, and editor navigation remain fully available without a model.

### Masking, validation, cache, and quality cutoff

Before text reaches the helper, the application sanitizes it to one plain bounded line and masks exact fact/subject entity hints plus lexical domain/IP/URL/date/number-like tokens as alphanumeric placeholders such as `X1` and `X2`. Exact fact hints cover application, rule, device, domain, and other typed values supplied to the card; repeated entities reuse one placeholder. The helper therefore does not receive the original domains, addresses, ports, numbers, dates, app names, or rule names represented in those facts. Prompt-forbidden braces, angle brackets, control characters, and markup/JSON-shaped characters never reach inference. If the bounded input cap would clip meaningful text, that finding uses card text instead of risking a partially masked entity at the truncation boundary.

Every newly generated or cached masked output is validated before display. The validator requires identical placeholder counts, rejects unknown/malformed placeholders, novel digit/domain/IP/date-like entities, changed negation counts, output outside 0.5–1.5 times the input word length, repeated sentences, non-printable/non-ASCII characters, first-person/chat/question artifacts, output whose copied words are less than 40% of its own words, links/markup/Slint-shaped text, and excessive restored length. Validation is a shape/consistency guard, not proof that the meaning is correct. A rejected rewrite is logged only as a local count, never with input or output text; the panel does not mention the failure and shows card text.

Only validated masked output is stored in `assistant_cache`. The AI-45 cache key is the SHA-256 of masked input plus prompt version and model package/revision/quantization version. Because entities are not part of that key, cached text remains masked and placeholders are restored using the current finding's replacement map immediately before display. This prevents one finding's name or address from being reused in another finding with the same masked shape. Cache rows remain local, use the existing 90-day/10 MiB assistant retention boundary, and are validated again when read.

The rolling quality window stores only twenty boolean validation outcomes. Seven failures in twenty is strictly over 30% and switches the model preference off, stops the helper, and shows exactly `Model disabled because output quality was low. Re-enable to try again.` in Settings → Assistant. Re-enabling clears the note and starts a fresh window. Helper crashes/timeouts remain governed by the separate AI55 ten-minute backoff and three-consecutive-failure preference cutoff. Helper `input_rejected` results, including excessive `<unk>` input or over-limit input, skip only that finding and are neither validation-quality failures nor helper-process failures.

### Implemented helper process boundary

`crates/snm-ai-helper` builds the `spacenetmon-ai` executable as a default workspace member. Normal Windows, macOS, Linux, and FreeBSD release packaging stages it beside `spacenetmon`. The `assistant-engine` Cargo feature is default-on in the helper crate and application: disabling it in `snm-ai-helper` omits the helper binary through Cargo `required-features`, and disabling it in `snm-app` omits the application client integration for a developer build. The small app-linked `snm-ai` library contains only protocol/client types, structural model preflight, and user-facing isolation explanations. Process runtime, network-isolation enforcement, candle inference, tokenizer use, and prompt/decoding logic are outside that app-linked library. This split is deliberate because Cargo workspace feature unification could otherwise expose the GUI to inference dependencies even when they were nominally optional.

The stdin/stdout protocol is newline-delimited JSON with `hello`, `rewrite`, `result`, and `error` messages. Each encoded message is capped at 64 KiB, unknown object fields are ignored for forward compatibility, unknown message types receive protocol errors, and malformed or oversized input is discarded without large allocation. The application checks protocol version plus a source/target build identifier before using the helper and refuses mismatches. This is a coordinated-build guard, not a signature or authenticity proof.

The application-side client is process-wide and lazy: it creates no child at startup or when the Settings page opens. When the background masked rewrite path first has a cache miss, it starts at most one helper for the app instance, and only after the local model package passes exact compiled-contract verification; a missing, incomplete, or hash/manifest-corrupt package is reported without spawning the child. The helper parses and loads the model only while handling that first request, applies the configured thread count (default one, at most logical CPUs minus one) to candle/rayon before workers start, exits after the configured idle timeout (default 60 seconds), terminates when the parent's stdin pipe closes, and lowers its scheduling priority below the GUI. New rewrite requests are refused while the application window is hidden/minimized; a request already underway is allowed to finish. Helper timeouts/crashes are contained to the client error path, kill the child process where necessary, apply the required ten-minute timeout backoff, and the production wrapper switches the model preference off after three consecutive failures. The first request has a 20-second model-load budget plus the normal 15-second rewrite budget because no separate load-completion message exists in this four-message protocol.

Missing and corrupt package files return explicit protocol errors. Before a helper is spawned, the application-side preflight verifies the exact size and SHA-256 of every published package file against hashes compiled into the application, verifies that `manifest.json` matches the same model revision/package/prompt/quantization contract, rejects symlink escapes and unexpected file sets, and checks GGUF magic. A package failing this verification is treated as unavailable/missing and the user is told in Settings. Inside the helper, config shape, tokenizer data, and quantized tensors are parsed as real model content; invalid content returns `model_corrupt` rather than being treated as usable. The helper implementation opens only the three direct runtime files (`model.gguf`, `tokenizer.json`, `config.json`) read-only and performs no filesystem writes; stdout is the protocol pipe and stderr is diagnostic output. This is an implementation contract, not a cross-platform filesystem sandbox claim.

### Implemented inference and decoding boundary

The helper uses candle `quantized_t5` on CPU only. There is no alternate runtime, GPU path, cloud inference, model download code, or network client. The direct inference dependencies are pinned to candle-core/candle-nn/candle-transformers 0.11.1 (MIT or Apache-2.0) and tokenizers 0.23.2 (Apache-2.0). The tokenizer is the upstream fast tokenizer JSON format; no SentencePiece native/C++ runtime is used, and the audited helper dependency tree contains no hf-hub network client or cc/cmake/bindgen/cxx/onig native tokenizer build dependency.

The fixed prompt module is versioned `plain-v1` and renders `Rewrite in simple English: ` plus one trimmed plain-text block. Empty text, control characters, and markup/JSON-shaped characters are rejected as `input_rejected`. The rendered prompt is capped at 300 input tokens; generation is hard-capped at 96 new tokens. Decoding is greedy argmax with no sampling, beam search, temperature, top-k/top-p, random seed, or other nondeterministic choice, plus a bounded immediate phrase-repetition guard. If more than 2% of the tokenized masked input is the tokenizer `<unk>` token, the helper skips generation and returns `input_rejected`; the application keeps deterministic card text for that finding without poisoning the rest of the review batch. Input rejection is caller-input-specific and does not count toward the client's automatic helper-failure streak.

The helper expects the pinned FLAN-T5-small shape: 32,128-token vocabulary, 8 encoder/decoder layers, model width 512, feed-forward width 1,024, gated-gelu feed-forward, and untied embeddings. This is deliberately narrower than a generic T5 loader because the product package is pinned. Model artifacts are not shipped in ordinary application installers or the source repository; they are an explicit optional runtime download. Real-model evaluation remains a later explicit row.

### Exact network-isolation boundary

The helper applies network isolation before sending its handshake or reading model bytes, and fails closed if an implemented hard filter cannot be installed:

- **Linux x86_64/aarch64:** a seccomp-bpf filter returns `EPERM` for socket creation and socket-related syscalls. It also blocks `io_uring_setup`/`enter`/`register` so io_uring cannot bypass those socket syscall rules, plus `pidfd_getfd`, `ptrace`, and cross-process memory access so those mechanisms cannot supply a pre-existing socket or another execution context. This is hard process-local enforcement for syscalls made after the filter is installed, with two precise caveats: it is not a filesystem sandbox, and syscall filtering cannot prove properties of any descriptor that was already inherited through process execution. The no-network implementation/dependency boundary therefore remains part of the protection story rather than treating seccomp as a complete mandatory-access-control proof.
- **Linux on other architectures:** no hard filter is currently implemented; the dependency/source audit described below is the safeguard.
- **macOS:** the legacy named Seatbelt profile `nonet` is applied through `sandbox_init` before model loading. The implementation is compile-integrated but has not been runtime-validated on macOS in this Linux development/verification environment; if the call fails, the helper exits instead of running unfiltered.
- **Windows, FreeBSD, and other platforms:** no process-local socket sandbox launcher is implemented in this build. The audited no-network dependency boundary is the safeguard. We must not claim sandboxing on those platforms merely because the helper binary exists.

`tools/check-ai-no-network.sh` is the enforced dependency audit. It separately audits the small app-linked `snm-ai` protocol tree and the complete `snm-ai-helper` tree with `cargo tree --target all`, comparing both with explicit reviewed-package allowlists, so even an innocent new helper dependency fails until a developer reviews whether it belongs inside the no-network process. It also scans helper source/tests for direct network APIs and rejects `windows-sys` networking features. The check is wired into CI and external verification. This audit supplements hard isolation where available; it is the only network safeguard where no hard filter exists.


### How the model is built and verified

The model is not embedded in application installers or the source repository, but a reproducible pinned package now exists as GitHub release assets under tag `model-flan-t5-small-q6k-v1`. The application-compiled root `models.json` contains the exact release URL, size, and SHA-256 for `model.gguf`, `tokenizer.json`, `config.json`, `MODEL-NOTICE.txt`, and `manifest.json`; there is no mirror or alternate host. Runtime startup verification uses those compiled hashes plus the installed manifest. Masking, validation, masked-cache integration, and the production rewrite caller now exist, but there is still no evaluation-set pass/fail result or meaning-quality guarantee. The deterministic playbook path remains the authoritative finding path and fallback.

The package pins google/flan-t5-small revision `0fc9ddf78a1e988dac52e2dac162b0ede4fd74ab` (upstream license Apache-2.0). The pinned `tokenizer.json` is the upstream artifact from that same revision and is treated under the same Apache-2.0 model-card terms; the runtime tokenizer implementation is the separate Rust `tokenizers` crate. Quantization uses candle 0.11.1 tensor-tools. Source artifact measurements are: `model.safetensors` 307,867,048 bytes (SHA-256 `495fa51e204676f1a857a9fc13c4c89f3f5ba9f480b898cebca02add25e6d749`), `tokenizer.json` 2,424,064 bytes (SHA-256 `fe2ebbbbde2985be723e0ce18217853e4020c5e9d35bd07be2c27ab9d3ead57a`), and `config.json` 1,401 bytes (SHA-256 `439aa0fecf5a5546a1def68b1fc45e538e2c94528ce805378daf091e2bf6e4de`). Reproducible quantization outputs are Q6_K at 78,221,472 bytes (SHA-256 `736c9092ee98fc5c8e14c3b5c0fefe63dd3e319e638ec23a2bcd659a285c83e7`) and Q8_0 at 81,851,552 bytes (SHA-256 `103a1599f67e3a8669aa330ce3ff616c52b14fb760ba1b680972e661b515b317`). Q6_K is the smaller artifact and is the downloadable `v1` package; Q8_0 remains hash-recorded for the later bounded evaluation correction path. The local tensor-tools copy sorts tensor/metadata names because upstream hash-map ordering made otherwise identical GGUF bytes process-dependent; the canonical artifacts have the same quantized tensor payloads as the AI11 probe artifacts. `models/SOURCES.md` is the authoritative reproducibility and license-review record.

On the Linux probe host, Q6_K loaded in about 99 ms, generated 23 tokens for a short 30-token input in about 84 ms, and peaked at about 199 MiB RSS. A deliberately oversized 638-token input did not crash: it hit the 96-token output cap after about 1.65 s and peaked at about 242 MiB RSS, but output degenerated into repetition. That evidence is why the implemented prompt/input path caps input at 300 tokens and includes a repetition guard; it is not quality evidence. Unknown-token count was zero in the probe inputs. These are one-host initial numbers only, not the AI14 evaluation gates.

### How to rebuild the model package

Run `tools/quantize-model.sh` to reproduce the package. The maintainer-only script downloads the three pinned upstream source files only when absent or invalid, verifies exact size+SHA-256 before use, reruns pinned candle tensor-tools quantization when either output is absent or invalid, fails if Q6_K/Q8_0 do not match the recorded digests, writes hash files, refreshes the Q6_K package contents, and regenerates `manifest.json` plus root `models.json`. `tools/quantize-model.sh --validate-only` performs the metadata/layout check without network access or quantization. CI and ordinary builds must not download the model. Large artifacts under `models/build/` and `models/package/` are local reproducibility outputs and are intentionally gitignored.

At runtime the application installs the verified package below `<data dir>/models/flan-t5-small-v1/`. **Download model** uses the existing `ureq` stack, writes `<name>.part` files in a hidden staging directory, verifies each SHA-256 before rename, supports HTTP range resume or clean restart, reports progress, and can be cancelled. Only after every file verifies is the staging directory atomically moved into place; a corrupt prior package is moved aside and rollback is attempted if installation fails. **Remove model** deletes only the owned package/staging/backup directories, switches the model preference off, stops the helper, and preserves deterministic review.

The remaining model rows must separately cover evaluation pass/fail, memory/latency measurements, final documentation/notice updates, and owner review of meaning quality. Card consequences/steps and adjustment actions remain deterministic regardless of the optional rewrite result.
