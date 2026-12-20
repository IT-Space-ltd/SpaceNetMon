# Space Net Monitor Assistant

The Assistant is a local review feature. In the current build its user-visible behavior is deterministic: it does not download a model and does not use a cloud service. A candle-based inference runtime now exists inside the optional helper process, but there is still no packaged model, privacy-enforcing masking/validation path, or production rewrite caller, so model rewriting is not a working user feature.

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

In this build there is no model package, masking/validation rewrite path, production rewrite caller, or model download. Release packages do include a same-build `spacenetmon-ai` helper executable with a local candle runtime, but it remains stopped in normal use; opening Settings does not start it. The paragraph shown as **In plain words** is embedded playbook card text and therefore carries no “AI-generated summary” label. Settings → Assistant contains honest disabled Download/Remove placeholders plus thread/idle preferences that configure the helper lifecycle for the future masked rewrite path; those controls do not start a helper, download, or network request.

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

The owner requirements describe a later optional local model that would rewrite only the short plain-words paragraph. The process boundary and a candle quantized-T5 inference engine are now present, but model packaging/download/removal, masking, validation, cache integration, evaluation, and a production rewrite caller are still absent. Do not treat Settings placeholders, the helper executable, or this section as model support. Deterministic findings, cards, dismissal, feedback, coverage, and editor navigation remain fully available without a model.

### Implemented helper process boundary

`crates/snm-ai-helper` builds the `spacenetmon-ai` executable as a default workspace member. Normal Windows, macOS, Linux, and FreeBSD release packaging stages it beside `spacenetmon`. The `assistant-engine` Cargo feature is default-on in the helper crate and application: disabling it in `snm-ai-helper` omits the helper binary through Cargo `required-features`, and disabling it in `snm-app` omits the application client integration for a developer build. The small app-linked `snm-ai` library contains only protocol/client types, structural model preflight, and user-facing isolation explanations. Process runtime, network-isolation enforcement, candle inference, tokenizer use, and prompt/decoding logic are outside that app-linked library. This split is deliberate because Cargo workspace feature unification could otherwise expose the GUI to inference dependencies even when they were nominally optional.

The stdin/stdout protocol is newline-delimited JSON with `hello`, `rewrite`, `result`, and `error` messages. Each encoded message is capped at 64 KiB, unknown object fields are ignored for forward compatibility, unknown message types receive protocol errors, and malformed or oversized input is discarded without large allocation. The application checks protocol version plus a source/target build identifier before using the helper and refuses mismatches. This is a coordinated-build guard, not a signature or authenticity proof.

The application-side client is process-wide and lazy: it creates no child at startup or when the Settings page opens. When the future masked rewrite path first requests work, it will start at most one helper for the app instance, and only after the local model package passes structural inspection; a missing or corrupt package is reported without spawning the child. The helper parses and loads the model only while handling that first request, applies the configured thread count (default one, at most logical CPUs minus one) to candle/rayon before workers start, exits after the configured idle timeout (default 60 seconds), terminates when the parent's stdin pipe closes, and lowers its scheduling priority below the GUI. New rewrite requests are refused while the application window is hidden/minimized; a request already underway is allowed to finish. Helper timeouts/crashes are contained to the client error path, kill the child process where necessary, apply the required ten-minute timeout backoff, and the reserved wrapper switches the model preference off after three consecutive failures. The first request has a 20-second model-load budget plus the normal 15-second rewrite budget because no separate load-completion message exists in this four-message protocol. Because masking, validation, packaging, download, and cache integration do not exist yet, there is intentionally no production rewrite caller in this build.

Missing and structurally corrupt package files return explicit protocol errors. Structural preflight requires direct, non-escaping, nonempty `model.gguf`, `tokenizer.json`, and `config.json` files and checks GGUF magic before a helper is spawned. Inside the helper, config shape, tokenizer data, and quantized tensors are parsed as real model content; invalid content returns `model_corrupt` rather than being treated as usable. The helper implementation opens only those three direct model-package files read-only and performs no filesystem writes; stdout is the protocol pipe and stderr is diagnostic output. This is an implementation contract, not a cross-platform filesystem sandbox claim.

### Implemented inference and decoding boundary

The helper uses candle `quantized_t5` on CPU only. There is no alternate runtime, GPU path, cloud inference, model download code, or network client. The direct inference dependencies are pinned to candle-core/candle-nn/candle-transformers 0.11.1 (MIT or Apache-2.0) and tokenizers 0.23.2 (Apache-2.0). The tokenizer is the upstream fast tokenizer JSON format; no SentencePiece native/C++ runtime is used, and the audited helper dependency tree contains no hf-hub network client or cc/cmake/bindgen/cxx/onig native tokenizer build dependency.

The fixed prompt module is versioned `plain-v1` and renders `Rewrite in simple English: ` plus one trimmed plain-text block. Empty text, control characters, and markup/JSON-shaped characters are rejected as `input_rejected`. The rendered prompt is capped at 300 input tokens; generation is hard-capped at 96 new tokens. Decoding is greedy argmax with no sampling, beam search, temperature, top-k/top-p, random seed, or other nondeterministic choice, plus a bounded immediate phrase-repetition guard. If more than 2% of the tokenized masked input is the tokenizer `<unk>` token, the helper skips generation and returns `input_rejected`; the later application rewrite path must keep the deterministic card text in that case. Input rejection is caller-input-specific and does not count toward the client's automatic helper-failure streak.

The helper expects the pinned FLAN-T5-small shape: 32,128-token vocabulary, 8 encoder/decoder layers, model width 512, feed-forward width 1,024, gated-gelu feed-forward, and untied embeddings. This is deliberately narrower than a generic T5 loader because the product package is pinned. Real model artifacts are not shipped or downloaded in this row, and real-model evaluation remains a later explicit row.

### Exact network-isolation boundary

The helper applies network isolation before sending its handshake or reading model bytes, and fails closed if an implemented hard filter cannot be installed:

- **Linux x86_64/aarch64:** a seccomp-bpf filter returns `EPERM` for socket creation and socket-related syscalls. It also blocks `io_uring_setup`/`enter`/`register` so io_uring cannot bypass those socket syscall rules, plus `pidfd_getfd`, `ptrace`, and cross-process memory access so those mechanisms cannot supply a pre-existing socket or another execution context. This is hard process-local enforcement for syscalls made after the filter is installed, with two precise caveats: it is not a filesystem sandbox, and syscall filtering cannot prove properties of any descriptor that was already inherited through process execution. The no-network implementation/dependency boundary therefore remains part of the protection story rather than treating seccomp as a complete mandatory-access-control proof.
- **Linux on other architectures:** no hard filter is currently implemented; the dependency/source audit described below is the safeguard.
- **macOS:** the legacy named Seatbelt profile `nonet` is applied through `sandbox_init` before model loading. The implementation is compile-integrated but has not been runtime-validated on macOS in this Linux development/verification environment; if the call fails, the helper exits instead of running unfiltered.
- **Windows, FreeBSD, and other platforms:** no process-local socket sandbox launcher is implemented in this build. The audited no-network dependency boundary is the safeguard. We must not claim sandboxing on those platforms merely because the helper binary exists.

`tools/check-ai-no-network.sh` is the enforced dependency audit. It separately audits the small app-linked `snm-ai` protocol tree and the complete `snm-ai-helper` tree with `cargo tree --target all`, comparing both with explicit reviewed-package allowlists, so even an innocent new helper dependency fails until a developer reviews whether it belongs inside the no-network process. It also scans helper source/tests for direct network APIs and rejects `windows-sys` networking features. The check is wired into CI and external verification. This audit supplements hard isolation where available; it is the only network safeguard where no hard filter exists.


### How the model is built and verified

The model itself is not packaged, shipped, downloaded, or product-verified in this build. There is no evaluation set, pass/fail result, package hash manifest, runtime model verification artifact, masking/validation path, cache, or production rewrite caller. Any statement that user-visible rewritten text currently works would be false. The deterministic playbook path is therefore the only implemented finding path.

Before integration, the risky candle/tokenizer path was probed outside the application with google/flan-t5-small revision `0fc9ddf78a1e988dac52e2dac162b0ede4fd74ab` (upstream license Apache-2.0). The pinned `tokenizer.json` is the upstream artifact from that same revision and is treated under the same Apache-2.0 model-card terms; the runtime tokenizer implementation is the separate Rust `tokenizers` crate. The probe used candle 0.11.1 quantized T5 and tokenizers 0.23.2. It confirmed that candle loads the FLAN-T5 gated-gelu/untied model from GGUF. Source artifact measurements were: `model.safetensors` 307,867,048 bytes (SHA-256 `495fa51e204676f1a857a9fc13c4c89f3f5ba9f480b898cebca02add25e6d749`), `tokenizer.json` 2,424,064 bytes (SHA-256 `fe2ebbbbde2985be723e0ce18217853e4020c5e9d35bd07be2c27ab9d3ead57a`), and `config.json` 1,401 bytes (SHA-256 `439aa0fecf5a5546a1def68b1fc45e538e2c94528ce805378daf091e2bf6e4de`). Candle tensor-tools quantization produced Q6_K at 78,221,472 bytes (SHA-256 `7ec547cb611d7012fda8371f258da95717ee2af96bb9dbda694064d4bcf8dcb6`) and Q8_0 at 81,851,552 bytes (SHA-256 `28db9fc60e79d845fae427a41784e5e0fd4844315ab9b304c92f40e1f68c0fff`). These probe artifacts are not a shipped package contract; AI12 must reproduce and publish them properly.

On the Linux probe host, Q6_K loaded in about 99 ms, generated 23 tokens for a short 30-token input in about 84 ms, and peaked at about 199 MiB RSS. A deliberately oversized 638-token input did not crash: it hit the 96-token output cap after about 1.65 s and peaked at about 242 MiB RSS, but output degenerated into repetition. That evidence is why the implemented prompt/input path caps input at 300 tokens and includes a repetition guard; it is not quality evidence. Unknown-token count was zero in the probe inputs. These are one-host initial numbers only, not the AI14 evaluation gates.

### How to rebuild the model package

There is currently no reproducible model package to rebuild or install. Although the AI11 probe established pinned inputs and quantization feasibility, no committed quantization script, hash manifest, download URL, release asset, package contents, removal procedure, or rebuild command exists yet. Settings → Assistant intentionally leaves Download and Remove disabled. The helper's expected folder location exists only as a path contract for later packaging rows; the application does not create or populate it.

The remaining model packaging/evaluation rows must separately cover the exact model revision/license, tokenizer and dependency tree, quantization/reproduction, validation, failure fallback, memory/latency measurements, installer size, package removal, and the fact that card consequences/steps and adjustment actions remain deterministic. Those artifacts must be verified before the feature can be described as working.
