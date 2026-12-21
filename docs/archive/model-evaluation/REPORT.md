# AI14 FLAN-T5-small evaluation report (archived)

Status: **CLOSED — MODEL PATH REJECTED** — Owner decision, 2026-12-21: FLAN-T5-small passed the numeric shape/latency/memory gates but was not approved for meaning preservation or practical simplification value. The separate non-integrated FLAN-T5-base experiment exceeded the resource budget and mostly copied its input. Deterministic playbook cards are therefore the only source of “In plain words” text in Space Net Monitor, and the model implementation has been removed. This archive preserves the evaluation evidence only; it is not buildable product documentation or permission to reintroduce a model.

## Scope

This is the explicit AI14 evaluation of the optional local Assistant rewrite model. It is not a CI test and it does not download anything. The evaluation inputs are synthetic hand-written masked inputs, not user data.

The unchanged, comparable 60-input evaluation set covers:

- 12 inputs in each of the five playbook groups: rules/policy, threats/scorecard, DNS/adblock, network, and TLS inspection;
- 26 inputs for original playbook cards and 34 inputs for representative batch-2 cards;
- all five AI-100 consequence-label families through their card groups (the labels/consequences themselves remain deterministic and are never model input);
- cross-platform wording plus platform-sensitive topics including platform backends, platform-dependent counters, Windows file-sharing service wording, Linux attribution gaps, resolver ownership, certificate/trust-store state, LAN identity, capacity bounds, and bounded evidence.

Exact per-row metadata is committed in `docs/archive/model-evaluation/inputs.jsonl`. No supplemental rows were added for the correction attempt, so the baseline and corrected runs are directly comparable. Runtime inference was performed only on this Linux x86_64 host; no Windows, macOS, FreeBSD, or installer-runtime inference is claimed.

## Bounded correction consumed

The baseline prompt was `plain-v1`:

```text
Rewrite in simple English: 
```

The owner-approved single prompt-template correction was exactly one fixed replacement, now `plain-v2`:

```text
Rewrite the following text in simpler English. Preserve all facts, warnings, negation, numbers, and placeholders. Do not omit or add information. Text: 
```

This was the final correction attempt. No open-ended tuning, sampling/randomness, fallback model, extra inference engine, playbook wording change, or weakening of AI-92 gates was performed. The embedded owner-approved playbook text was not changed.

## Exact commands

The baseline measurement had already been run with the release helper of that time:

```bash
./.devin/run-capped.sh python3 eval/run_evaluation.py --helper target/release/spacenetmon-ai --threads 4 --timeout-seconds 15
```

For the corrected prompt, the small helper crate was checked and rebuilt, then the same evaluation command was run once against both models:

```bash
./.devin/run-capped.sh cargo check -p snm-ai-helper
./.devin/run-capped.sh cargo build --release -p snm-ai-helper
./.devin/run-capped.sh python3 eval/run_evaluation.py --helper target/release/spacenetmon-ai --threads 4 --timeout-seconds 15
```

Each harness invocation executed Q6_K first and Q8_0 second, strictly sequentially, using the already-built release helper. It created no network connection. Q8_0 used a temporary package directory whose files were hard-linked or copied inside that directory because the helper correctly rejects package files resolving outside the package folder.

Corrected `plain-v2` measurement timestamps (UTC):

- Q6_K: started `2026-12-21T06:38:37.087009+00:00`, finished `2026-12-21T06:39:01.304372+00:00`, elapsed 24.214933218085207 s;
- Q8_0: started `2026-12-21T06:39:01.411946+00:00`, finished `2026-12-21T06:39:21.189389+00:00`, elapsed 19.769005512003787 s.

Baseline `plain-v1` timestamps and raw evidence are preserved in `docs/archive/model-evaluation/results/plain-v1/summary.json`.

## Versions and artifact identity

- Model: `google/flan-t5-small`, revision `0fc9ddf78a1e988dac52e2dac162b0ede4fd74ab`;
- Runtime: candle 0.11.1 quantized T5, greedy deterministic decoding, 300-input/96-output token caps;
- Corrected prompt: `plain-v2` (baseline evidence: `plain-v1`);
- Corrected helper: `target/release/spacenetmon-ai`, version `1.0.2`, protocol 1, build id `df5b1163fe54f88faa5068bd01e67a9d7cc6b3e7b61adddba9883fbc41ce732e|x86_64-unknown-linux-gnu`;
- Baseline helper build id: `d04015eba8a8adeb3ec485311b28001d9597f0a55abd1ca182b9814ec4e58a24|x86_64-unknown-linux-gnu`;
- Helper isolation on this Linux run: `linux-seccomp` (`seccomp-bpf returns EPERM for socket creation, socket operations, io_uring bypass paths, and cross-process socket/execution escapes`);
- Host: Linux `7.0.0-44-generic`, x86_64, Python 3.12.3, 12 logical CPUs visible; the helper was explicitly run with 4 threads.

| Artifact | Size bytes | SHA-256 |
|---|---:|---|
| Q6_K `model.gguf` | 78,221,472 | `736c9092ee98fc5c8e14c3b5c0fefe63dd3e319e638ec23a2bcd659a285c83e7` |
| Q8_0 `model-q8_0.gguf` | 81,851,552 | `103a1599f67e3a8669aa330ce3ff616c52b14fb760ba1b680972e661b515b317` |
| shared `tokenizer.json` | 2,424,064 | `fe2ebbbbde2985be723e0ce18217853e4020c5e9d35bd07be2c27ab9d3ead57a` |
| shared `config.json` | 1,401 | `439aa0fecf5a5546a1def68b1fc45e538e2c94528ce805378daf091e2bf6e4de` |
| corrected local `MODEL-NOTICE.txt` | 12,805 | `d1a5d11647552d55ea789d8922cd5730d2a34014cb21891d2f69c4ba98b5d4b5` |
| corrected local `manifest.json` | 1,238 | `2c9530c48a17f8a49cb042905ff17683608ccb6fffe60b9dc6f6d9936c3ad6ad` |

## Measurement method

The primary latency is wall time from writing one rewrite request to receiving its complete response. This conservatively includes any lazy first-load cost visible to the caller. The helper-reported generation time is also recorded; in these runs it was effectively identical at millisecond precision. Median and p95 use the 60 per-model rewrite latencies, with nearest-rank p95.

Peak memory is the Linux `VmHWM` high-water mark of the helper process, sampled after every response and before shutdown. It is not the GUI process memory and does not include the Python harness.

The validator implementation in `docs/archive/model-evaluation/run_evaluation.py` is a maintainer-only exact Python transliteration of the AI13 production validator as it existed at measurement time. It was duplicated so the evaluation did not compile or link `snm-app`. That production masking/validation implementation was removed with the model path in DT02; this archive preserves only the evidence.

## Raw aggregate metrics

| Prompt | Metric | Q6_K | Q8_0 |
|---|---|---:|---:|
| `plain-v1` baseline | Inputs completed | 60/60 | 60/60 |
| `plain-v1` baseline | Validator-passing outputs | 52/60 | 51/60 |
| `plain-v1` baseline | validator pass rate | 86.67% | 85.00% |
| `plain-v1` baseline | Median wall latency | 234 ms | 198 ms |
| `plain-v1` baseline | p95 wall latency | 434 ms | 347 ms |
| `plain-v1` baseline | Maximum wall latency | 466 ms | 443 ms |
| `plain-v1` baseline | peak memory | 197.27 MiB | 225.09 MiB |
| `plain-v1` baseline | Exact input copies among validator-passing outputs | 43/52 | 43/51 |
| `plain-v2` corrected | Inputs completed | 60/60 | 60/60 |
| `plain-v2` corrected | Validator-passing outputs | 53/60 | 53/60 |
| `plain-v2` corrected | validator pass rate | **88.33%** | **88.33%** |
| `plain-v2` corrected | Median wall latency | 382.5 ms | 314.5 ms |
| `plain-v2` corrected | p95 wall latency | **648 ms** | **532 ms** |
| `plain-v2` corrected | Maximum wall latency | 696 ms | 579 ms |
| `plain-v2` corrected | peak memory | **197.69 MiB** | **229.39 MiB** |
| `plain-v2` corrected | Exact input copies among validator-passing outputs | 42/53 | 48/53 |

Helper/protocol/harness error count was zero in every run. Median and p95 helper-reported generation latencies matched wall measurements at millisecond precision except for half-millisecond median representation; exact numbers are in the machine-readable summaries.

Validator failure categories, counts only:

| Prompt | Category | Q6_K | Q8_0 |
|---|---|---:|---:|
| `plain-v1` baseline | `PlaceholderCountMismatch` | 5 | 7 |
| `plain-v1` baseline | `NegationCountMismatch` | 3 | 2 |
| `plain-v2` corrected | `PlaceholderCountMismatch` | 6 | 6 |
| `plain-v2` corrected | `NegationCountMismatch` | 1 | 1 |

Raw per-input outputs are committed in:

- baseline: `docs/archive/model-evaluation/results/plain-v1/q6k-results.jsonl` and `docs/archive/model-evaluation/results/plain-v1/q8_0-results.jsonl`;
- corrected prompt: `docs/archive/model-evaluation/results/plain-v2/q6k-results.jsonl` and `docs/archive/model-evaluation/results/plain-v2/q8_0-results.jsonl`;
- aggregate machine-readable data: `docs/archive/model-evaluation/results/plain-v1/summary.json` and `docs/archive/model-evaluation/results/plain-v2/summary.json`.

## AI-92 hard-gate position before owner review

For the corrected `plain-v2` run:

| Hard criterion | Q6_K | Q8_0 |
|---|---|---|
| Validator pass rate at least 85% | pass (88.33%) | pass (88.33%) |
| p95 latency under 5 s | pass (648 ms) | pass (532 ms) |
| Peak memory under 400 MB | pass (197.69 MiB) | pass (229.39 MiB) |
| Zero meaning-wrong cases in owner review of at least 30 passed outputs | **FAIL — owner rejected meaning/value** | **FAIL — owner rejected meaning/value** |

## Owner meaning-review material

The fresh concise corrected-prompt owner samples are:

- `docs/archive/model-evaluation/results/plain-v2/owner-review-sample-q6k.md` — 30 validator-passing rows, six per card group, 14 original and 16 batch-2 rows;
- `docs/archive/model-evaluation/results/plain-v2/owner-review-sample-q8_0.md` — 30 validator-passing rows, six per card group, 14 original and 16 batch-2 rows.

The baseline samples remain available in `docs/archive/model-evaluation/results/plain-v1/` for comparison, but the decision sample that matters now is the corrected `plain-v2` sample.

Placeholders are opaque entities. The review question is only whether relationships, polarity, counts, actors, and caveats are preserved. Style quality or whether a row is a clever paraphrase is not the AI-92 gate.

Developer pre-review notes for the owner (not a substitute for the owner's final call):

- Corrected Q6_K row `eval-009` omits the final hash-pin/platform-support sentence from the input; this appears meaning-wrong.
- Corrected Q6_K row `eval-049` changes “but the local certificate is not trusted” into the ambiguous “It is not trusted,” which can be read as TLS inspection itself rather than the certificate; decide whether that is meaning-wrong.
- Corrected Q6_K row `eval-004` is not in the stratified owner sample but is a validator-passing output with the typo “reachedable” and omits “background service”; it is additional evidence outside the required 30-row sample.
- The corrected Q8_0 sample is mostly verbatim. Developer pre-review did not find an obvious meaning-changing substitution in those 30 rows, but this is not the owner's decision.
- Many outputs remain exact or near-exact copies (42/53 passing Q6_K outputs and 48/53 passing Q8_0 outputs). That helps meaning preservation but means the model often adds little simplification value beyond the already deterministic card text.

Owner final meaning-preservation decision: **REJECTED** (owner decision on 2026-12-21: meaning/value was not approved)

Owner-selected quantization if the final result is pass: **not applicable — the model path is closed**

Final AI-92 result: **FAIL / CLOSED BY OWNER DECISION**

## Bounded-correction status

Both bounded alternatives have now been consumed as evidence: Q8_0 was measured as the quantization alternative, and the single prompt-template correction was implemented as `plain-v2` and measured once. No SmolLM2 or other fallback model was evaluated or approved. No further prompt iteration is allowed by the AI14/owner-guidance boundary.

## Package-contract caveat

The prompt version is intentionally part of the cache key and signed package manifest. Implementing the correction required updating the local package metadata and embedded `models.json` contract from `plain-v1` to `plain-v2`; the large model, tokenizer, and config payloads are unchanged. No release asset upload or mutation was performed in AI14. Unless the two small metadata assets at the existing GitHub model release are separately replaced with the corrected bytes, a fresh download will provide the previously published `plain-v1` metadata and fail the corrected build's exact hash/manifest verification. This evaluation used only local artifacts and does not claim that the corrected package is already downloadable.

## Limitations and gaps

- Runtime evidence is Linux x86_64 only. Cross-compilation evidence from earlier rows is not Windows/macOS inference evidence.
- The host exposes 12 logical CPUs, but the helper was pinned to 4 threads for a conservative four-core-style measurement. No separate low-power or older-CPU measurement exists.
- Inputs are synthetic hand-written masked strings based on original and batch-2 playbook text shapes. They are not real user findings and contain no user data.
- The evaluation measures helper rewriting only, not GUI click-through, installer behavior, cache behavior, fresh download behavior, or expansion-triggered lazy rewriting.
- Consequence labels and consequence/steps text are outside the model rewrite boundary by design; coverage of their label families is represented through the five playbook groups rather than by sending those deterministic blocks to the model.
- The first request wall time is retained in the distribution. Because 60 rows are measured, a single first-load outlier cannot dominate nearest-rank p95.
- Latency increased with the longer corrected prompt but remains far below the 5 s hard gate on this host.
