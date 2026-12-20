# Optional Assistant model source and quantization record

This directory records the exact reproducibility contract for the optional
local Assistant rewriting model. The large model artifacts are **not** committed
to the source repository and are not downloaded by CI or ordinary builds.

## Pinned upstream model

- Model: `google/flan-t5-small`
- Upstream: <https://huggingface.co/google/flan-t5-small>
- Pinned revision: `0fc9ddf78a1e988dac52e2dac162b0ede4fd74ab`
- Revision URL: <https://huggingface.co/google/flan-t5-small/tree/0fc9ddf78a1e988dac52e2dac162b0ede4fd74ab>
- Upstream licence review: the pinned model card declares `license: apache-2.0`. No separate `LICENSE` or `NOTICE` file exists in the pinned Hugging Face model repository. The package attribution uses `Copyright 2022 The T5X Authors.`, matching the copyright-holder form used by the upstream google-research T5X project and the 2022 FLAN-T5 publication. The generated package contains the complete Apache-2.0 text, this attribution, a quantization modification statement, and the upstream link in `MODEL-NOTICE.txt`.
- Runtime tokenizer implementation: Rust `tokenizers` 0.23.2 (Apache-2.0); `tokenizer.json` is the upstream artifact from the pinned model revision and is used under the same Apache-2.0 model-card terms. No SentencePiece native/C++ runtime is used.

## Pinned source artifacts

| File | Size in bytes | SHA-256 |
|---|---:|---|
| `model.safetensors` | 307,867,048 | `495fa51e204676f1a857a9fc13c4c89f3f5ba9f480b898cebca02add25e6d749` |
| `tokenizer.json` | 2,424,064 | `fe2ebbbbde2985be723e0ce18217853e4020c5e9d35bd07be2c27ab9d3ead57a` |
| `config.json` | 1,401 | `439aa0fecf5a5546a1def68b1fc45e538e2c94528ce805378daf091e2bf6e4de` |

## Quantization toolchain and outputs

- Script: `tools/quantize-model.sh`
- Quantizer: candle `tensor-tools`, copied into `tools/tensor-tools/` from huggingface/candle upstream revision `59f8e903ca80a32ea7f8514b39748fc979e69e82` because the separate crates.io `tensor-tools` package is not published for candle 0.11.1. The local copy carries a minimal deterministic ordering patch: upstream writes tensors/metadata in hash-map iteration order, which is process-seed dependent, while this package requires byte-reproducible GGUF output. Its MIT OR Apache-2.0 upstream licensing and redistribution notice are recorded in `tools/tensor-tools/NOTICE.md` with the Apache-2.0 text in `tools/tensor-tools/LICENSE-APACHE`.
- candle version: 0.11.1, pinned exactly in `tools/tensor-tools/Cargo.toml` and `tools/tensor-tools/Cargo.lock` (`candle-core` 0.11.1).
- Quantization mode: candle tensor-tools `llama` mode.
- Prompt version supported by the helper: `plain-v1`.
- Package version: `v1`.

| Artifact | Quantization | Size in bytes | SHA-256 |
|---|---|---:|---|
| `model-q6k.gguf` | Q6_K (`q6k`) | 78,221,472 | `736c9092ee98fc5c8e14c3b5c0fefe63dd3e319e638ec23a2bcd659a285c83e7` |
| `model-q8_0.gguf` | Q8_0 (`q8_0`) | 81,851,552 | `103a1599f67e3a8669aa330ce3ff616c52b14fb760ba1b680972e661b515b317` |

The first AI11 probe artifacts had the same quantized tensor payloads but process-dependent GGUF tensor ordering. They were canonicalized in-place for AI12 after the deterministic ordering patch; sizes did not change, while the reproducible digests are the table above.

The Q6_K artifact is selected for the initial `v1` downloadable package because
it is the smaller artifact. Q8_0 is still reproducibly generated and hash-
recorded for the later bounded evaluation correction path. Neither artifact is
shipped inside normal application installers.

## Distributable package

The package directory contains exactly:

- `model.gguf` — the Q6_K quantized weights;
- `tokenizer.json` — unmodified pinned upstream tokenizer data;
- `config.json` — unmodified pinned upstream model configuration;
- `MODEL-NOTICE.txt` — licence text, upstream copyright attribution, modification statement, and upstream link;
- `manifest.json` — package version, model revision, candle/prompt versions, and the names/sizes/SHA-256 digests of the four files above.

The application-compiled download contract is the root `models.json`. It adds
the GitHub release URLs, the SHA-256/size of `manifest.json` itself, and the
total download size. The only hosting location is the GitHub release tag
`model-flan-t5-small-q6k-v1` in `IT-Space-ltd/SpaceNetMon`; there is no mirror
or alternate host.

## Rebuild

Run:

```bash
tools/quantize-model.sh
```

The script downloads the three pinned source files only when absent or invalid,
verifies exact size+SHA-256 before use, reuses only exactly matching quantized
artifacts, otherwise builds the pinned tensor-tools utility and reruns
quantization, and fails if either output does not match the table above. It
writes `model-q6k.gguf.sha256` and `model-q8_0.gguf.sha256`, refreshes the
package files, and regenerates `manifest.json` plus root `models.json`. For a
metadata/layout check without network or quantization, run:

```bash
tools/quantize-model.sh --validate-only
```
