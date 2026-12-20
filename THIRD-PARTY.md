# Third-party notices

Space Net Monitor is built from Rust crates whose exact versions are recorded in `Cargo.lock`; license policy is enforced through `deny.toml` and cargo metadata. Bundled data assets with component-specific attribution have their own notice files:

- `crates/snm-app/assets/icons/NOTICES.md` — offline permissive icon pack;
- `crates/snm-app/assets/oui/NOTICES.md` — IEEE OUI registry pack;
- `crates/snm-app/assets/adblock-lists/NOTICES.md` — redistributable adblock/threat-feed starter snapshots;
- catalog license texts shipped beside `catalog.sqlite` and `catalog-ccbysa.sqlite`.

## Assistant

The deterministic Assistant playbook cards are project data distributed with this repository. The optional `spacenetmon-ai` helper now contains inference dependencies; no model artifact is embedded in the application or installers, and no rewrite path ships yet:

- candle-core, candle-nn, and candle-transformers 0.11.1 — MIT OR Apache-2.0;
- tokenizers 0.23.2 — Apache-2.0.

Their transitive dependency versions/licenses are recorded in `Cargo.lock`/cargo metadata and remain subject to the normal cargo-deny license gate. No assistant-specific network client dependency is permitted in the helper tree.


The maintainer-only quantization utility in `tools/tensor-tools/` is copied from huggingface/candle `tensor-tools` revision `59f8e903ca80a32ea7f8514b39748fc979e69e82` (MIT OR Apache-2.0) with a minimal deterministic tensor/metadata-ordering patch. It is redistributed under the Apache-2.0 option with `tools/tensor-tools/LICENSE-APACHE` and `tools/tensor-tools/NOTICE.md`; it is build tooling only and is not linked into the application or helper.

FLAN-T5-small is **not** embedded in the application, installers, or source repository. The optional runtime-downloadable package is pinned to upstream revision `0fc9ddf78a1e988dac52e2dac162b0ede4fd74ab`, whose model card declares Apache-2.0; `tokenizer.json` and `config.json` are upstream artifacts from that same revision and are treated under the same model-card terms, while the runtime tokenizer implementation is the separate Rust `tokenizers` crate listed above. The packaged `model.gguf` is a modified/quantized copy of the upstream weights. The exact reproducibility inputs, artifact hashes, copyright attribution (`Copyright 2022 The T5X Authors.`), modification statement, upstream link, and license-review notes are in `models/SOURCES.md`; every downloaded package carries the full Apache-2.0 text and notice in `MODEL-NOTICE.txt`, and Settings → Assistant → About model exposes the same license/attribution information.
