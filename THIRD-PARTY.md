# Third-party notices

Space Net Monitor is built from Rust crates whose exact versions are recorded in `Cargo.lock`; license policy is enforced through `deny.toml` and cargo metadata. Bundled data assets with component-specific attribution have their own notice files:

- `crates/snm-app/assets/icons/NOTICES.md` — offline permissive icon pack;
- `crates/snm-app/assets/oui/NOTICES.md` — IEEE OUI registry pack;
- `crates/snm-app/assets/adblock-lists/NOTICES.md` — redistributable adblock/threat-feed starter snapshots;
- catalog license texts shipped beside `catalog.sqlite` and `catalog-ccbysa.sqlite`.

## Assistant

The deterministic Assistant playbook cards are project data distributed with this repository. The optional `spacenetmon-ai` helper now contains inference dependencies even though no model artifact or rewrite path ships yet:

- candle-core, candle-nn, and candle-transformers 0.11.1 — MIT OR Apache-2.0;
- tokenizers 0.23.2 — Apache-2.0.

Their transitive dependency versions/licenses are recorded in `Cargo.lock`/cargo metadata and remain subject to the normal cargo-deny license gate. No assistant-specific network client dependency is permitted in the helper tree.

FLAN-T5-small is **not** included in the current build and no model download is implemented. The AI11 feasibility probe used upstream revision `0fc9ddf78a1e988dac52e2dac162b0ede4fd74ab`, whose model card declares Apache-2.0; the probed `tokenizer.json` is the upstream artifact from that same revision and is treated under the same model-card terms, while the runtime tokenizer implementation is the separate Rust `tokenizers` crate listed above. Before any model package ships, the exact model revision, license text, copyright/notice requirements, tokenizer artifacts, quantization inputs/outputs, hashes, and redistribution notices must be added here and to the relevant packaged artifact notices.
