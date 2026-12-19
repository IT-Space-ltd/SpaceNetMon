# Third-party notices

Space Net Monitor is built from Rust crates whose exact versions are recorded in `Cargo.lock`; license policy is enforced through `deny.toml` and cargo metadata. Bundled data assets with component-specific attribution have their own notice files:

- `crates/snm-app/assets/icons/NOTICES.md` — offline permissive icon pack;
- `crates/snm-app/assets/oui/NOTICES.md` — IEEE OUI registry pack;
- `crates/snm-app/assets/adblock-lists/NOTICES.md` — redistributable adblock/threat-feed starter snapshots;
- catalog license texts shipped beside `catalog.sqlite` and `catalog-ccbysa.sqlite`.

## Assistant

The deterministic Assistant introduced in the 2.0 development branch currently adds no third-party model, tokenizer, inference runtime, or other assistant-specific third-party dependency. Its embedded playbook cards are project data distributed with this repository.

FLAN-T5-small is **not** included in the current build and no model download is implemented. If the optional model path is approved and implemented later, the exact model revision, license, tokenizer, inference dependencies, quantization inputs, and redistribution notices must be added here and to the relevant packaged artifact notices before that model support ships.
