# Third-party notices

Space Net Monitor is built from Rust crates whose exact versions are recorded in `Cargo.lock`; license policy is enforced through `deny.toml` and cargo metadata. Bundled data assets with component-specific attribution have their own notice files:

- `crates/snm-app/assets/icons/NOTICES.md` — offline permissive icon pack;
- `crates/snm-app/assets/oui/NOTICES.md` — IEEE OUI registry pack;
- `crates/snm-app/assets/adblock-lists/NOTICES.md` — redistributable adblock/threat-feed starter snapshots;
- catalog license texts shipped beside `catalog.sqlite` and `catalog-ccbysa.sqlite`.

## Assistant

The deterministic Assistant playbook cards are project data distributed with this repository. The former optional FLAN-T5 model/helper implementation has been removed, so this build contains no assistant-specific inference, model artifact, model-download, or helper dependency. Historical evaluation evidence under `docs/archive/model-evaluation/` is documentation only and is not linked into or shipped as application functionality.
