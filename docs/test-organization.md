# Test organization

This document records the TORG01 pilot decision for the owner-requested test reorganization. The approved repository root directory is `tests/`; the singular `test/` spelling is not used.

## Goals and constraints

- Keep test code out of production source files so those files remain readable product code.
- Preserve Rust unit-test access to crate-private items without widening production visibility merely for tests.
- Keep test names, test counts, execution order assumptions, and behavior assertions mechanically identical while migrating.
- Keep the root `tests/features/` Gherkin behavior files and `tests/support/gherkin.rs` support code where COV06 already placed them.
- Do not restructure production modules merely to satisfy the test layout. Exceptions are documented rather than hidden.

## Directory layout

| Test kind | Location | Purpose |
| --- | --- | --- |
| Unit tests | `tests/unit/<crate>/<module-path>.rs` | External files compiled inside their original crate/module through a minimal `#[path]` declaration |
| Crate integration tests | `tests/crates/<crate>/<test-name>.rs` | Black-box integration tests moved out of `crates/*/tests/` |
| Behavior specifications | `tests/features/*.feature` | Plain-language COV06 Gherkin features |
| Shared test support | `tests/support/` | Small support parsers/helpers shared by integration tests |

The unit-test module path is the Rust logical module path, not merely the filesystem path. Examples:

- crate-root library tests for `src/lib.rs` use `tests/unit/<crate>/lib.rs`;
- tests for `src/collector.rs` use `tests/unit/<crate>/collector.rs`;
- tests for `src/network/graph.rs` use `tests/unit/<crate>/network/graph.rs`;
- tests for `src/network/mod.rs` use `tests/unit/<crate>/network.rs` because `mod` is not a Rust logical module-name segment;
- tests for a nested inline module use additional logical segments, for example `tray::platform` uses `tests/unit/<crate>/tray/platform.rs`;
- binary-target crate-root tests use the binary source file name for disambiguation, for example the `spacenetmon` root uses `tests/unit/snm-app/main.rs` and the `src/bin/catalog-builder.rs` utility root uses `tests/unit/snm-app/bin/catalog-builder.rs`.

## Chosen unit-test pattern: minimal `#[path]` residue

The pilot selects external `#[path]` test modules as the default pattern. A production source file keeps only the minimal rustfmt-stable declaration residue:

```rust
#[cfg(test)]
#[path = "../../../tests/unit/snm-ipc/lib.rs"]
mod tests;
```

The external file contains the former module body only. It does **not** wrap itself in another `mod tests`; the declaration in the production module supplies that module identity. Keeping the module name `tests` in the same parent preserves the compiled test names and the existing `use super::*;` visibility meaning.

The task illustration compressed the attributes onto one line, but the workspace enforces `cargo fmt --check` and rustfmt normalizes separate outer attributes onto separate lines. The three-line form above is therefore the canonical minimal residue; adding `rustfmt::skip` merely to preserve a visually shorter declaration would be more noise and is explicitly not the pattern.

The exact number of `../` segments is filesystem- and Rust-module-location dependent. It is not a fixed two-level prefix: workspace crates live under `crates/<crate>/src`, so a direct test declaration in a crate-root or direct `src/*.rs` file normally needs `../../../tests/...` to reach the repository-root `tests/` directory. Deeper source files need correspondingly more segments. Rust's `#[path]` resolution for nested inline modules is more restrictive than ordinary filesystem-relative intuition: logical inline-module path components become part of the resolution base, and because those logical directories normally do not exist, `..` traversal through them can fail even when the normalized target exists. Compiler verification is therefore mandatory for every migrated file.

### Why visibility widening is rejected as the default

Black-box integration tests are correct for behavior that is already public. They are not the default replacement for unit tests of crate-private implementation details. Marking private items `pub` or `pub(crate)` only so an external black-box test can reach them weakens encapsulation and makes test-only surface area indistinguishable from intended crate API. That is the opposite of the owner-visible cleanliness goal. Limited visibility changes remain possible only as a documented exception when no mechanical alternative exists, never as the routine pattern.

### Nested inline-module limitation and exception rule

Most existing unit test modules are direct children of ordinary source-file modules and can use the minimal declaration residue. A small number are nested inside additional inline production modules (for example a module inside `tray.rs`). For those, `#[path]` resolution may require traversal through nonexistent logical directories such as `src/tray/platform`; creating placeholder directories or symlink tricks would make the source tree worse, not cleaner. Moving the declaration to the file root would change module ancestry and lose access to the nested module's private items without a visibility change.

The rule for later migration rows is therefore:

1. use the `#[path]` residue whenever it compiles without changing production structure or visibility;
2. if that is impossible for a nested inline module, first prefer a purely mechanical path/module placement that preserves exact privacy and test names;
3. if no such placement exists, document the file and reason in this document as an exception instead of silently widening visibility or leaving unexplained inline test logic;
4. any visibility adjustment is a last-resort exception requiring explicit justification in the task commit and this document.

No exception is needed for the TORG01 `snm-ipc` pilot: its single unit test module is a direct crate-root child.

## Integration-test Cargo wiring

Cargo does not automatically discover tests outside the package's conventional `crates/<crate>/tests/` directory. Every relocated integration test therefore keeps its test target name through an explicit manifest entry, for example:

```toml
[[test]]
name = "transport"
path = "../../tests/crates/snm-ipc/transport.rs"
```

The `name` field preserves the compiled test binary name and focused `cargo test -p <crate> --test <name>` invocations. The old `crates/<crate>/tests/` file is removed after the byte-identical move so Cargo does not build a duplicate target.

## TORG01 pilot migration state

`snm-ipc` is the completed pilot crate:

- inline crate-root unit tests moved mechanically to `tests/unit/snm-ipc/lib.rs` after only removing one indentation level and the inline module wrapper;
- `crates/snm-ipc/src/lib.rs` retains only the rustfmt-stable `#[cfg(test)]`/`#[path = ...]`/`mod tests;` declaration residue;
- the integration test moved byte-identically from `crates/snm-ipc/tests/transport.rs` to `tests/crates/snm-ipc/transport.rs`;
- `crates/snm-ipc/Cargo.toml` explicitly registers the unchanged `transport` test target at the new path;
- no production function, type, visibility, dependency, feature, or runtime behavior changed.

Expected pilot test inventory remains exactly two unit tests (`tests::request_envelope_roundtrip`, `tests::oversized_length_is_rejected`) and four integration tests (`endpoint_names_and_paths_follow_the_selected_namespace`, `serialization_and_decode_failures_are_invalid_data_not_panics`, `request_roundtrips_a_frame_over_a_real_local_socket`, `protocol_mismatch_is_reported_as_an_ipc_error_result`).

## TORG02 migration state

TORG02 completes the small enforcement-support crates. In total it migrates 260 direct file-level unit tests and 17 crate integration tests while preserving the source-order test-name inventory:

- `snm-core`: five direct file-level inline unit-test modules (`cache`, `catalog_path`, `catalog_publisher`, `filter`, and crate-root `lib`; 47 tests) moved to `tests/unit/snm-core/`; four integration targets (`cache_behavior`, `domain_behavior`, `filter_mapped_index`, and `no_alloc_lookup`; 13 tests) moved byte-identically to `tests/crates/snm-core/` with explicit manifest target wiring;
- `snm-dns`: four direct file-level inline unit-test modules (`encrypted`, crate-root `lib`, `resolver`, and `system`; 84 tests) moved to `tests/unit/snm-dns/`; the COV06 `cov06_adblock_behaviour` integration target (4 tests) moved byte-identically to `tests/crates/snm-dns/` with explicit manifest target wiring;
- `snm-fw`: six direct file-level inline unit-test modules (crate-root `lib`, `linux`, `macos`, `tls_process`, `windows`, and `windows_plan`; 129 tests) moved to `tests/unit/snm-fw/`; the crate had no integration-test files to move;
- `snm-ipc` had no remainder after the TORG01 pilot.

No nested-inline-module exception or production visibility widening was needed. Two small pieces of test-only support previously lived outside the inline modules and were relocated mechanically rather than left as production-source `cfg(test)` logic: the `snm-dns` resolver `process_query_packet` test-facing wrapper is now a helper inside `tests/unit/snm-dns/resolver.rs`, and the `snm-fw` Linux test-only `snm_core::RulePriority` import is now inside `tests/unit/snm-fw/linux.rs`. Neither change alters production visibility, structure, or runtime behavior.

The moved unit-test bodies were mechanically dedented by one module indentation level. Where the narrower top-level indentation crossed Rustfmt's normal width decisions, `cargo fmt` rewrapped layout and applied its normal formatting-only punctuation normalization (for example trailing-comma or single-expression closure-brace shape); assertions, names, ordering, and logic were not edited. Multiline string literal bytes are deliberately preserved rather than whitespace-normalized: indentation inside ordinary and raw string literals is string content, not removable Rust code indentation.

The 260-test count is the platform-independent source-order inventory, not the number compiled on every host. Three of those tests live in `crates/snm-fw/src/windows.rs`, whose entire module is target-gated to Windows; Linux verification therefore compiles/runs 257 unit tests across the TORG02 crates (46 passed/1 ignored in `snm-core`, 80 passed/4 ignored in `snm-dns`, and 125 passed/1 ignored in `snm-fw`) while the Windows-only tests remain unexecuted compile-target limitations rather than deleted or skipped-by-attribute cases.

## TORG03 migration state

TORG03 applies the layout to the privileged daemon crate. The row detail inherited an approximate pre-series count of 13 inline files plus one integration file; the actual pre-migration repository inventory was fourteen direct file-level inline unit-test modules and two conventional integration targets, so the complete inventory was migrated rather than narrowing the row to the stale count.

In total TORG03 migrates 232 direct file-level unit tests and 34 crate integration tests while preserving the source-order test-name inventory:

- fourteen `snm-daemon` source files (`adblock`, `firewall`, `firewall_prompt`, `inet_destroy`, `nfq_wait`, `quic`, `server`, `service`, `state`, `threat_hits`, `tls`, `tls_disabled`, `tls_proxy`, and `tls_redirect`) now keep only external-module declaration residues while their former test bodies live under `tests/unit/snm-daemon/`;
- the target/feature-dependent modules keep their original conditions in the residue: `firewall` remains `#[cfg(all(test, target_os = "linux"))]`, and `tls_redirect` remains `#[cfg(all(test, target_os = "linux", feature = "tls-inspection"))]`;
- the two integration targets moved byte-identically to `tests/crates/snm-daemon/`: `cov06_firewall_prompt_behaviour` (5 tests) and `ipc` (29 tests), each with an explicit `[[test]]` target preserving its original Cargo test-binary name;
- no conventional Rust integration-test file remains under `crates/snm-daemon/tests/`.

The daemon had shared test-only helpers that were used by tests in sibling modules. A purely mechanical move into each file's own `tests` module would have made those helpers unreachable without widening production visibility or erasing test access. TORG03 therefore uses a narrow adaptation of the residue pattern: `state::test_support` and `tls::test_support` are `#[cfg(test)]` external child modules at `tests/unit/snm-daemon/state/test_support.rs` and `tests/unit/snm-daemon/tls/test_support.rs`. They contain no `#[test]` functions. The module declarations are `pub(crate)` only in test builds so the already-`pub(crate)` helper functions remain exactly as reachable as before; private implementation details are still accessed through the child module's normal descendant privacy rather than by widening production items. References in relocated tests changed only mechanically from the old helper path to the support-module path.

Other test-only support moved mechanically as follows: `StateDirTestGuard`/`isolated_state_dir` live in `state::test_support`; `test_leaf_issuer`, `issuer_from_stored`, and `test_ca_issuer` live in `tls::test_support` (`issuer_from_stored` is `pub(super)`, matching the visibility it effectively had as a private item of the parent `tls` module); the test-only `TlsInspectionManager::issue_leaf_for_host` inherent method lives as a separate inherent impl inside `tests/unit/snm-daemon/tls.rs`; and the TLS proxy temporary platform-root static/getter/setter live at the top of `tests/unit/snm-daemon/tls_proxy.rs`.

Two exact `#[cfg(test)]` production-source exceptions remain and are intentionally documented rather than hidden:

1. `crates/snm-daemon/src/firewall.rs` contains fast neighbour/forwarding scan cadence constants inside production methods (`NEIGHBOUR_SCAN_INTERVAL`, `FORWARDING_TRAFFIC_SCAN_INTERVAL`, and `FORWARDING_TRAFFIC_POST_APPLY_MIN_INTERVAL`). They are conditional timing constants in the production control flow, not movable test functions or fixtures; moving them would require restructuring production code solely for the test layout.
2. `crates/snm-daemon/src/tls_proxy.rs` contains the test implementation of `upstream_tls_client_config`. Rust cannot move that alternate implementation into an external child module because the non-test production function of the same name must occupy the same parent-module function namespace. The relocation therefore moves only the extra-root state/accessors into the external tests module and leaves the smallest possible override function in place, now calling `tests::test_platform_extra_root()`.

Separate `#[cfg(any(target_os = ..., test))]` items in `service.rs` and `tls_proxy.rs` are production implementations deliberately compiled in test mode so host-independent platform behavior can be tested; they are not inline test bodies and remain product code. Likewise `#[cfg(not(test))]` alternatives are production implementations, not test logic. TORG06 models these as exact documented exceptions/conditional-production cases rather than treating every occurrence of the substring `test` in a platform `cfg` as an inline test.

As in TORG02, moved test bodies were formatted by rustfmt after wrapper removal. Assertions, test names, source ordering, and behavior were not edited. The 232-test count is the platform-independent source inventory, not the number compiled on every host or feature combination: `tls_disabled` is compiled only when the default TLS-inspection feature is disabled, while the real TLS/QUIC modules are compiled only when it is enabled, and several Linux-gated modules are absent on other operating systems.

## TORG04 migration state

TORG04 applies the layout to the Slint-independent `snm-app` library target. The complete pre-migration library inventory was eighty direct file-level inline unit-test modules containing 992 test functions, plus nine conventional crate integration targets containing 35 test functions. All of those library-scope tests were migrated; the main binary module tree, binary-only tray/UI modules, and utility binaries remain TORG05 scope.

In total TORG04 migrates 992 direct file-level unit tests and 35 crate integration tests while preserving the source-order test-name inventory:

- eighty `snm-app` library source files now keep only external-module declaration residues while their former test bodies live under `tests/unit/snm-app/` and mirror the logical Rust module layout;
- nested file modules use the corresponding deeper relative residue paths, and `assistant/playbooks/mod.rs` correctly maps to `tests/unit/snm-app/assistant/playbooks.rs` because `mod` is not a logical module-name segment;
- `assistant/network_history.rs` intentionally keeps `pub(crate) mod tests;` rather than the private form because the pre-existing allocation-count helpers inside that test module were already cross-visible to `daily_counters` tests; no production visibility changed;
- the nine integration targets moved byte-identically to `tests/crates/snm-app/`: `capture_netns`, `cov04_assistant_history`, `cov04_assistant_review`, `cov04_runtime_behavior`, `cov04_scorecard_projection`, `cov04_storage_behavior`, `cov04_ui_logic_behavior`, `cov06_behaviour`, and `lan_discovery_netns`, each with an explicit `[[test]]` target preserving its original Cargo test-binary name;
- no conventional Rust integration-test file remains under `crates/snm-app/tests/`.

Most test-only helpers moved mechanically with their modules. Test-only inherent methods now live as separate inherent impls inside the relevant external unit-test module (`Db::open_at_path_for_test`, `UserDb::open_in_memory`, `Catalog::empty_for_test`, `BlacklistMatcher::compile`, and `AssistantRollingWindows::clear_active_connections_for_hot_path_test`); inherent impls remain crate-wide in the same crate, so sibling unit-test modules keep the same call sites without widening production visibility. Same-file free helpers (`country_key` in network-history tests, `make_tray_icon` in chart tests, the icon `cache_key`, and the identify Windows expected-location test wrapper) moved into their own external test files.

Seventy-four literal `include_str!` paths inside relocated tests were adjusted mechanically so they resolve to exactly the same production source or playbook-fixture files they included before the move; no included file byte was edited. Environment-anchored `CARGO_MANIFEST_DIR` includes did not need adjustment.

Two shared helper groups needed the documented support-module adaptation because they are free functions used across sibling modules rather than inherent methods. `assistant::status_history::test_support` contains only `reset_status_history_memory`, `status_history_snapshot_for_test`, and `pending_status_history_rows`; `assistant::glossary::test_support` contains only `strip_glossary_markup`. Both are `#[cfg(test)]` external child modules under `tests/unit/snm-app/assistant/.../test_support.rs`, contain no `#[test]` functions, and are `pub(crate)` only in test builds so relocated tests retain exactly the helper reachability they already had. Helper references in relocated tests changed only mechanically to the support-module paths.

One exact `#[cfg(test)]` production-source exception remains in the TORG04 library scope: `service_install::text::keys` is inside the nested inline production module `service_install::text`. Rust `#[path]` resolution for a module declared inside that inline module traverses the nonexistent logical directory `src/service_install/text`, so an external support module cannot be referenced there without creating placeholder directories or restructuring production code. The function is a three-line test-only iterator over the private keyed-copy table and remains the smallest documented exception; the actual test module itself is external.

As in earlier rows, moved test bodies were formatted by rustfmt after wrapper removal. Assertions, test names, source ordering, platform/target gates, and behavior were not edited. The 992-test count is the platform-independent source inventory, not the number compiled on every host or feature combination; platform-specific tests inside the library modules remain subject to their original `cfg` attributes. The count deliberately excludes `main.rs`, `cov05_tests.rs`, `render_backend.rs`, `firewall_ui.rs`, `tray.rs`, `tray_x11.rs`, and `bin/catalog-builder.rs`, whose binary/utility-target tests were outside the TORG04 library scope and are covered by TORG05 below.

## TORG05 migration state

TORG05 applies the layout to the private `snm-app` binary-module tree and the catalog utility binary. The complete pre-migration inventory was 140 binary/utility-target tests: `main.rs` (47), the COV05 headless harness module `cov05_tests.rs` (1), `render_backend.rs` (1 Linux-gated test), `firewall_ui.rs` (36), `tray.rs` (9 crate-module tests plus 1 nested Linux `tray::platform` test), `tray_x11.rs` (2), and `bin/catalog-builder.rs` (43). `playbook-lint`, `icon-pack-builder`, and `oui-builder` had no inline unit-test remainder. Crate integration tests were already part of the TORG04 migration and are not part of this count.

In total TORG05 migrates 140 binary/utility-target tests while preserving the source-order test-name inventory:

- `main.rs`, `render_backend.rs`, `firewall_ui.rs`, `tray_x11.rs`, and `bin/catalog-builder.rs` now keep only external-module declaration residues, with the deeper utility-binary root using one additional `../` segment;
- the root `tray.rs` test module uses the ordinary `#[path]` residue at `tests/unit/snm-app/tray.rs`;
- `cov05_tests.rs` moved byte-identically to `tests/unit/snm-app/cov05_tests.rs` and is still compiled as the same crate-root `cov05_tests` module through a minimal `#[path]` declaration. Its SHA-256 is `3529ece25a1c8578b2e21fd730d40c27abf1192ba07beaabbbee1c0dd6edf189` before and after the move;
- the single literal `include_str!` in the relocated `main.rs` tests still names `../../../.devin/dt29-protection-checklist-golden.txt`; the relocated file is at the same three-directory depth below the repository root as the original `src/main.rs`, so the include target is unchanged and resolves to the same file.

`tray::platform` is the first true nested-inline-module migration exception anticipated by the pilot rules. The Linux `platform` module is inline inside `tray.rs`, so a `#[path]` declaration nested in that module is resolved through the nonexistent logical directory `src/tray/platform` and cannot reach the root test tree without placeholder directories, symlink tricks, production restructuring, or visibility erosion. TORG05 therefore uses the exact documented nested `include!` exception:

```rust
#[cfg(test)]
mod tests {
    include!("../../../tests/unit/snm-app/tray/platform.rs");
}
```

The include file contains only the former module body. This preserves exact module ancestry, privacy, and the compiled test name `tray::platform::tests::rgba_converts_to_network_argb`; it is not a general replacement for the `#[path]` residue pattern and TORG06 whitelists only this exact documented residue.

The COV05 headless harness leaves nine exact `#[cfg(test)]` integration points in `main.rs`: the alternate deterministic `AppFileDialog` struct/counter/implementation, its two small path/slug helpers, the offline-fixture gate, the headless paused-control hook, the headless event-sender tuple, and the pre-event-loop exercise call. The alternate type/implementation occupies the same crate-root namespace as the `cfg(not(test))` production file dialog, while the remaining hooks are embedded in startup/event-loop control flow. They are documented test-harness exceptions rather than inline test functions; moving them would require restructuring production control flow solely for the test layout. The much larger headless test driver itself is now external in `tests/unit/snm-app/cov05_tests.rs`.

`tray.rs` also contains eighteen `#[cfg(any(test, not(target_os = "linux")))]` conditional native-menu production items. Those items are platform-independent production menu data/cycling logic deliberately compiled into Linux test builds so the Windows/macOS-native menu contract can be tested without running those platforms; they are not inline test bodies and remain product code under the same conditional-production rule recorded for TORG03.

As in earlier rows, moved test bodies were formatted by rustfmt after wrapper removal. Assertions, test names, source ordering, platform/target gates, helper reachability, and behavior were not edited. No production logic, production API or visibility, dependency, schema, UI/help/status text, network access, or runtime/enforcement behavior changed.

## Coverage compatibility decision

Coverage measurement must remain crate-oriented rather than test-file-location-oriented. The production source file is still the file whose functions are aggregated into the crate scope. Moving unit-test functions out of that source file removes the known LLVM same-file accounting artifact for the migrated crate: test functions no longer inflate either the denominator or numerator of the production-file summary. Production functions executed by those tests must still be attributed to `crates/<crate>/src/...` because the tests remain compiled inside the same crate through `#[path]`.

For the `snm-ipc` pilot the pre-migration COV07 measurement was 15/17 functions (88.24%) in `crates/snm-ipc/src/lib.rs`; exactly two of those instrumented functions were the two inline test functions. External TORG01 verification measured the mechanically relocated production-source row as exactly 13/15 functions (86.67%), still above the 85% final-gate threshold. This is a measurement-accounting correction, not a loss of behavior coverage: the two covered/countable inline test functions left both the numerator and denominator while production functions remained attributed to `crates/snm-ipc/src/lib.rs`.

TORG02 applies the same accounting rule to `snm-core`, `snm-dns`, and `snm-fw`; TORG03 applies it to `snm-daemon`, TORG04 applies it to the `snm-app` library target, and TORG05 applies it to the private `snm-app` binary/utility targets as well. Those larger modules also contained helper functions inside the inline test modules, so future LLVM denominator/numerator decreases can be larger than the number of `#[test]` functions alone. That is still test-location accounting rather than production-code removal or a behavior-coverage loss. TORG02/TORG03/TORG04/TORG05 verify the mechanical layout and test inventory; they do not regenerate the all-scope final coverage report, which remains a dedicated coverage-gate measurement.

The COV00 fixed baseline remains a historical before/after comparison. Later coverage reports must explain denominator decreases caused by test relocation rather than treating them as product-function removals or manual exclusions.

## TORG06 final enforcement state

This section supersedes the original TORG06 enforcement-gate design with the implemented final state. TORG06 turns the pilot design into permanent enforcement through `.devin/check-torg06-test-organization.py`. The dependency-free static gate is wired into the TORG06 external verification sequence and into `.devin/quality-gate.sh` before the expensive clippy/leak/CPU/security/coverage components, so the convention cannot silently decay after the migration rows. `python3 .devin/check-torg06-test-organization.py --self-test` proves that the detector rejects representative inline-test, undocumented-`cfg(test)`/`cfg_attr(test)`, conditional-production, malformed-or-multiline-cfg, wrapper, orphan-file, missing-integration-manifest, and conventional-integration-directory regressions.

The final residue pattern is the exact rustfmt-stable declaration residue shown above: one `#[cfg(test)]` line, one `#[path = "..."]` line, then `mod tests;`. The only permitted conditional module-declaration attributes are the exact Linux/feature gates already used by `render_backend.rs`, `snm-daemon/firewall.rs`, and `snm-daemon/tls_redirect.rs`. The only permitted visibility variants are the documented `pub(crate) mod tests;` residue in `assistant/network_history.rs` (needed because its pre-existing helpers were already cross-visible) and the four `pub(crate) mod test_support;` support residues. The one nonstandard module body is the nested `tray::platform` include documented in the TORG05 section; it is an exact keyed exception, not a pattern to imitate.

The gate fails when any of the following occurs:

1. a `#[test]`/`#[tokio::test]` attribute or inline `mod tests` body appears in `crates/*/src/**/*.rs` outside the exact nested `tray::platform` include exception;
2. any `#[cfg(test)]` item appears other than an exact external-module declaration residue, exact documented test-support residue, or exact keyed exception;
3. a residue path does not point at the expected `tests/unit/<crate>/<logical-module-path>.rs` file, uses the wrong number of `../` segments, is indented or otherwise malformed, duplicates another target, or references a missing file;
4. an external unit-test file wraps itself in another `mod tests` block, an ordinary external unit-test file contains no tests, a documented support file contains tests, or a file under `tests/unit/` is orphaned without a production-source residue;
5. a `crates/*/tests/` directory reappears, even if empty, or a relocated integration target lacks an explicit `[[test]]` entry preserving its file-stem target name and `../../tests/crates/<crate>/` path;
6. the exact ordered conditional-production inventory changes. Those `cfg(any(..., test))` items are production parsers/planners/menu data compiled into Linux test builds for host-independent coverage; they are not inline test bodies, but their file, cfg, item kind/name, source order, and visibility are pinned so the exception surface cannot grow silently;
7. the exact `cfg(not(test))` production alternatives paired with the remaining test exceptions change.

The remaining non-module `#[cfg(test)]` exceptions are exactly fourteen items: nine COV05 headless-harness integration points in `crates/snm-app/src/main.rs`, the three-line nested `service_install::text::keys` iterator, three fast neighbour/forwarding scan cadence constants in `crates/snm-daemon/src/firewall.rs`, and the `upstream_tls_client_config` test override in `crates/snm-daemon/src/tls_proxy.rs`. Their paired `cfg(not(test))` production implementations are also pinned. Visibility is pinned in every test-cfg inventory and module declaration; ordinary production API visibility changes remain normal production design/review decisions rather than a hidden test-layout mechanism.

The conditional-production inventory currently contains eighty-seven items: nineteen in `app_metadata.rs`, five in `capture.rs`, five in `collector.rs`, one in `icons.rs`, three in `network/mod.rs`, four in `notifier.rs`, nine in `service_install.rs`, eighteen in `tray.rs`, eight in `snm-daemon/service.rs`, six in `snm-daemon/tls_proxy.rs`, seven in `snm-dns/system.rs`, and two in `snm-fw/tls_process.rs`. Adding another such item requires both an explicit justification in this document and a deliberate update to the exact gate inventory.

The completed migration moved 118 unit-test module files and 17 crate integration-test files. The unit tree also contains four narrow test-support modules extracted from former shared inline-test helpers, making 122 files under `tests/unit/` in total. Source-order test inventory accounting remains 1,626 unit tests plus 90 crate integration tests (1,716 total), subject to the platform/feature compilation caveats recorded in the migration sections above. Conventional crates/*/tests/ directories must not reappear; all seventeen integration files live under `tests/crates/` with explicit manifest targets.

The migration-row whole-file pins were transitional evidence for mechanical moves, not a reason to preserve newly enforced static-analysis violations forever. TORG06 quality-gate verification exposed pre-existing clippy violations in relocated test code: four `field_reassign_with_default` cases in snm-daemon unit tests, one `op_ref` slice comparison in `tests/crates/snm-core/domain_behavior.rs`, manual divisibility checks in `tests/crates/snm-app/cov04_storage_behavior.rs` plus `tests/unit/snm-app/cov05_tests.rs`, cloned single-element slice construction in `tests/crates/snm-app/cov04_assistant_history.rs`, `cov04_storage_behavior.rs`, and `cov05_tests.rs`, one obfuscated boolean conditional chain in `tests/crates/snm-app/cov06_behaviour.rs`, one complex headless-event static type in `cov05_tests.rs`, two oversized COV05 harness function parameter lists, three redundant explicit dereferences in `cov05_tests.rs`, and three manual early-return `Option` gates in the COV05 file-dialog test implementation in `main.rs`. The corrections use the same values and assertions with constructor/comparison spelling, `is_multiple_of`, `std::slice::from_ref`, an explicit `if`/`else` accepted by clippy, a narrow event type alias, a cohesive worker-channel struct, ordinary auto-deref, or the `?` operator; they do not add, remove, rename, reorder, or semantically change any test, and they do not suppress the lints. The legacy TORG02/TORG04/TORG05 checkers therefore keep the original byte-identical migration rule documented but pin the exact post-cleanup integration/unit-file content, while their test-name inventory hashes remain unchanged.

Compilation remains the authoritative check that a relative path resolves correctly; the static gate is the guard that test logic does not decay back into source files. TORG06 external verification additionally captures the complete ordinary `cargo test --workspace --no-fail-fast` output and compares its aggregate with the recorded pre-series baseline of 36 test-result sections, 1,695 passed, 0 failed, 14 ignored, 0 measured, and 126 filtered out. Its quality-gate invocation reruns the complete seven-scope instrumented coverage measurement once as the final canonical quality-gate component; denominator/numerator changes caused solely by moving tests out of measured production files are interpreted as test-location accounting, while the required-scope gate (85% during TORG06, 90% after COV12) and unchanged test inventory remain enforced.
