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
- tests for a nested inline module use additional logical segments, for example `tray::platform` would use `tests/unit/<crate>/tray/platform.rs`.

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

## Coverage compatibility decision

Coverage measurement must remain crate-oriented rather than test-file-location-oriented. The production source file is still the file whose functions are aggregated into the crate scope. Moving unit-test functions out of that source file removes the known LLVM same-file accounting artifact for the migrated crate: test functions no longer inflate either the denominator or numerator of the production-file summary. Production functions executed by those tests must still be attributed to `crates/<crate>/src/...` because the tests remain compiled inside the same crate through `#[path]`.

For the `snm-ipc` pilot the pre-migration COV07 measurement was 15/17 functions (88.24%) in `crates/snm-ipc/src/lib.rs`; exactly two of those instrumented functions were the two inline test functions. External TORG01 verification measured the mechanically relocated production-source row as exactly 13/15 functions (86.67%), still above the 85% final-gate threshold. This is a measurement-accounting correction, not a loss of behavior coverage: the two covered/countable inline test functions left both the numerator and denominator while production functions remained attributed to `crates/snm-ipc/src/lib.rs`.

TORG02 applies the same accounting rule to `snm-core`, `snm-dns`, and `snm-fw`. Those larger modules also contained helper functions inside the inline test modules, so future LLVM denominator/numerator decreases can be larger than the number of `#[test]` functions alone. That is still test-location accounting rather than production-code removal or a behavior-coverage loss. TORG02 verifies the mechanical layout and test inventory; it does not regenerate the all-scope final coverage report, which remains a dedicated coverage-gate measurement.

The COV00 fixed baseline remains a historical before/after comparison. Later coverage reports must explain denominator decreases caused by test relocation rather than treating them as product-function removals or manual exclusions.

## TORG06 enforcement-gate design

TORG06 should implement a dependency-free static gate in the existing `.devin/check-*.sh`/Python style and wire it into `.devin/verify-task.sh` plus the final quality-gate path. The gate should fail when:

1. any `#[cfg(test)]` item appears in `crates/*/src/**/*.rs` other than the exact rustfmt-stable external-module declaration residue;
2. the residue path does not point at the expected `tests/unit/<crate>/<logical-module-path>.rs` file or the target file is missing;
3. an external unit-test file incorrectly wraps itself in another `mod tests` block;
4. a crate integration-test source remains under `crates/*/tests/` after its crate has been migrated;
5. a relocated integration target lacks an explicit `[[test]]` entry preserving its original target name;
6. product visibility appears to have been widened solely for black-box testing without a documented exception.

The residue whitelist should match the exact rustfmt-stable shape shown above: one `#[cfg(test)]` line, one `#[path = "..."]` line, then `mod tests;`. In regex form the whitelisted item shape is conceptually `#[cfg(test)]\n#\[path = "(?:\.\./)+tests/unit/<crate>/<module-path>\.rs"\]\nmod tests;`, anchored as a complete item rather than merely a substring of a larger inline test block. It should allow the necessarily varying number of `../` segments but not arbitrary comments, helper functions, imports, test fixtures, or additional test-only items in production sources. Compilation remains the authoritative check that a relative path resolves correctly; the static gate is the guard that test logic does not decay back into source files.

Because TORG06 runs after the migration rows, the final gate can treat every crate source file in scope. During earlier pilot/migration rows it must not fail unmigrated files wholesale; row-specific checkers may enforce only the crates already migrated while reporting the remaining inventory. Documented exceptions need exact file/module keys in the gate data, not broad directory exclusions.
