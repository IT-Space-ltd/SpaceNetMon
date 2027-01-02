# Coverage decisions

This document records the COV00 scope and tooling decisions required before COV01-COV07 raise coverage. It is intentionally explicit because the owner's requirement — “a minimum of 85% coverage on all functions” — is not the name of a standard Rust coverage metric.

## Tooling decision

The project uses **cargo-llvm-cov 0.9.1** as a development-time measurement tool only.

Rationale:

- It uses rustc/LLVM source-based instrumentation (`-Cinstrument-coverage`) and LLVM's own coverage counter semantics, including explicit function counts in machine-readable JSON output.
- It is not a runtime or shipped crate dependency. Only the maintainer host needs the `cargo-llvm-cov` executable; the workspace `Cargo.toml`/`Cargo.lock` do not gain a coverage dependency.
- It can select package targets and feature combinations accurately enough to separate the `snm-app` library target (`--no-default-features`) from the heavyweight `spacenetmon` binary target.
- It emits per-file function/line/region summaries in JSON, which lets `.devin/coverage-baseline.py` produce a reproducible gap table instead of copying numbers from terminal output.
- It is compatible with the repository's sequential memory-capped workflow. The measurement wrapper sets one Cargo job and one test thread and must itself be launched through `.devin/run-capped.sh`.

`cargo-tarpaulin` was not selected. It is not installed in the current maintainer environment, its traditional Linux/ptrace mode is platform narrower and primarily line oriented, and installing a second coverage implementation would not improve the required per-function measurement. If cargo-tarpaulin's LLVM mode is evaluated in the future, that evaluation must compare the same LLVM counters rather than mixing incompatible metrics.

No coverage tool or coverage runtime is shipped in the application.

## Metric interpretation

For the original COV01-COV07 series, “85% coverage on all functions” meant:

> **At least 85% of instrumented source functions in each required crate/scope are executed at least once, as reported by cargo-llvm-cov/LLVM function coverage after the documented scope exclusions.**

This is a per-crate/per-scope function-count metric. It does **not** mean that every individual function is 85% line covered; “per-function percentage line coverage” is not the metric being gated. A function is counted as covered when its LLVM execution count is non-zero, even if some branches or lines inside it remain uncovered.

The COV00 report also prints line and region percentages as diagnostic context, but COV01-COV05 are seeded by function coverage. COV07 owns final gate wiring and may tighten implementation details, but it must not silently change the owner-visible meaning of the target.

## Current coverage-gate threshold

COV12 is the owner-instructed threshold raise after COV08-COV11 closed the 90% residuals. The current repeatable gate means:

> **At least 90% of instrumented source functions in each required crate/scope are executed at least once, as reported by cargo-llvm-cov/LLVM function coverage after the documented scope exclusions.**

The metric, required scopes, generated-UI honesty row, utility-binary boundary, and platform-honesty rules are unchanged; only the enforcement threshold changed from 85% to 90%. The 85% passages in the COV00-COV07 records below remain accurate point-in-time history for that earlier series, not the current quality-gate threshold.

### Historical counting caveat: inline test functions

LLVM source-based coverage counts Rust functions that live in the measured source file. Before the TORG migration many product modules contained `#[cfg(test)] mod tests`, so inline test functions in those files were visible in the same file summary. That was an accounting artifact of the standard cargo-llvm-cov function metric, not a substitute for behavior testing.

COV01-COV05 therefore required meaningful assertions on observable behavior. Tests that merely invoked code, mutated test-only scaffolding, or exploited this accounting artifact did not satisfy the series rules. Where practical, integration tests under `tests/` or tests already in separate files reduced this artifact because their functions were outside the measured production-file summary.

TORG01 begins migrating inline unit tests into `tests/unit/` through crate-internal `#[path]` modules; `docs/test-organization.md` is the convention authority. For a migrated file, the test functions remain compiled in the same crate but no longer live in the measured production source file, so the LLVM same-file accounting artifact disappears from that file's summary. In the `snm-ipc` pilot external verification measured the production-source summary changing from the COV07-measured 15/17 functions to exactly 13/15 functions (86.67%): exactly two covered/countable inline test functions left both the numerator and denominator. That denominator decrease is test-location accounting, not product-code removal, a coverage exclusion, or a behavior-coverage loss. TORG02 extends the same relocation to `snm-core`, `snm-dns`, and `snm-fw`, TORG03 extends it to `snm-daemon`, TORG04 extends it to the Slint-independent `snm-app` library target, and TORG05 extends it to the private `snm-app` binary-module tree plus the catalog utility binary; because their inline modules also contained test helper functions, future denominator/numerator decreases there can exceed the raw `#[test]` count while remaining test-location accounting rather than product-code removal or behavior-coverage loss. After TORG05 the inline-test caveat is historical for the migrated source layout, but committed pre-TORG coverage reports remain point-in-time measurements until the dedicated coverage gate is legitimately rerun.

## Required scopes and successor-row mapping

| COV00 scope | Successor row | Measurement selection |
| --- | --- | --- |
| `snm-core` | COV01 | `cargo llvm-cov -p snm-core --tests` |
| `snm-ipc` | COV01 | `cargo llvm-cov -p snm-ipc --tests` |
| `snm-dns` | COV02 | `cargo llvm-cov -p snm-dns --tests` |
| `snm-fw` | COV02 | `cargo llvm-cov -p snm-fw --tests` |
| `snm-daemon` | COV03 | `cargo llvm-cov -p snm-daemon --tests` |
| `snm-app` library target | COV04 | `cargo llvm-cov -p snm-app --tests --no-default-features` |
| `snm-app` binary modules | COV05 | `cargo llvm-cov -p snm-app -p snm-app-ui --bin spacenetmon` |

The exact full commands, output paths, memory-capped top-level invocation, and generated gap tables are in `docs/coverage-baseline.md`.

### snm-app library/binary boundary

The app library scope contains Slint-independent modules under `crates/snm-app/src/` reachable from `lib.rs` (for example collector, capture, persistence, catalog, assistant, scorecard, network, OUI, mDNS, and flow logic).

The app binary scope contains `main.rs` and the private modules declared directly by `main.rs` (for example rendering, details panel, connections view, scorecard panel, tray popover, startup wiring, and related view/state logic). Nested files beneath a directory module declared by `main.rs` are included in that binary-module scope.

This boundary mirrors the repository's load-bearing compile partitioning. It avoids charging generated Slint expansion or library modules to the binary scope merely because the binary links them.

## Generated Slint UI exclusion

`snm-app-ui` is measured for honesty, but it is **excluded from the product target**. The historical COV00 wording “excluded from the 85% product target” and the current 90% target refer to the same scope exclusion.

Reasons:

1. The crate is a compiler-generated expansion of declarative Slint markup. Its “functions” are generated layout/rendering glue rather than hand-written product behavior.
2. Trying to cover generated compiler output primarily tests the Slint compiler and code generator, not SpaceNetMon behavior.
3. The generated expansion is very large and is the repository's established rustc-memory bottleneck; treating it as a coverage target would encourage low-value invocation-only tests and increase heavyweight compile cost without improving product assurance.
4. Hand-written UI-adjacent behavior is still in scope where it lives in `snm-app` library modules or binary modules. Extracting testable logic from UI shuttle code remains preferred over broad exclusions.

The baseline report keeps a separate generated-UI row so the measurement remains inspectable while the exclusion is explicit. The binary measurement passes both `-p snm-app` and `-p snm-app-ui` because cargo-llvm-cov otherwise reports only the selected package's own files and omits path-dependency coverage from the JSON.

## Utility binaries

The utility binaries under `crates/snm-app/src/bin/` (`catalog-builder`, `icon-pack-builder`, `oui-builder`, and `playbook-lint`) are outside the owner's COV00 crate/scope list and are not separate required function-coverage scopes. They were not separate 85% scopes in the original series and are not separate 90% scopes after COV12. Their test execution may still cover shared library code during the app-library measurement, but their binary entrypoint files are not counted as product binary modules.

If a future owner instruction requires utility-entrypoint coverage, add a separate explicitly named scope rather than silently widening COV05.

## Platform scope and honesty

The baseline is measured on Linux x86_64. LLVM coverage can count only code compiled into the measured objects:

- Linux-specific runtime code that compiles and executes on the host is counted.
- Host-independent Windows/macOS planners, parsers, decision tables, and fixtures that compile on Linux are counted and should be tested normally.
- Windows-only and macOS-only implementation code behind inoperative `cfg(target_os)` branches is not present in Linux objects. It is therefore neither counted as covered nor counted as uncovered in this baseline.
- No Windows or macOS runtime coverage/support claim is made from this Linux measurement.

COV01-COV05 may document additional narrow exclusions only when a function cannot execute meaningfully on Linux or is pure UI value shuttling with no behavior. Each exclusion must name the function/module and the reason. Platform fakery, weakening assertions, or pretending cross-platform runtime validation occurred is not acceptable.

## Ignored and externally gated tests

The ordinary coverage run uses the same default test selection as `cargo test`: ignored tests are not executed unless the test harness itself explicitly chooses otherwise. Network-dependent and release-performance tests marked `ignored` therefore do not contribute to baseline coverage.

The existing daemon/network-namespace integration tests may require privileges or environment support. Their behavior is not changed by COV00; failures are still failures because the measurement commands use `--no-fail-fast` only to collect as much coverage as possible before surfacing failure, not to declare failing tests acceptable.

## Reproducibility and artifacts

The supported measurement invocation is:

```bash
.devin/run-capped.sh python3 .devin/coverage-baseline.py --measure --write-docs
```

The wrapper is deliberately sequential. It writes ignored artifacts under `target/coverage-baseline/`, including JSON reports, instrumented target directories, and generation metadata. Those artifacts are local evidence, not committed releases.

The implementation-phase partial report is allowed to say “not measured” for heavyweight app scopes. A complete COV00 verification report must contain measurements for all seven rows in the scope table plus the separate generated-UI measurement row, and `.devin/coverage-baseline.py --check` validates that the rendered summary matches the JSON.

## COV01 snm-core/snm-ipc implementation record

COV01 adds behavior-focused integration tests for the previously uncovered support-crate surface: bounded LRU cache access/eviction/mutation ordering, firewall/DNS/TLS domain helper behavior and validation, forwarded-device normalization and deterministic shadowing, built-in firewall group/catalog ordering, compiled-domain-index publication/reopen/corruption handling, IPC endpoint selection, frame encode/decode failures, typed protocol mismatch handling, and a real in-process local-socket request/response round trip.

The COV00 baseline before this row was `snm-core` 293/395 functions (74.18%) and `snm-ipc` 4/17 functions (23.53%). Implementation-phase agents do not run instrumented coverage measurements; the external COV01 verifier refreshed the two small-crate reports and replaced the marked result block below with exact after-numbers.

<!-- COV01-RESULTS:START -->

External COV01 coverage measurement:

- `snm-core`: before 293/395 (74.18%), after 381/395 (96.46%), delta +88 executed functions.
- `snm-ipc`: before 4/17 (23.53%), after 15/17 (88.24%), delta +11 executed functions.

No platform-gated or otherwise untestable function is excluded from these denominators; the target is evaluated against the complete Linux-instrumented scope.

<!-- COV01-RESULTS:END -->

## COV02 snm-dns/snm-fw implementation record

COV02 adds behavior-focused tests for the previously uncovered DNS and firewall support-crate surface: resolver configuration validation, runtime state/statistics transitions, cache observation and eviction, bounded overload handling, plaintext and TCP loopback forwarding, malformed-packet behavior, manual encrypted-upstream failure reporting, encrypted transport framing/error paths, LAN DNS access control, backup serialization/state-dir recovery, Linux command-output parsers, and DNS upstream discovery behavior. On the firewall side it covers Linux nftables rendering/parsing/counter and forwarding-zone planning, host-independent macOS pf planning/parsers, Windows WFP planner decision logic, threat-hit correlation, TLS process identity helpers, and explicit backend identity/status behavior.

The tests deliberately avoid mutating the host firewall or system DNS configuration. Linux system-DNS capture/probe tests are read-only; backup apply/restore coverage uses empty plans or foreign-backend error paths rather than rewriting host DNS. Windows WFP implementation internals in `crates/snm-fw/src/windows.rs` and target-specific TLS process-identity branches behind inoperative `cfg(target_os)` gates do not exist in Linux objects and therefore remain documented platform gaps outside the Linux-instrumented denominator. macOS pf operations that require pfctl/host firewall mutation are not claimed as Linux runtime validation, although host-independent macOS decision and parser code is compiled and tested normally.

The COV00 baseline before this row was `snm-dns` 235/355 functions (66.20%) and `snm-fw` 389/491 functions (79.23%). Implementation-phase agents do not run instrumented coverage measurements; the external COV02 verifier refreshes the two small-crate reports and replaces the marked result block below with exact after-numbers.

<!-- COV02-RESULTS:START -->

External COV02 coverage measurement:

- `snm-dns`: before 235/355 (66.20%), after 354/401 (88.28%), delta +119 executed functions.
  Note: instrumented function count changed from 355 to 401; inspect the current diff before interpreting the delta.
- `snm-fw`: before 389/491 (79.23%), after 471/523 (90.06%), delta +82 executed functions.
  Note: instrumented function count changed from 491 to 523; inspect the current diff before interpreting the delta.

No additional manual exclusion was applied to any function present in the Linux-instrumented denominator. Windows-only `crates/snm-fw/src/windows.rs` backend internals and target-specific TLS process-identity branches cannot execute in Linux coverage objects; they are documented platform gaps rather than claimed runtime coverage. Host-independent macOS pf planner/parser behavior is counted when compiled and run on Linux, but actual macOS pf enforcement is not runtime-validated. The target is evaluated against the complete Linux-instrumented scope.

<!-- COV02-RESULTS:END -->

## COV03 snm-daemon implementation record

COV03 adds behavior-focused daemon tests for policy/state persistence and error behavior, adblock list lifecycle/validation/reporting and explicit disabled-DNS behavior, firewall configuration mutation, rule/group lifecycle, DNS answer snapshot reapplication, engine-requirement/rule-mark selection and pure Linux helpers, firewall-prompt decision matching/expiry/scoping/hash-pin/remembered-decision semantics plus bounded blocked-event attribution, threat-hit event attribution/throttling/state transitions, QUIC classifier state/deadline/datagram parsing and local UDP identity, TLS CA lifecycle/application-scope canonicalization/forwarded-device notes/QUIC status notes, TLS proxy statistics/shutdown/accept-wake/client-socket restoration/control idempotence, TLS redirect scope rendering validation, service binary copy/command-status/IPC cleanup behavior, inet-diag exact-flow non-destruction behavior, and netlink-queue descriptor wait/shutdown behavior where the host exposes the queue interface.

The daemon integration harness now attempts a real IPC shutdown before falling back to process kill. This is test-harness cleanup, not production behavior: LLVM coverage profiles are written only for normally exiting instrumented daemon processes, so the previous unconditional kill discarded most behavior exercised through real spawned-daemon IPC round trips. Existing integration tests continue to use isolated IPC namespaces/state directories; network-namespace cases still self-skip unless run inside the documented namespace environment and no test mutates the host firewall, system DNS, installed service registration, or real user state.

COV03 also contains small production-support changes that are intentionally documented rather than hidden as test-only work. Repetitive daemon `map_err` closures were centralized in the behavior-tested `state::ErrorContextExt` helpers while preserving exact error text. The redundant legacy fallback in persisted-firewall-config parsing was removed because the flattened current persisted shape already accepts that legacy JSON with defaulted hit-metadata fields. TLS CA creation now creates and restricts the private parent state directory before performing the same atomic CA-file write. These changes do not alter the daemon IPC protocol, database schema, firewall/DNS/TLS enforcement semantics, thread or timer cadence, network activity, UI, or user-facing help/status text.

The COV00 baseline before this row was `snm-daemon` 783/1353 functions (57.87%). Implementation-phase agents do not run instrumented coverage measurements; the external COV03 verifier refreshes the daemon report and replaces the marked result block below with exact after-numbers. The final net denominator decrease from 1353 to 1311 is explicitly reported rather than treated as an exclusion. Inspectable implementation causes include consolidation of duplicate error-conversion closures, removal of the redundant persisted-firewall fallback, and test-helper restructuring, partly offset by newly counted inline tests/helpers. Even the deliberately conservative calculation of charging all 42 net removed denominator functions as uncovered against the old denominator gives 1162/1353 functions (85.88%), so passing the 85% target does not depend on counting any removed function as covered.

<!-- COV03-RESULTS:START -->

External COV03 coverage measurement:

- `snm-daemon`: before 783/1353 (57.87%), after 1162/1311 (88.63%), delta +379 executed functions.
  Note: instrumented function count changed from 1353 to 1311; inspect the current diff before interpreting the delta.

No additional manual exclusion was applied to any function present in the Linux-instrumented denominator. Windows service/backend internals in `crates/snm-daemon/src/win_service.rs` and target-specific firewall/TLS/service branches cannot execute in Linux coverage objects; they are documented platform gaps rather than claimed runtime coverage. Linux netns tests self-skip outside a user/network namespace, so privileged kernel-enforcement paths are still environment-limited even when their host-independent parsing, validation, IPC, state, and fail-closed behavior is counted. The target is evaluated against the complete Linux-instrumented scope.

<!-- COV03-RESULTS:END -->

## COV04 snm-app library implementation record

COV04 adds behavior-focused integration tests for the Slint-independent `snm-app` library surface. The new tests exercise real collector snapshots and process normalization against isolated settings, capture-state/socket-map/helper failure behavior, loopback NetFlow collector ingestion and persistence, deterministic network inventory merge/classification/graph/discovery/mDNS projections, absent-daemon firewall/adblock IPC failure behavior, SQLite settings/service/blacklist/traffic/connection/flow/maintenance round trips, scorecard learning/marks/feedback/projection/detail/notification/outbound-initiation behavior, scorecard worker scoring of a live connection, Assistant network-history ingestion/device transitions/review throttling/end-to-end empty local review behavior, userdb and network-history persistence, GeoIP import/reload using the local PF10 DB-IP Lite verification fixtures when present, icon-cache/icon-pack/app-metadata local-file behavior, chart/tray rendering boundaries, process identity and host-independent macOS identity-command helpers, security indicator parsing/matching, offline OUI lookup, flags, and model conversion helpers.

The tests use isolated temporary data directories, in-memory databases, loopback sockets, synthetic inventory/connection fixtures, missing-daemon IPC namespaces, disabled or deliberately unreachable capture inputs, and local fixture files. They do not mutate the host firewall, system DNS, installed service registration, real capture devices, or real user state. Active LAN probing remains bounded to planning/validation and explicitly non-public local inputs; no cloud lookup or platform runtime support is claimed. The DB-IP Lite files are inputs only, and the assertions check availability/path/shape rather than hardcoding vendor-specific database contents. In the final verification workspace both local PF10 DB-IP Lite fixture files were present, so the positive country/ASN import/reload path executed; they remain uncommitted verification inputs rather than product fixtures.

The COV00 baseline before this row was the `snm-app` library target at 5044/6196 functions (81.41%). Implementation-phase agents do not run instrumented coverage measurements; the external COV04 verifier refreshes the Slint-independent app-library report with the established `--tests --no-default-features` measurement and replaces the marked result block below with exact after-numbers.

<!-- COV04-RESULTS:START -->

External COV04 coverage measurement:

- `snm-app` library target: before 5044/6196 (81.41%), after 5470/6196 (88.28%), delta +426 executed functions.

No additional manual exclusion was applied to any function present in the Linux-instrumented denominator. Target-specific Windows/macOS implementation branches cannot execute in Linux coverage objects; they are documented platform gaps rather than claimed runtime coverage. Capture/firewall/daemon interactions are tested through disabled, loopback, absent-daemon, or read-only paths and do not mutate the host firewall, system DNS, installed service registration, real capture devices, or real user state. The target is evaluated against the complete Linux-instrumented `snm-app` library scope.

<!-- COV04-RESULTS:END -->

## COV05 snm-app binary implementation record

COV05 adds a single headless binary smoke harness compiled only in the `spacenetmon` test target. The harness installs a minimal software-window Slint platform, isolates `SPACENETMON_DATA_DIR`, `SNM_IPC_NAMESPACE`, and the XDG data locations used by Linux icon discovery, disables automatic update scheduling/capture/active LAN discovery in the isolated database, starts the real `main()` wiring with the test-only collector control initially paused at the slowest normal refresh interval, drains host-dependent startup messages, publishes deterministic offline connection/security/adblock/firewall/TLS/scorecard/Assistant/network-graph/catalog/identity/metadata fixtures through the real worker-event channels, invokes representative production UI callbacks, and asserts that the rendered models and data-shaping helpers expose the expected behavior. It finishes through the real quit callbacks so `main()` exits normally inside the test process.

Because the harness invokes many user callbacks synchronously before Slint enters its event loop, it manually interleaves every synthetic callback with bounded UI-event draining and executes queued headless event-loop wakeups. This models the production event loop's interleaving rather than changing production channel behavior; without it, rapid synthetic actions can fill the bounded firewall worker/UI channels and park a later clipboard/notice callback in a way real event-loop delivery would normally service. The headless platform sleeps briefly instead of busy-spinning, checks an already-requested quit before processing more queued events, and the test carries a 180-second watchdog that aborts the test process with diagnostics rather than allowing another multi-hour verification spin.

The callbacks and helper assertions cover connection/overview/detail actions, settings and notification preferences, security-feed parsing/import helpers, adblock status/list/query behavior, firewall rules/groups/forwarding/TLS forms, scorecard filtering/marking/settings, network graph/device actions, Assistant review/settings/dismissal paths, tray panel/tray menu/firewall prompt behavior, formatting/filtering/catalog/identity/cache/report helpers, and shutdown persistence. Focused repair assertions also execute deterministic local-system cache rows, unknown catalog-domain detail rows, protection evidence formatting, zoom/history filtering, encrypted-resolver validation, daemon-binary lookup, software-renderer environment probes, X11 tray rectangle placement, network-traffic list rows, and small read-only executable pinning hashes. Update scheduling and bundled-feed seeding are pre-marked complete. File-dialog actions are invoked through a test-only deterministic headless dialog implementation that reads/writes only isolated temporary files; in production the same callbacks still use the real `rfd` dialogs. Network-feed and GeoIP download actions execute their real caller/error-handling structure, but the binary's headless offline fixture seam returns an immediate deterministic error before any socket is opened. Privileged service install/remove actions likewise exercise the real asynchronous callback/error paths while the fixture seam returns before probing or launching any elevated installer. The pause callback is exercised and left paused, while the deterministic application filter is restored after the empty-filter callback so real host connections cannot enter the rendered fixture set. Daemon interactions use a missing isolated IPC namespace and fail harmlessly. No host firewall, system DNS, installed service registration, real capture device, network service, or real user state is mutated or contacted, and no cross-platform runtime support is claimed.

The COV00 baseline before this row was the `snm-app` binary-module scope at 338/2257 functions (14.98%). Implementation-phase agents do not run instrumented coverage measurements; the external COV05 verifier refreshes the binary report with the established `--bin spacenetmon` measurement and replaces the marked result block below with exact after-numbers.

<!-- COV05-RESULTS:START -->

External COV05 coverage measurement:

- `snm-app` binary modules: before 338/2257 (14.98%), after 1970/2280 (86.40%), delta +1632 executed functions.
  Note: instrumented function count changed from 2257 to 2280; inspect the current diff before interpreting the delta.

No additional manual exclusion was applied to any function present in the Linux-instrumented denominator. Generated Slint UI expansion is measured separately for honesty and is not part of this product binary-module scope. Target-specific Windows/macOS implementation branches cannot execute in Linux coverage objects; they are documented platform gaps rather than claimed runtime coverage. The headless test uses an isolated data directory, IPC namespace, and XDG data roots, starts the test collector paused, pre-marks bundled-feed seeding, disables automatic update scheduling, and uses deterministic offline fixtures; it does not mutate the host firewall, system DNS, installed service registration, real capture devices, or real user state. The target is evaluated against the complete Linux-instrumented `snm-app` binary-module scope.

<!-- COV05-RESULTS:END -->


The 2257-to-2280 denominator increase is inspected rather than hidden: the row introduces binary-test-only dialog/fixture scaffolding in `main.rs` plus one behavior-preserving production helper extraction, and LLVM same-file accounting can compile test scaffolding into the measured binary test target. As a conservative worst case, even if every one of the 23 additional instrumented functions were executed test-only scaffolding, subtracting them from both numerator and denominator leaves 1947/2257 (86.26%). The measured 86.40% pass therefore does not depend on inflating the target with harness scaffolding.

## COV06 Gherkin behaviour-test implementation record

COV06 selects **lightweight `.feature` files mapped to hand-written Rust integration tests** rather than `cucumber-rs`.

The evaluated `cucumber` crate version was 0.23.0 (`MIT OR Apache-2.0`, MSRV 1.88). Its license is compatible with the `deny.toml` MIT/Apache-2.0 allowlist and it would be dev-time only, but its current dependency tree would introduce roughly 56 crate names not already exact-locked by this workspace, including CLI/console/glob/inventory/regex/proc-macro support crates. That supply-chain, compile-time, and maintenance cost is disproportionate for the required small behaviour suite because the project does not need a business-user report generator or a runtime plug-in framework. The lightweight mapping adds no crate dependency and therefore cannot affect release binary size; it also keeps the normal Rust test runner as the sole executor.

The behaviour specifications live in `tests/features/`:

- `firewall_prompts.feature`
- `scorecard_review_decisions.feature`
- `assistant_review_cards.feature`
- `catalog_lookup.feature`
- `settings_persistence.feature`
- `adblock_decisions.feature`
- `connection_details.feature`

The initial suite contains 22 scenarios.

`tests/support/gherkin.rs` is a deliberately small test-support parser/validator, not a replacement Gherkin framework. It checks that every feature has a title and uniquely named scenarios, that every scenario has substantive plain-language Given/When/Then steps, and that implementation jargon does not enter the behaviour text. Each integration-test target also registers the exact scenario names it implements; adding a scenario without a mapped Rust test, renaming one side, or removing the mapping therefore fails the normal workspace test run.

The mapped integration tests are:

- `tests/crates/snm-daemon/cov06_firewall_prompt_behaviour.rs`
- `tests/crates/snm-app/cov06_behaviour.rs`
- `tests/crates/snm-dns/cov06_adblock_behaviour.rs`

They execute UI-independent production/domain logic rather than the Slint UI. The suite covers scorecard mark precedence/expiry and the explicit separation of Favorites watching from safety feedback, Assistant stable card identity plus always/once dismissal lifecycle through real review execution, bundled offline catalog process/domain/unknown lookup behavior, reopenable settings persistence and invalid-setting fallback, adblock suffix/personal-exception/pause-versus-threat precedence through the real DNS filter runtime, connection endpoint fallback and stored detail facts without fabricated byte counters, and firewall prompt decision-to-policy plus unknown-prompt rejection semantics.

COV06 includes one small production-support refactor so the firewall scenarios execute the real production mapping rather than a copied fixture: durable prompt-decision rule construction is now the shared pure function `snm_core::firewall_prompt_persistent_rule`, and the Linux daemon's prompt-decision path calls that function. The refactor preserves the existing rule identity scoping, executable/script hash pinning, destination and port scope, protocol, group, lifetime, note, and once/until-app-exits non-persistence semantics. Kernel NFQUEUE packet holding still requires the pre-existing Linux network-namespace integration environment; COV06 does not claim that unsupported hosts prove kernel packet enforcement. The ordinary always-runnable scenarios honestly cover the decision/policy contract, while the existing environment-gated netns test remains the kernel-flow evidence.

No scenario is intended as a vacuous coverage invocation. Implementation-phase verification was limited to formatting and small non-UI crate checking. Final external verification passed at 2027-01-01T17:48:45+01:00 with workspace formatting/check/test/release validation, Windows `snm-fw` compile checking, exact feature/test-layout drift checks, and focused mapped targets passing `snm-dns` 4/4, `snm-daemon` 5/5, and `snm-app` 16/16. This remains Linux x86_64 domain-test evidence plus Windows compile-only evidence; it is not Slint visual interaction proof, non-Linux runtime validation, or kernel NFQUEUE packet-holding proof.

## COV07 final-gate workflow

COV07 turns the series measurement into a repeatable quality gate rather than a one-time report. The canonical entry point is:

```bash
.devin/check-coverage.sh
```

The script runs `python3 .devin/coverage-baseline.py --measure` through `.devin/run-capped.sh`, then runs `python3 .devin/coverage-final.py --write-report` through the same capped wrapper. Measurement remains strictly sequential with one Cargo job and one test thread. Before the first measurement in each custom target directory, the wrapper fail-closed runs `cargo clean --workspace` against that exact directory and removes stale LLVM profile files. This is measurement hygiene, not a coverage exclusion: cargo-llvm-cov scans object files in the target directory, and stale objects compiled from a pre-edit source layout would otherwise be merged as zero-count functions at obsolete line numbers. It is heavyweight by design: seven instrumented compile/test measurements run, including the memory-heavy `snm-app` binary/generated-UI measurement, so implementation, repair, and finalize agents must continue to defer it to the external verification phase rather than running it inside an agent cgroup.

`.devin/quality-gate.sh` includes `.devin/check-coverage.sh` as its final component. The ordering is deliberate: static, leak, CPU/scheduler, protection-wakeup, and security evidence is collected before the most expensive instrumented measurement starts. Every quality-gate child still runs sequentially inside the same fail-closed memory budget; nested `run-capped.sh` invocation does not create a sibling scope or increase the total budget.

At COV07 completion, the final gate enforced the then-current owner-visible metric: at least 85% of instrumented source functions executed at least once in every required scope. The required scopes remained `snm-core`, `snm-ipc`, `snm-dns`, `snm-fw`, `snm-daemon`, the Slint-independent `snm-app` library target, and the private `snm-app` binary modules. `snm-app-ui` generated Slint expansion continued to be measured for honesty but excluded from the product target for the reasons above. Utility binaries remained outside the owner's scope list. No additional manual production-function exclusion was introduced by COV07. COV12 later raised only the threshold to 90%; the rest of this workflow description remains the canonical measurement shape.

`docs/coverage-final-report.md` is generated, not hand-edited. At COV07 it recorded fixed COV00-before/COV07-after numbers; after COV12 it records the COV00 provenance baseline, the like-for-like 90%-series baseline, current COV12 numbers, denominator changes, documented exclusions, the Gherkin scenario count, and a complete file-level inventory of files that still contain zero-count functions. The gate also protects the established minimum of 22 Gherkin scenarios so the behavior-documentation suite cannot silently regress. Because LLVM coverage is a Linux x86_64 compile/test measurement, target-specific Windows/macOS implementation branches absent from Linux objects remain documented platform gaps rather than claimed coverage or hidden manual exclusions.

Final external verification passed at 2027-01-01T18:58:34+01:00 after the measurement-hygiene repair described above. The ordinary workspace test, Windows cross-check, and release-build steps were correctly skipped because COV07 changed automation/documentation rather than Rust/Cargo product source; formatting and workspace checking passed, the final gate ran the complete instrumented measurement, and `coverage-final.py --check` validated the generated report fingerprint and threshold. The passing required-scope results are snm-core 381/396 (96.21%), snm-ipc 15/17 (88.24%), snm-dns 354/401 (88.28%), snm-fw 471/523 (90.06%), snm-daemon 1164/1311 (88.79%), snm-app library 5468/6196 (88.25%), and snm-app binary modules 1970/2280 (86.40%); generated snm-app-ui is 2/2 but remains excluded. The first verification attempt's artificial snm-core 381/557 failure is not a coverage regression and is recorded only as evidence for why exact-target cleanup is required.

## COV08 90% small-crate residual final record

COV08 begins the owner-instructed 90% series for the three small support crates whose post-TORG measurements were closest to the target. The immediate pre-COV08 measurements are the post-TORG06 final-gate results, not the earlier pre-TORG COV07 numbers: `snm-ipc` 13/15 functions (86.67%), `snm-dns` 229/267 functions (85.77%), and `snm-fw` 272/313 functions (86.90%). TORG06 moved test functions out of measured production source files, so those denominator changes are measurement-accounting facts established before this row rather than COV08 exclusions.

The row adds behavior-focused external tests in the existing TORG layout only. IPC coverage exercises non-Unicode namespace fallback to the default endpoint name/path without widening transport behavior, plus a real Linux default-endpoint socket round trip. DNS tests exercise malformed outgoing DoH messages before a connection attempt, bounded reset failure handling for DoT and TCP upstreams, Linux backend detection fallback ordering, exact systemd-resolved/NetworkManager command/restore sequences, sparse NetworkManager setting defaults, XDG/HOME state-dir selection, original-backup DNS server reuse, and fail-closed foreign-backend apply/rollback behavior without touching host DNS. Firewall tests exercise exact nftables forwarding-counter/talker ordering and bounded-set status, empty forwarded-device set updates, owned-table cleanup delegation, rendered-ruleset file application, pf enable/reference token protocol, pf threat-table polling cadence, and explicit poisoned-tracker error reporting. The firewall backend internally delegates fixed command execution to private runner seams so tests can assert exact command arguments/output parsing without process-wide `PATH` mutation; production command selection and runtime behavior are unchanged. These fixtures do not mutate host firewall or system DNS state and do not claim macOS/Windows runtime validation.

No Cargo dependency/metadata, Slint UI, user-facing help/status text, daemon/IPC protocol, schema, network activity, thread/timer cadence, runtime enforcement behavior, or production command-selection behavior is intentionally changed by this row. The only production Rust edit is the behavior-preserving private firewall command-runner seam required to keep the new command-shape tests deterministic in the parallel unit-test process. Implementation-phase agents do not run instrumented coverage measurements. `.devin/verify-task.sh` now treats root `tests/` changes as test-relevant changes so the external phase cannot skip workspace tests merely because a coverage row adds no production source edit. Its COV08 block runs the lightweight TORG06 static layout gate, sequentially refreshes only the `snm-ipc`, `snm-dns`, and `snm-fw` LLVM measurements after the implementation agent exits, and then runs `.devin/check-cov08-coverage.py`; that gate reuses the established aggregation code, rewrites the marked result block below with exact before/after numbers, reports denominator changes explicitly, and fails below 90.00% function coverage in any of the three scopes.

<!-- COV08-RESULTS:START -->

External COV08 coverage measurement:

- `snm-ipc`: before 13/15 (86.67%), after 14/15 (93.33%), delta +1 executed functions.
- `snm-dns`: before 229/267 (85.77%), after 245/267 (91.76%), delta +16 executed functions.
- `snm-fw`: before 272/313 (86.90%), after 290/321 (90.34%), delta +18 executed functions.
  Note: instrumented function count changed from 313 to 321; inspect the current diff before interpreting the delta.

No additional manual exclusion was applied to any function present in the Linux-instrumented denominator. The before numbers are the immediate post-TORG06 measurements because moving tests out of production source changed LLVM denominator accounting; they are not a new COV08 exclusion. Windows-only `crates/snm-fw/src/windows.rs` backend internals and target-specific branches absent from Linux coverage objects remain documented platform gaps rather than claimed runtime coverage. Host-independent Windows/macOS planner behavior is counted when compiled and run on Linux, but actual Windows/macOS enforcement is not runtime-validated. The target is evaluated against the complete Linux-instrumented scope.

<!-- COV08-RESULTS:END -->

COV08 external verification passed at `2027-01-02T09:15:34+01:00`. Formatting, workspace checking, workspace tests (aggregate 1715 passed/0 failed/14 ignored/0 measured/133 filtered across 36 sections), Windows `snm-fw` compile-only checking, release build, Python compile checks, the permanent TORG06 static layout gate, and the three sequential instrumented measurements all passed. These measurements are Linux x86_64 evidence; command-shape fixtures do not claim actual Windows/macOS enforcement, and function execution is not complete line/branch proof.

## COV09 snm-daemon residual final record

COV09 continues the owner-instructed 90% series for the privileged daemon. The queue row's displayed 88.79% baseline is the stale pre-TORG COV07 figure (1164/1311). The like-for-like immediate pre-COV09 baseline is the post-TORG06 production-source measurement **743/874 functions (85.01%)** in `docs/coverage-final-report.md`; that denominator correction is measurement accounting established before this row, not a COV09 exclusion.

The row adds behavior-focused tests in the permanent TORG layout. Firewall coverage exercises explicit executor capability fallbacks, corrupt blocked-history recovery, forwarded-device zone interface resolution, until-reboot eviction across a boot-id change, counter/neighbour scan throttling, interface-mismatch warning behavior without nftables mutation, until-app process-state pruning, preservation of the original safe-apply rollback target, and manual rollback device-event attribution. Adblock coverage exercises category preservation across list replacement plus a real exact-interface LAN DNS resolver lifecycle, active status reporting, maintenance revalidation, blocked-query logging, and client attribution. State/server coverage exercises corrupt-policy fallback, missing-HOME/XDG fallback, missing adblock metadata defaults, and poisoned maintenance-wake recovery. TLS coverage exercises exact LAN proxy binding/status, fail-closed IPv6 listener failure before redirect installation, transparent-port overlap validation, malformed forwarded-device input remaining fail-open without redirect activation, poisoned proxy shutdown recovery, exact listener bind diagnostics, transparent-only forwarded listener registration, and no-SNI original-destination fallback through loopback sockets. QUIC coverage exercises replacement of stale pending connection-attempt state when the initial DCID changes. Netlink/queue-helper coverage exercises ACK/NACK payload discrimination and explicit poisoned NFQUEUE-lock error reporting. Integration coverage additionally executes the real daemon CLI usage/hello paths and acknowledged graceful IPC shutdown against an isolated IPC namespace, then asserts explicit firewall input-policy/mode validation errors through production IPC dispatch.

The tests use isolated temporary state/IPC directories, loopback or already-assigned private interface addresses, fake in-process firewall executors, missing or malformed inputs, and dynamic port selection. They do not install or remove OS services, mutate host firewall/system DNS state, contact external networks, or use real user state. Root-run TLS startup tests skip before best-effort nftables cleanup could mutate the real host firewall; LAN-dependent cases self-skip when no suitable private interface/address is available. Linux NFQUEUE kernel packet holding, privileged service installation, and non-Linux runtime behavior remain environment/platform-limited evidence rather than newly claimed coverage.

No Cargo dependency/metadata, Slint UI, daemon/IPC protocol, schema, network activity, thread/timer cadence, runtime enforcement behavior, or user-facing help/status text is intentionally changed by this row. Implementation-phase verification is limited to formatting and small non-UI crate checking; instrumented measurement is deferred. `.devin/verify-task.sh` runs the lightweight TORG06 static layout gate, refreshes only the `snm-daemon` LLVM measurement after the implementation agent exits, and then runs `.devin/check-cov09-coverage.py`; that gate reuses the established production-source aggregation, rewrites the marked result block below with exact before/after numbers, reports denominator changes explicitly, and fails below 90.00% function coverage.

<!-- COV09-RESULTS:START -->

External COV09 coverage measurement:

- `snm-daemon`: before 743/874 (85.01%), after 797/874 (91.19%), delta +54 executed functions.

No additional manual exclusion was applied to any function present in the Linux-instrumented denominator. The before number is the immediate post-TORG06 production-source measurement; the stale pre-TORG COV07 figure is documented only to explain the queue's original 88.79% baseline label and is not used as a COV09 exclusion. Windows service/backend internals in `crates/snm-daemon/src/win_service.rs` and target-specific branches absent from Linux coverage objects remain documented platform gaps rather than claimed runtime coverage. Linux netns/NFQUEUE cases remain environment-limited evidence; loopback, isolated-state, malformed-input, validation, IPC, and fail-closed behavior is counted without mutating the host firewall, system DNS, installed service registration, or real user state. The target is evaluated against the complete Linux-instrumented `crates/snm-daemon/src/` scope.

<!-- COV09-RESULTS:END -->

COV09 external verification passed at `2027-01-02T10:53:38+01:00`. Formatting, workspace checking, workspace tests (aggregate 1744 passed/0 failed/14 ignored/0 measured/133 filtered across 36 sections), release build, Python compile checks, the permanent TORG06 static layout gate, the serial `snm-daemon` instrumented measurement, and the 90% result gate all passed; the Windows `snm-fw` compile-only cross-check was correctly skipped because no production firewall/core/daemon source changed. The first external verification attempt failed two newly added daemon tests before repair (`boot_id_change_evicts_until_reboot_host_and_device_rules_on_load` and `adblock_rows_without_metadata_receive_explicit_empty_json_metadata`); the final complete run passed after those fixtures were corrected. These measurements are Linux x86_64 evidence only; function execution is not complete line/branch proof and does not claim Windows/macOS/FreeBSD runtime coverage or privileged host firewall enforcement.

## COV10 snm-app library residual implementation record

COV10 continues the owner-instructed 90% series for the Slint-independent `snm-app` library. The queue row's displayed 88.25% baseline is the stale pre-TORG COV07 figure (5468/6196). The like-for-like immediate pre-COV10 baseline is the post-TORG06 production-source measurement **3520/4098 functions (85.90%)** in `docs/coverage-final-report.md`; that denominator correction is measurement accounting established before this row, not a COV10 exclusion.

The row adds 113 behavior-focused unit tests in the permanent TORG layout across 40 test files. Coverage exercises deterministic active-discovery planning/probing/socket helpers, collector normalization/runtime classification/script extraction, catalog compatibility/schema/process/port metadata/report behavior, OUI and icon-pack binary parsing/validation, GeoIP empty/path/month/import behavior, mDNS and process-identification helpers, privileged-capture token/socket/reassembly/metadata/anomaly behavior, scorecard context/history/model/store/sorting/filter/detail/blacklist-cache/capture-byte/end-to-end worker behavior, deterministic network expansion/info/model/notification/device-section projection ordering, database blacklist/history import-export behavior, user-catalog export/import/network-device bounds, security indicator/Unicode handling, Assistant ingest/cache/timestamp/fact/glossary/checklist/review/CIDR/display behavior, exact firewall/adblock IPC command serialization and daemon-error propagation through isolated Linux abstract-namespace fake endpoints, network gateway/mDNS/legacy projection helpers, chart rendering/curve/canvas bounds, HTTP agent/body behavior, and flow collector formatting/dispatch validation.

The tests use in-memory or temporary databases, synthetic connection/inventory/packet/catalog/icon fixtures, loopback sockets, isolated IPC namespaces, missing inputs, and host-independent parsers. They do not install or remove OS services, mutate host firewall/system DNS state, contact external networks, open real capture devices, or use real user state. Active LAN behavior remains bounded to deterministic planning/socket-shape evidence; positive privileged capture, kernel enforcement, non-Linux desktop behavior, and real vendor database contents are not claimed. The single operating-system neighbour/gateway reader case is host-state-dependent shape evidence only when rows exist and is not positive LAN inventory proof.

No Cargo dependency/metadata, Slint UI, daemon/IPC protocol, schema, network activity, thread/timer cadence, runtime enforcement behavior, or user-facing help/status text is intentionally changed by this row. Production Rust edits are limited to the exact minimal TORG test-module residues in the newly covered IPC, HTTP, and network modules. Implementation-phase verification is limited to formatting and the dependency-free static test-organization gate; instrumented measurement is deferred. `.devin/verify-task.sh` runs the lightweight TORG06 static layout gate, refreshes only the `snm-app-lib` LLVM measurement after the implementation agent exits, and then runs `.devin/check-cov10-coverage.py`; that gate reuses the established production-source aggregation, rewrites the marked result block below with exact before/after numbers, reports denominator changes explicitly, and fails below 90.00% function coverage.

<!-- COV10-RESULTS:START -->

External COV10 coverage measurement:

- `snm-app` library target: before 3520/4098 (85.90%), after 3715/4098 (90.65%), delta +195 executed functions.

No additional manual exclusion was applied to any function present in the Linux-instrumented denominator. The before number is the immediate post-TORG06 production-source measurement; the stale pre-TORG COV07 figure is documented only to explain the queue's original 88.25% baseline label and is not used as a COV10 exclusion. Target-specific Windows/macOS implementation branches absent from Linux coverage objects remain documented platform gaps rather than claimed runtime coverage. Capture, privileged-helper, IPC, LAN, GeoIP, icon, database, scorecard, Assistant, and parsing behavior is counted through hermetic, read-only, loopback, isolated-file, synthetic-fixture, absent-daemon, or explicitly non-public inputs; tests do not mutate the host firewall, system DNS, installed service registration, real capture devices, or real user state. The target is evaluated against the complete Linux-instrumented Slint-independent `snm-app` library scope.

<!-- COV10-RESULTS:END -->

COV10 external verification passed at `2027-01-02T15:42:07+01:00`. Formatting, workspace checking, workspace tests (aggregate 1857 passed/0 failed/14 ignored/0 measured/133 filtered across 36 sections), the release build (7m01s), Python compile checks, the permanent TORG06 static layout gate, the serial `snm-app-lib` instrumented measurement, and the 90% result gate all passed; the Windows `snm-fw` compile-only cross-check was correctly skipped because no firewall/core/daemon production source changed. During the instrumented library run the feature-off `snm-app` unit harness ran 1104 tests with 1097 passed and 7 ignored, followed by the catalog-builder and crate integration harnesses without failure. The verification history is fail-closed and honest: the first attempt did not compile because two scorecard-context fixture fields no longer matched the relocated structure, the second failed `catalog_collection_queries_expose_sources_domain_suffixes_and_entry_domains` and `dedupe_gateways_orders_by_metric_address_and_interface_then_removes_duplicates`, and the first complete measurement correctly failed the row gate at 88.92% before the remaining behavioral coverage was added. One operating-system neighbour/gateway reader test is host-state-dependent shape evidence only when the host returns rows; it is not positive LAN inventory, privileged capture, or kernel enforcement proof. These measurements are Linux x86_64 evidence only, function execution is not complete line/branch proof, and no Windows/macOS/FreeBSD runtime or test-execution coverage is claimed.


## COV11 snm-app binary-module residual final record

COV11 completes the owner-instructed 90% series for the `snm-app` binary-module scope. The queue row's displayed 86.40%/2280-function baseline is the stale pre-TORG COV07-era figure. The like-for-like immediate pre-COV11 baseline is the established llvm-cov production-source measurement **1836/2146 functions (85.55%)**; that denominator correction is measurement accounting established before this row, not a COV11 exclusion.

The row extends the existing COV05 headless harness in `tests/unit/snm-app/cov05_tests.rs`, which runs the real `crate::main()` under the deterministic headless Slint software platform. New exercised behavior includes tray command forwarding and popover interaction paths, firewall device-rule/catalog-destination/allow-blocked/export-ordering and TLS consent/canonicalization/LAN-port/scope-id paths, Assistant catalog-DNS metadata/prefill/adjust-action paths, intelligence-map GeoIP enrichment with real bundled MMDB fixtures plus country-row/group-detail/cloud-app detail presentations, chart hover nearest-sample selection, child-row and detail-identifier extraction, Assistant reset/clear confirmation timing, LAN discovery/device interface and firewall-rule filter closures, embedded/bundled feed decoding and seeding, the icon-report scan path, cloud-application key resolution, catalog-matched favorite rendering, RFC1918 LAN endpoint rows, and real HTTP response/header/cache behavior through the deterministic in-process loopback server. Download success behavior is exercised only against that harness-owned loopback listener; external network access stays blocked by the offline fixture.

The only production-source changes outside test files are the offline-fixture seam in `main.rs`/`feed_config.rs`/`security_feeds.rs` and crate-internal visibility widening of three tray overlay painters. The pre-existing `cfg(test)` offline download block now keeps loopback URLs reachable so the genuine ureq response, ETag/Last-Modified cache, and body-parsing path executes against harness-controlled content. Non-test builds are byte-identical in behavior because the `cfg(not(test))` variant is unchanged (`false`); the painter widening does not change callable behavior or public crate API. No user-visible behavior, daemon/IPC protocol, Slint markup, schema, dependency, thread cadence, or enforcement semantics is intentionally changed.

Network-download thread success paths for the built-in threat/adblock feed constants remain uncovered because those URLs are fixed external constants and the harness correctly refuses external connectivity; X11/ksni host-integration internals without a display remain documented platform gaps. Implementation-phase verification was limited to formatting and static layout validation because instrumented measurement is external-phase work; final external measurement has now completed as recorded below. `.devin/verify-task.sh` runs the lightweight TORG06 static layout gate, refreshes only the `snm-app-binary` LLVM measurement after the implementation agent exits, and then runs `.devin/check-cov11-coverage.py`; that gate reuses the established production-source aggregation, rewrites the marked result block below with exact before/after numbers, reports denominator changes explicitly, and fails below 90.00% function coverage.

External verification exposed a build-memory failure before any COV11 measurement result: cargo-llvm-cov's rustc wrapper instruments every workspace member, including the generated `snm-app-ui` crate even though that generated scope is excluded from the product target. While running in the external verification scope (cgroup peak 3,999 MiB), the kernel killed the unoptimized instrumented UI rustc codegen process at 3,961,384 KiB anonymous RSS. The repair does not remove the UI package from measurement, lower the required binary-module denominator, disable instrumentation, or change production runtime code. It adds the measurement-only `coverage-app-binary` Cargo profile: the `snm-app` product binary remains at the ordinary unoptimized non-release settings with the same 256-codegen-unit test partitioning, while only the compiler-generated `snm-app-ui` dependency uses `opt-level = "z"` and 1024 codegen units. Generated UI remains instrumented and reported as the already-documented excluded honesty scope; the optimization is confined to that generated dependency because its coverage is not a product-behavior target. The measurement hygiene wrapper now cleans both the default profile artifacts and the named custom-profile artifacts because Cargo's default workspace clean does not remove the latter; this prevents stale objects from either layout from entering cargo-llvm-cov's target-directory scan. The required `snm-app` binary-module scope continues to be measured from the unoptimized instrumented binary test target.

<!-- COV11-RESULTS:START -->

External COV11 coverage measurement:

- `snm-app` binary-module target: before 1836/2146 (85.55%), after 1946/2147 (90.64%), delta +110 executed functions.
  Note: instrumented function count changed from 2146 to 2147; inspect the current diff before interpreting the delta.

No additional manual exclusion was applied to any function present in the Linux-instrumented denominator. The before number is the immediate pre-COV11 production-source measurement; the stale pre-TORG COV07-era figure is documented only to explain the queue's original 86.40% baseline label and is not used as a COV11 exclusion. Target-specific Windows/macOS implementation branches absent from Linux coverage objects remain documented platform gaps rather than claimed runtime coverage. UI, firewall, adblock, TLS, tray, details, feed, and worker behavior is counted through the COV05 headless harness with deterministic loopback, isolated-file, synthetic-fixture, absent-daemon, or explicitly non-public inputs; tests do not mutate the host firewall, system DNS, installed service registration, real capture devices, or real user state. The target is evaluated against the complete Linux-instrumented `snm-app` binary-module scope.

<!-- COV11-RESULTS:END -->

COV11 external verification passed at `2027-01-02T19:41:46+01:00`. Formatting, workspace checking (0.96s), workspace tests (aggregate 1857 passed/0 failed/14 ignored/0 measured/133 filtered across 36 sections), the release build (0.96s), Python compile checks, the permanent TORG06 static layout gate, the serial `snm-app-binary` instrumented measurement, and the 90% result gate all passed; the Windows `snm-fw` compile-only cross-check was correctly skipped because no firewall/core/daemon production source changed. During the instrumented run the monolithic binary harness ran 97 tests with 97 passed/0 failed. The verification history is fail-closed and honest: the first workspace-test attempt did not compile because new fixtures used the unavailable `LruCache::put` API; the second complete attempt failed `tray::tests::scorecard_review_state_is_bounded_to_visibility_and_count` because global tray state was not reset deterministically; the third measurement was terminated when unoptimized instrumented generated-UI rustc codegen hit the 4 GiB cgroup ceiling; the final complete run passed after those fixture repairs and the measurement-only `coverage-app-binary` profile repair. The instrumented denominator changed from 2146 to 2147 because the test-only offline-download seam helper is compiled in the binary-module source scope; this is disclosed rather than treated as an exclusion. These measurements are Linux x86_64 evidence only, loopback/headless evidence is not real desktop tray, privileged capture, external-network download, or kernel-enforcement proof, function execution is not complete line/branch proof, and no Windows/macOS/FreeBSD runtime or test-execution coverage is claimed.


## COV12 90% final-gate implementation record

COV12 changes development-time coverage automation and documentation only; no product Rust source, runtime behavior, dependency, schema, UI/help/status text, network activity, daemon protocol, release version, tag, or platform-support claim is intentionally changed. The owner-visible metric remains LLVM function execution at least once per required scope. `.devin/coverage-final.py` now sets `THRESHOLD_PERCENT = 90`, so `.devin/check-coverage.sh`, `.devin/quality-gate.sh`, and the generated final report all enforce at least 90% in `snm-core`, `snm-ipc`, `snm-dns`, `snm-fw`, `snm-daemon`, the Slint-independent `snm-app` library target, and the private `snm-app` binary modules.

The gate logic is directly self-tested without needing a destructive or fake measurement: exact 90/100 synthetic coverage passes, 89/100 fails and names the required 90.00% threshold, the excluded generated-UI row still does not enforce the product target, and the Gherkin minimum regression check remains active. External COV12 verification runs this dependency-free `--self-test` before the heavyweight measurement. This tests the real `gate_failures` implementation used by both report generation and `--check` rather than a copied threshold comparison.

`docs/coverage-final-report.md` is regenerated rather than hand-edited. Its before/after table now distinguishes the fixed COV00 provenance baseline from the like-for-like post-TORG06 measurement immediately before COV08. That 90%-series baseline is required for honest comparison because relocating tests out of production files changed LLVM numerator/denominator accounting; raw COV00 deltas otherwise mix behavior improvement with test-location accounting. The current table records the COV08-COV11 after values and per-series denominator drift, including the disclosed `snm-fw` 313→321 and `snm-app` binary 2146→2147 changes. The established generated-UI and utility-binary exclusions are unchanged, the test-harness exclusion remains explicit, and COV12 adds no production-function exclusion.

Implementation-phase verification was intentionally limited to Python syntax/self-test execution and regeneration of the report from the already existing ignored LLVM JSON artifacts produced by the completed COV08-COV11/TORG06 measurements. The canonical complete seven-scope instrumented measurement was deferred to external verification through `.devin/check-coverage.sh`; no implementation agent may run that memory-heavy measurement inside its own cgroup.

COV12 external verification passed at `2027-01-02T20:15:26+01:00`. Formatting and workspace checking passed (`cargo check --workspace` in 1.15s); ordinary workspace tests, the Windows `snm-fw` cross-check, and the release build were correctly skipped because the row changes no Rust/Cargo product source or tests. Python compilation, the dependency-free final-gate self-test, the permanent TORG06 static layout gate, executable/wiring/report checks, the complete seven-scope `.devin/check-coverage.sh` measurement, and the final report fingerprint/gate check all passed. Final required measurements are `snm-core` 314/324 (96.91%), `snm-ipc` 14/15 (93.33%), `snm-dns` 245/267 (91.76%), `snm-fw` 290/321 (90.34%), `snm-daemon` 797/874 (91.19%), the Slint-independent `snm-app` library 3715/4098 (90.65%), and private `snm-app` binary modules 1946/2147 (90.64%); generated `snm-app-ui` is 2/2 (100.00%) but remains excluded, and the Gherkin count is 22 scenarios across 7 files. The verification cgroup peak was 4096 MiB. These are Linux x86_64 LLVM compile/test measurements only; they do not add Windows/macOS/FreeBSD runtime or test-execution evidence, do not prove complete line/branch coverage, and do not replace the dedicated static-analysis, leak/CPU, security, or final quality-gate rows.
