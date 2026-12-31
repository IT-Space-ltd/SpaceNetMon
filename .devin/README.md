# SpaceNetMon autonomous task/quality automation

This directory contains a sequential command-line task queue modeled on the earlier Arktos/Abinova workflows, adapted to this Rust workspace and the user's constraints:

- one task at a time;
- no parallel builds, tests, agents, or quality checks;
- heavyweight commands run inside a user systemd scope with `MemoryMax=4G`;
- every completed task is committed and pushed;
- every task commit body must contain the complete description of what was done, including verification and caveats.

## Main files

- `SpaceNetMon-Task.md` — authoritative sequential task queue and detailed task specifications.
- `taskloop.sh` — picks the first pending/in-progress/verify/finalize row and drives its implementation, external verification, repair, and finalize phases strictly sequentially.
- `taskfile.sh` — flock-serialized row updater/reader. Agents must use it instead of editing table rows directly; it can also append new pending rows and detail sections when rebuilding the queue.
- `run-capped.sh` — fail-closed 4 GiB cgroup wrapper plus serializing build/test environment.
- `verify-task.sh` — external heavyweight verification runner. It starts only after implementation/repair agents exit, so rustc does not share a cgroup with agent memory; it logs exact commands/results under the ignored `verification/` directory. For QL06, QL07, QL08, and QL09 it delegates to their unconditional final sequences rather than the ordinary change-dependent subset. HF102 additionally runs the packaged-catalog/staged executable-relative harness, catalog consistency, focused Assistant/catalog regressions, playbook lint, and the lightweight Assistant review-panel smoke required for the 1.0.2 merge.
- `final-quality-gate.sh` — strict QL06 project-final validation: queue prerequisites, fmt/check/workspace tests, Windows cross-checks, TLS feature-on/feature-off checks, release build, all quality gates, explicit daemon/capture/firewall/DNS/LAN namespace tests, catalog consistency, reduced-width Scorecard GUI smoke, benchmarks, artifact sizes, and the QL06-FINAL.md evidence report for finalize review.
- `assistant-final-quality-gate.sh` — strict QL07 deterministic-Assistant final validation: runnable-row/no-model/documentation preflight, fmt/check/workspace tests, playbook lint and byte identity, focused Assistant tests, closeout/catalog consistency, available Windows/macOS compile checks, TLS feature on/off checks, release build, installer artifact/static packaging audit, staged Linux executable-relative catalog lookup, all quality gates, reduced-width Assistant panel/settings GUI smoke, Linux Xvfb Assistant budget harness, artifact sizes/test counts, and the QL07-FINAL.md audit report. Cross C/SDK toolchains that are unavailable on the host are recorded as explicit compile-evidence skips rather than passes.
- `check-assistant-final.py` — read-only QL07 preflight/artifact auditor for Assistant queue state, exact terminal owner-wording gaps, removed model/helper/dependency surfaces, archive marking, documentation consistency, coverage counts, platform packaging catalog/license assertions, no-model CI/packaging artifacts, and local release/payload sizes.
- `scorecard-network-final-quality-gate.sh` — strict QL08 Scorecard/Network graph final validation: prerequisite/protected-file preflight, fmt/check/workspace tests, playbook lint, focused scorecard/graph tests, release build, all quality gates through `quality-gate.sh`, both reduced-width GUI smokes, the populated 1000-row/500-node Xvfb scale harness, database-size accounting, protected card/weight/band evidence, platform caveats, and `QL08-FINAL.md`.
- `check-scorecard-network-final.py` — read-only QL08 preflight/artifact auditor for runnable-row state, QL09 remaining pending, exact approved playbook/golden hashes, exact score weight/band source hashes, documentation disclosure, benchmark opt-in wiring, populated row/node counts, memory/time fields, cap-aware network-device retention accounting, and SQLite growth shape.
- `post-completion-quality-gate.sh` — strict QL09 independent post-completion audit: queue/protected-file/security/optimization preflight, fmt/check/workspace tests, focused boundary tests, release build, all canonical quality gates through `quality-gate.sh`, the populated 1000-row/500-node scale harness, QL08-before/QL09-after timing and memory comparison, explicit deferred-optimization evidence, and `QL09-FINAL.md`.
- `check-post-completion-quality.py` — read-only QL09 preflight/comparison auditor for post-completion queue state, protected playbook/golden/weight/band hashes, focused security/boundary evidence, accidental network/process primitives in reviewed modules, optimization source invariants, verify-task wiring, benchmark opt-in state, and before/after populated measurement extraction.
- `QL09-IMPLEMENTATION-AUDIT.md` — implementation-phase focused security/resource/optimization notes frozen before heavyweight verification and reproduced by the external QL09 report so audit scope cannot be rewritten by later results.
- `gui-scorecard-network-scale.sh`, `gui-scorecard-network-scale.py`, and `scale_fixture.py` — isolated Xvfb populated-scale harness. It seeds only a throwaway data directory with 1000 synthetic connection-activity rows and 550 synthetic stored network-device rows; the device seed intentionally exceeds the centralized 512-device runtime inventory cap so saturation/eviction accounting is exercised. It uses real XTEST input/screenshots, collects opt-in benchmark timings plus whole-process memory, checkpoints the throwaway SQLite files, and never touches the user data directory.
- `test-daemon-netns.sh` — final-gate runner that executes every `netns_*` daemon integration test in its own user/network namespace; missing namespace support is a failure in this final context.
- `gui-smoke-scorecard.sh` — isolated Xvfb release-GUI smoke harness that forces the minimum 1280x720 window, clicks the Scorecard tab through XTEST, checks process/screenshot evidence, and retains PNG artifacts under the ignored verification directory for finalize review.
- `quality-gate.sh` — runs static, memory-leak, CPU/resource plus GUI scheduler-event, protection-enabled daemon wake-up, and security checks sequentially.
- `check-static.sh` — SonarLint-equivalent local Rust static analysis. SonarLint has no standalone local Rust CLI here, so clippy with warnings denied is enforced.
- `check-leaks.sh` — valgrind definite/indirect leak gate for support crates.
- `check-cpu.sh` — isolated Xvfb release-GUI steady-state idle CPU/RSS regression check with a bounded startup-quiescence boundary, plus Linux per-task schedstat steady-state wake-up budget and thread-name attribution.
- `measure-pf03-daemon-idle.sh`, `measure-pf04-tls-idle.sh`, and `measure-pf05-protection-idle.sh` — Linux daemon/TLS/protection wake-up measurement harnesses. The protection-enabled PF05-derived measurement is the enforced quality-gate regression oracle; the earlier harnesses remain focused diagnostics.
- `measure-pf06-gui-memory.sh` and `measure-pf07-startup.sh` — isolated Xvfb GUI memory/startup measurement harnesses using throwaway data directories. Their hotfix before/after comparison reports and immutable baseline directories were one-time release evidence, not portable 2.0 regression state. `measure-pf10-memory.sh` plus `analyze-pf10-memory.py` is the focused PF10 idle-memory/renderer/GeoIP harness and report updater; it requires local ignored DB-IP fixture input and must run only in external verification. `measure-pf11-optimization.sh`, `analyze-pf11-optimization.py`, `apply-pf11-selection.py`, and `check-pf11-final-size.py` form the PF11 release-profile pipeline: copied baseline/candidate source trees are measured without mutating the root manifest, the analyzer updates the report and makes a conservative per-package selection, and only then does external verification apply/rebuild/validate that selection. `measure-pf13-sqlite.sh`, `analyze-pf13-sqlite.py`, and `pf13-sqlite-bench/` form the standalone offline PF13 SQLite cache/optimize measurement pipeline; the harness uses synthetic production-shaped fixture data, does not link the application crates, and regenerates `PF13-SQLITE-CACHE.md` only during external verification. `check-pf14-split.py`, `measure-pf14-build.sh`, and `analyze-pf14-build.py` form the PF14 build-architecture pipeline: the checker proves byte-for-byte module reconstruction and requires main.rs to match the mechanical reconstruction plus exactly one reviewed non-behavioral clippy repair, and the copied-tree before/after harness measures targeted clean check, test compile, incremental check, release build, GNU time maximum RSS, raw cgroup peak behavior, and binary size before generating `PF14-BUILD-ARCHITECTURE.md` during external verification.
- `pf15-qos-probe/` and `check-pf15-macos-energy.py` — PF15 lightweight compile/source/documentation probe. The probe deliberately stays outside the workspace, pins the root lockfile's exact `libc` version, includes the real `crates/snm-app/src/control.rs`, and lets external verification run the Linux worker-priority regression plus a pure-Rust `x86_64-apple-darwin` typecheck without compiling `snm-app`/`snm-app-ui` or requiring a Darwin C SDK. Full `snm-app` macOS checking remains conditional in `verify-task.sh` and is an explicit evidence skip when no Darwin cross C compiler/SDK driver exists.
- `mac11-capture-probe/` — MAC11 lightweight compile/test probe. It deliberately stays outside the workspace, includes the real `crates/snm-app/src/control.rs` and `crates/snm-app/src/capture.rs` with only the capture-shaped `Connection` model needed by that module, and lets external verification run Linux capture tests plus pure-Rust `x86_64-apple-darwin` typechecks without compiling `snm-app`/`snm-app-ui` or requiring a Darwin C SDK. It is compile evidence only, not macOS runtime validation.
- `test-capture-netns.sh` — isolated loopback high-rate capture correctness regression harness with passive-DNS/SNI correlation checks.
- `test-pf03-daemon-netns.sh` — focused regression runner for the two daemon maintenance/process-lifetime namespace tests affected by event-driven maintenance; the final gate's all-netns runner remains authoritative.
- `check-catalog-final.sh` — read-only cumulative catalog source/artifact/checksum/coverage/documentation consistency gate.
- `check-cat01-relations.py` — read-only CAT01 artifact gate that recomputes the deterministic process-to-domain auto-link multiset, validates relation target kinds/duplicates/self links, and requires at least 100 linked process entries.
- `check-cat02-linked-suppression.py` — read-only CAT02 boundary gate proving linked-service matches are reduced to a boolean fact, consumed only by the PB-C01/PB-C06 suppress-only evaluator, omitted from broad fact snapshots, documented, and kept out of protected playbook/golden files.
- `check-cat03-expected-domains.py` — read-only CAT03 source/evidence gate that reproduces the 254-entry pre-CAT03 SQLite gap query from the immutable pre-CAT03 commit catalog, validates batch/skip coverage and exact expected-domain row shape/order/counts, and requires the CAT03 report boundary evidence.
- `check-cat04-location-hints.py` — read-only CAT04 source/evidence gate that validates the 254-entry install-location target snapshot, exact pre-CAT04 row preservation, six frozen batch manifests, Debian/vendor evidence references, skipped-list shape, generated SQLite count, and CAT04 report boundary/budget evidence.
- `check-cat05-profile-facts.py` — read-only CAT05 source/evidence gate that validates the 426-entry profile target snapshot, exact pre-CAT05 row preservation, nine frozen batch manifests, background/if_blocked/dual_use counts and unpopulated coverage, generated SQLite profile count, and CAT05 report boundary evidence.
- `check-cat06-identifiers.py` — read-only CAT06 source/evidence gate that reproduces the 544-entry overlapping identifier target snapshot from frozen pre-CAT06 identifier rows plus the unchanged process/alias inventory, validates exact pre-row preservation, twelve frozen batch manifests, Linux/macOS/Windows evidence shape, collision/protected-path rules, coverage rows, unresolved skip outcomes, generated SQLite rows, and CAT06 documentation/runtime wiring.
- `check-cat07-new-entries.py` — read-only CAT07 source/evidence gate that validates exact pre-CAT07 row preservation, twelve frozen batch manifests of 50 entry rows each plus the sparse evidence-backed alias rows, the 250 Windows/150 macOS/200 Linux distribution, identifier evidence pins, exact owned-executable alias evidence, collision/protected-path rules, target and skip outcomes, generated SQLite row counts and size budget, builder alias-bound wiring, verification wiring, and CAT07 documentation.
- `check-cat09-publisher-profiles.py` — read-only CAT09 schema/data/boundary gate that validates publisher-key normalization, canonical-name/key consistency, suffix/purpose/source rules plus correspondence to normalized core-entry publishers, exact schema-6 artifact table shape and row multisets, read-side checksum/compat/accessor wiring, at least 20 tested normalization forms, documentation, and the no-UI/no-decision-input boundary.
- `check-cat10-bulk-import.py` — read-only CAT10 bulk-import gate that validates the frozen 45-row winget batch, exact evidence/coverage/skipped manifests, provenance-versus-runtime identifier separation, MIT license payload and notice, hand-written-project collision precedence, generated template text, exact artifact counts, unchanged CC BY-SA content, verification wiring, and documentation boundaries.
- `catalog-semantic-hash.py` — order-independent semantic catalog snapshot/compare helper. It is the honest builder-reproducibility audit because SQLite bytes, numeric row ids/insertion order, and build metadata are layout details rather than logical catalog content; embedded checksums remain corruption validation but can be row-order sensitive.
- `check-cb07-closeout.sh` — read-only security/network catalog closeout gate composing the cumulative and immutable CB01j/CB01k/CB01l reconciliation gates with exact schema-4 counts, license/packaging evidence, semantic fingerprints, duplicate/conflict accounting, skipped-item documentation, and report-only threat-feed consistency. It is frozen CB07/schema-4 row evidence, not a forward-compatible current-artifact gate after later additive schema rows. CB07 external verification runs it after a semantic snapshot/rebuild/compare sequence.
- `check-security.sh` — cargo audit, cargo deny, and committed-secret scan.
- `check-mac00-ci.py` — read-only MAC00 static gate for the every-push GitHub Actions macOS job contract, including command order, SHA-256 checkout settings, shared Linux/macOS cache and timeout parity, HANDOVER wording, and `docs/macos-ci.md` coverage.
- `check-mac00-fix01.py` — read-only MAC00-fix01 static gate proving the LAN listener remains nonblocking while ACL-accepted client sockets are restored to blocking mode before CONNECT/tunnel handoff, restoration failure stays fail-closed, focused coverage exists, and documentation/verify wiring is present.
- `check-mac00-fix03.py` — read-only MAC00-fix03 static gate proving the ordinary explicit/transparent proxy listeners remain nonblocking while accepted client sockets are restored to blocking mode before request parsing or tunnel handoff, restoration failure stays fail-closed, focused coverage exists, and documentation/verify wiring is present.
- `check-mac02-capture-token.py` — read-only MAC02 static gate for the capture-helper protocol-version-2 token file, raw-token-first handshake, fail-closed blocking-mode restoration before timeout setup, rejection behavior, command-line quoting, focused Linux-testable coverage, documentation, and verify wiring.
- `check-mac05-qos.py` — read-only MAC05 static gate for the small macOS QoS hook, exact Utility/Background worker wiring, unchanged Linux/non-macOS behavior, unmeasured-energy documentation boundaries, macOS CI compile-gate presence, and verify wiring.
- `check-mac08-signing.py` — read-only MAC08 static gate for the exact frozen unsigned-macOS README section, release-workflow YAML syntax, ad-hoc signing order without `--deep`, strict bundle verification, absence of Developer-ID/notarization machinery, documentation, and verify wiring.
- `check-mac10-metadata.py` — read-only MAC10 static gate for macOS bundle category/copyright metadata, Info.plist/application-crate/NSIS version consistency, unchanged regular-Dock behavior evidence, release-workflow validation, self-tested parsers, documentation, and verify wiring.
- `check-mac11-capture-buffer.py` — read-only MAC11 static gate for the injected macOS capture activation configuration, exact 2 MiB pre-activation buffer request, unchanged non-macOS open shape, fail-closed inactive-handle cleanup, compile probe, WM02 M-12 live-packet/zero-drop documentation, no-measurement boundary, and verify wiring.
- `WORKLOG.md` — one-line completion log maintained by task agents.

## Running the loop

```bash
./.devin/taskloop.sh --once       # one task, then stop
./.devin/taskloop.sh --all        # strictly sequential tasks until queue exhaustion
./.devin/taskloop.sh --dry-run    # show the selected task/prompt without changing state
```

Start the loop directly, not inside `run-capped.sh`: the loop itself creates one capped scope for each agent/verification phase. Wrapping the whole loop would make nested invocations share the outer scope and would defeat both phase memory separation and named-scope OOM detection.

The default agent command is:

```bash
devin --model swe-2-1-medium --process-model in-process --permission-mode dangerous --respect-workspace-trust=false --print --
```

Override it when needed:

```bash
SNM_AGENT_CMD="devin --process-model in-process --permission-mode smart --respect-workspace-trust=false --print --" ./.devin/taskloop.sh --once
```

`SNM_AGENT_CMD` is whitespace-split as a command prefix and the generated prompt is passed as one final argument. No shell evaluation is used.

Each agent systemd scope is named `snm-task-<ID>-<phase>-<pid>-<launch>`; verification scopes are named `snm-verify-<ID>-<pid>-<round>`. If the user journal records `oom-kill`/OOM-killer termination for that scope, the task loop automatically restarts the same row. It performs up to three memory restarts by default to avoid an unbounded failure loop; override with `SNM_MEMORY_RESTART_LIMIT`. Ordinary non-memory agent failures are not retried automatically.

If `devin` is not on PATH, the loop automatically uses the Devin CLI bundled with Devin Desktop at `/usr/share/devin-desktop/resources/app/extensions/windsurf/devin/bin/devin` when present. `--model swe-2-1-medium` pins the required SWE-2.1 Medium engine explicitly. `--process-model in-process` is mandatory in the default command so the agent does not delegate work to an uncapped background daemon. `--respect-workspace-trust=false` is scoped to each noninteractive invocation because print mode cannot answer the workspace-trust prompt; it does not change global CLI configuration.

## Terminal row states

`verify` means implementation is ready for the external verification phase. `finalize` means verification passed and the final review/commit phase is pending. A finalize review may honestly return the row to `in_progress` when it finds a substantive missing requirement; the loop then resumes implementation rather than treating that as a workflow failure. `done` means implementation and verification are complete. `blocked` means the task could not be completed in this environment. `blocked-manual` means the implementation artifacts (for example a validation checklist) are complete and committed, but a human must perform the remaining runtime validation on real Windows/macOS hardware. The loop treats `done`, `blocked`, and `blocked-manual` as terminal for the current row and continues with later rows.

## Quality gates

Run the component quality sequence only after requirement tasks:

```bash
./.devin/quality-gate.sh
```

QL06 must not be reduced to that component sequence: its external verification runs `./.devin/final-quality-gate.sh` in strict QL06 mode, which includes the component quality gates plus the full final continuation audit described above.

Individual checks:

```bash
./.devin/check-static.sh
./.devin/check-leaks.sh
./.devin/check-cpu.sh
./.devin/check-security.sh
```

Reports are written to `STATIC.md`, `LEAKS.md`, `CPU.md`, and `SECURITY.md` in this directory.

Generated prompts, logs, lock files, leak logs, and local `.devin/task-inputs/` copies are ephemeral and intentionally ignored by git.

## Memory/parallelism contract

`run-capped.sh` uses `systemd-run --user --scope -p MemoryMax=4G` and fails closed if user scopes cannot enforce the limit. It also sets `CARGO_BUILD_JOBS=1`, `CARGO_NET_CONCURRENCY=1`, `MAKEFLAGS=-j1`, `RAYON_NUM_THREADS=1`, and `TOKIO_WORKER_THREADS=1`. Nested invocations detect the active cap and execute directly inside the same cgroup, preventing a child `systemd-run` sibling scope from escaping the total task budget. Do not bypass this wrapper for heavyweight work.

The workspace test profile sets `debug = 0`. Measurements during the SC03 investigation showed the large Slint GUI test binary reaching about 3.8 GiB RSS with full debug info and approximately 3.3 GiB peak anonymous cgroup memory with test debug info disabled in a clean verification scope. Line-table debug info still put total cgroup peak immediately against the 4 GiB ceiling. Cargo builds ordinary library dependencies of test targets with the dev profile, so `profile.dev.package.snm-app-ui` and `profile.test.package.snm-app-ui` disable debug info, incremental compilation, debug assertions, and overflow checks for the generated UI crate; incremental dep-graph/query-cache state for that crate had already grown to hundreds of MiB and contributed to cgroup-OOM test compilation. `profile.test.package.snm-app` likewise disables incremental compilation for the monolithic GUI test target because MAC03b external verification showed that the workspace test compile has no 4 GiB cgroup slack; this avoids adding incremental query-cache pressure on that target. All three non-incremental GUI/UI package profiles explicitly set `codegen-units = 256`: non-incremental rustc otherwise uses 16 much larger units, and the MAC03b failure was a single UI rustc killed while optimizing `cgu.00` at 4,066,180 KiB anonymous RSS. The finer partitioning restores the small-unit shape previously associated with incremental dev/test compilation without restoring its dep-graph/query-cache memory. MERGE01 showed that this alone no longer leaves headroom (a UI rustc died in `opt cgu.000` at 4,065,196 KiB anonymous RSS), so `ui.rs` also keeps the large Settings tab in a separate non-exported `SettingsTab` Slint subcomponent instead of flattening that markup into the root `AppWindow` codegen unit. The `snm-app-ui` target also sets `test = false` and `doctest = false` because it deliberately contains no unit tests or doctests: NGX02 kernel evidence showed the otherwise empty libtest harness compiling the entire Slint expansion a second time until one rustc process reached 4,059,064 KiB anonymous RSS. The ordinary library dependency and release builds still validate the same generated code. Do not restore UI tests/doctests, debug/incremental state, generated-UI debug assertions/overflow checks, or snm-app test incremental state without a fresh anonymous-memory measurement. A future ME01 subtask explicitly evaluates reducing/splitting the large Slint UI compile further. Until then, implementation/repair/finalize agents must not run any cargo command that compiles `snm-app` or `snm-app-ui`; IC03 showed even check-only Slint UI rustc processes reaching about 3.9 GiB anonymous memory, leaving no safe headroom for an agent in the same 4 GiB scope.
