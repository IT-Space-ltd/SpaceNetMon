# QL09 independent post-completion quality, security, resource, and optimization audit

- started: 2026-12-24T07:06:46+01:00
- host: Linux 7.0.0-44-generic x86_64 GNU/Linux
- rustc: rustc 1.99.0 (b940084d7 2026-09-28)
- cargo: cargo 1.99.0 (5f94df478 2026-08-27)
- memory/parallelism: .devin/run-capped.sh with SNM_MEMORY_LIMIT=4G, CARGO_BUILD_JOBS=1, RUST_TEST_THREADS=1 for workspace tests, strictly sequential steps
- scope: second independent audit after QL08 covering DT15/DT16, SX01-SX07, NGX01-NGX04, and their UI integration; not a repeat claim of QL08 evidence

## Step results

| Step | Result | Seconds |
|---|---:|---:|
| QL09 queue/security/optimization preflight | PASS | 0 |
| cargo fmt --check | PASS | 1 |
| cargo check --workspace | PASS | 1 |
| cargo test --workspace --no-fail-fast | PASS | 78 |
| focused Scorecard tests | PASS | 3 |
| focused Network graph tests | PASS | 1 |
| focused Assistant boundary tests | PASS | 0 |
| cargo build --release | PASS | 204 |
| .devin/quality-gate.sh (static/leak/CPU/PF05/security) | PASS | 453 |
| populated Scorecard/Network graph scale harness | PASS | 16 |
| populated scale artifact validation | PASS | 0 |
| QL08/QL09 before-after comparison | PASS | 0 |

## Exact command coverage

The step table above records exact externally executed commands and their results. In particular:

- code quality/static analysis: `cargo fmt --check`, `cargo check --workspace`, `cargo test --workspace --no-fail-fast`, and `.devin/check-static.sh` (inside the canonical quality gate);
- security: `.devin/check-security.sh` (inside the canonical quality gate) plus the focused implementation review reproduced below and the queue/security preflight source invariants;
- memory leaks/lifetime growth: `.devin/check-leaks.sh` plus populated whole-process memory deltas and bounded-cache review;
- CPU/resource use: `.devin/check-cpu.sh`, the inherited PF05 daemon-idle measurement, populated graph/scorecard timing evidence, and continuous-work review;
- optimization: before/after populated measurements for the implemented low-risk clone/query elimination, plus explicit deferred ideas.

## Workspace test-count summary

aggregate across 23 test targets: 1128 passed, 0 failed, 8 ignored, 0 measured, 95 filtered out

## Quality-gate component results

- static analysis component: - result: PASS
- memory leak component package rows:       4 - result: PASS;
- CPU/resource component: - result: PASS
- dependency/security component: - result: PASS
- full component logs/reports: `.devin/STATIC.md`, `.devin/LEAKS.md`, `.devin/CPU.md`, `.devin/SECURITY.md`, and `.devin/verification/ql09-steps/`

## QL08-to-QL09 optimization comparison

| Measurement | QL08 before | QL09 after | Delta |
|---|---:|---:|---:|
| Scorecard scoring worker time | 102.960 ms | 101.692 ms | -1.268 ms (-1.2%) |
| Scorecard warm table-model rebuild | 5.164 ms | 3.108 ms | -2.056 ms (-39.8%) |
| Network graph layout worker time | 5.597 ms | 2.741 ms | -2.856 ms (-51.0%) |
| Network graph populated update mean | 2.700 ms | 2.215 ms | -0.485 ms (-18.0%) |

| Memory measurement (whole process, not allocator-exact) | QL08 before | QL09 after | Delta |
|---|---:|---:|---:|
| Scorecard RSS delta | 2200 KiB | 5432 KiB | +3232 KiB (+146.9%) |
| Scorecard HWM delta | 2200 KiB | 1936 KiB | -264 KiB (-12.0%) |
| Scorecard anonymous RSS delta | 3972 KiB | 5432 KiB | +1460 KiB (+36.8%) |
| Network graph RSS delta | 19588 KiB | 10628 KiB | -8960 KiB (-45.7%) |
| Network graph HWM delta | 15380 KiB | 20952 KiB | +5572 KiB (+36.2%) |
| Network graph anonymous RSS delta | 19216 KiB | 10332 KiB | -8884 KiB (-46.2%) |

Comparison boundary: QL08 and QL09 rows come from the same synthetic offline harness but separate application runs. They are not controlled microbenchmarks; small differences may be host/ambient noise. The removed deep-clone and per-item-SQLite query counts are static bounded benefits independent of timing noise.

## Populated scale harness X11 evidence

```text
window viewable for initial show: map_state=2 after 0.20s
window title: Space Net Monitor
window geometry: 1280x720+0+0
Slint post-render notifier available: True
window viewable for 01-overview-before-scale capture: map_state=2 after 0.00s
screenshot: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql09-scale/01-overview-before-scale.png colors=1143 mean_rgb=(25.36, 60.82, 75.68)
click target: root 950,73 (window-relative 950,73, initial Scorecard population)
raw injected input observed: RawMotion,RawButtonPress,RawButtonRelease
initial fixture population: scorecard worker items=1011 duration_ms=101.692 ; table rows=1000 duration_ms=959.22
window viewable for 02-scorecard-initial-1000-rows capture: map_state=2 after 0.00s
screenshot: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql09-scale/02-scorecard-initial-1000-rows.png colors=1117 mean_rgb=(23.86, 59.83, 74.64)
click target: root 65,73 (window-relative 65,73, hide Scorecard before return measurement)
raw injected input observed: RawMotion,RawButtonPress,RawButtonRelease
scorecard hidden invalidation rows=0 duration_ms=0.257
click target: root 950,73 (window-relative 950,73, measured Scorecard 1000-row reopen)
raw injected input observed: RawMotion,RawButtonPress,RawButtonRelease
window viewable for 03-scorecard-return-1000-rows capture: map_state=2 after 0.00s
screenshot: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql09-scale/03-scorecard-return-1000-rows.png colors=1475 mean_rgb=(28.97, 64.99, 79.28)
scorecard initial/reopen content similarity: 0.8918 pixels within threshold
scorecard reopen worker items=1011 duration_ms=118.883
click target: root 65,73 (window-relative 65,73, hide Scorecard before Network graph measurement)
raw injected input observed: RawMotion,RawButtonPress,RawButtonRelease
click target: root 275,73 (window-relative 275,73, measured Network graph 500-node open)
raw injected input observed: RawMotion,RawButtonPress,RawButtonRelease
window viewable for 04-network-graph-500-nodes capture: map_state=2 after 0.00s
screenshot: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql09-scale/04-network-graph-500-nodes.png colors=2714 mean_rgb=(28.49, 63.46, 77.6)
network graph scale: layout nodes=500 duration_ms=2.741 ; updates=1 mean_ms=2.215 max_ms=2.215
scorecard scale: rows=1000 rebuild_ms=3.108 click_to_model_upper_ms=152.988 click_to_visible_upper_ms=159.236 post_update_frame_upper_ms=153.65833300165832
database network-device retention: seeded=550 final_total=512 capacity=512 fixture_retained=504 fixture_not_retained_after_cap=46 ambient_or_this_computer=8
process: measured intentionally after populated captures; pid 1871212 terminated before final SQLite checkpoint
fixture: 1000 synthetic connection-activity rows and 550 synthetic stored network-device rows in isolated data directory; the device seed intentionally exceeds the centralized 512-device runtime inventory cap so cap saturation is exercised, and first-run GeoIP download plus bundled threat-feed seeding are suppressed only there
```

## Release artifact identity

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| target/release/spacenetmon | 52113912 | 665f7df5eefb188a8e3da5892bd6f5aa00d1df79f92fac205e1211b24c341625 |
| target/release/spacenetmond | 6617704 | a865f863691284e80c9998f3c926a26cdadd2e7c2ff54117e9822f854f32e8cf |

## Implementation-phase focused audit and optimization rationale

The following implementation-agent audit notes were frozen before heavyweight
verification and are reproduced verbatim so the external results cannot rewrite
the review scope or caveats:

```markdown
# QL09 implementation-phase independent audit notes

Date: 2026-12-24

This file is the implementation agent's read-only audit evidence. It does not
claim heavyweight verification results; `.devin/post-completion-quality-gate.sh`
must run those commands externally and write `.devin/QL09-FINAL.md`.

## Scope and method

Reviewed the SX01-SX07, NGX01-NGX04, DT15, and DT16 implementation areas:
`scorecard/` store/model/history/export/presentation glue, `network/` graph
layout/filter/info/expansion/device-section projections, `assistant/` fact
collection/review/catalog/baseline-purpose glue, and the per-second UI integration
in `main.rs`. The review looked specifically for untrusted-string handling,
SQL/CSV injection boundaries, local-data privacy, accidental network access,
decision-boundary violations, lifetime/cache growth, continuous CPU work,
per-row/per-node allocation, repeated catalog lookups, and repeated SQLite work.

## Focused security review

- Untrusted network/application strings are bounded and control characters are
  removed before persistence or display. `store.rs` caps network names at 253
  bytes and has a hostile SQL-like name regression test proving values remain
  bound parameters rather than executable SQL. Assistant display facts use
  `sanitize_fact_text` with whitespace collapse, control removal, a 256-character
  cap, and explicit ellipsis truncation. Graph expansion and device-detail
  projections use their own bounded/sanitized display paths.
- SQL statements reviewed in the scorecard and Assistant stores use SQLite
  parameters for user-influenced values. The new QL09 batched history query
  generates only a fixed placeholder list (`?` repeated by chunk length); all
  item keys remain bound parameters and chunking stays below historical SQLite
  variable limits. No string interpolation of keys or values was introduced.
- Scorecard CSV export is explicitly user-initiated, capped at the presented
  1000 rows, RFC-4180 quotes cells containing separators/control lines, doubles
  embedded quotes, and prefixes spreadsheet-formula-leading cells with an
  apostrophe. Focused export tests cover formula-like input and row caps.
- Local-data privacy boundaries remain intact. Scorecard learning/history is
  local SQLite state, history writing is disabled when learning is off, rows are
  pruned to 30 days, and a regression test verifies learned scorecard rows do
  not enter the general history export. Export is an explicit local file action.
  Notification privacy still has separate name-hiding text.
- No accidental network access was found in the reviewed scorecard or Assistant
  modules: no HTTP client, socket connect, model download, cloud lookup, daemon
  schema change, or new polling path. The Assistant daemon-audit fact source is
  explicitly unavailable because no read-only IPC exists rather than reading
  privileged files directly. Pre-existing opt-in LAN discovery code is outside
  these feature rows and remains bounded/refuses public ranges.
- Decision boundaries remain intact. Schema-3/4/5 catalog additive facts,
  executable metadata, domain-purpose tags, active-now state, and confidence are
  copied only after scoring as review/display metadata. Existing focused tests
  assert those facts do not enter `ItemContext` or preference features. Scoped
  looks-fine marks remain suppressed while S01/S02 security evidence is active;
  item decisions and suspicious marks keep their documented precedence.
- Playbook rendering tests strip injected markdown/link syntax from untrusted
  fact text. Approval-protected card/golden bytes and score weight/band source
  files are outside this change and are re-hashed by the external preflight.

## Resource and continuous-work review

- Scorecard scoring is not a per-second loop: automatic runs are tab-opening,
  manual, graph-navigation, or 300-second visible/notification-driven events.
  Worker requests/results use bounded channels and newer requests are coalesced.
  The catalog is loaded once per worker lifetime; the compiled blacklist is
  shared and recompiled only when its database revision changes.
- The Scorecard UI table has a presentation cache key, releases decoded row
  models while hidden, caps rendered rows at 1000, and does not rebuild merely
  because the one-second UI tick fires when no input/state changed.
- Scorecard history writes are once per item per day and retention-pruned.
  Learned behavior rows have aggregate/retention caps, one prepared start-series
  statement is reused for point lookups, and database writes are batched in
  transactions rather than per live socket row.
- The Network graph performs no layout work while hidden. Layout signatures keep
  filters/presentation out of worker layout recalculation, physical devices are
  capped at 500 graph nodes, list rows at 500, and transient Internet expansion
  at 40 virtual nodes plus an explicit More marker. Automatic visible model
  refresh is collector-driven at most once per second.
- Graph hover text is built only on demand; per-second rows use cheaper badge
  state. Expansion reuses already completed Scorecard results and never starts
  scoring or persists virtual pins.
- Assistant review requests are coalesced on a bounded worker channel. Fact
  collectors and retained/presented findings have explicit caps, baseline
  destination/history retention is bounded, and maintenance is event/batch
  driven rather than a new timer. Item/device finding indexes operate on at most
  the bounded retained case set.
- Memory-leak coverage remains the existing Valgrind support-crate gate plus
  whole-process scale-harness memory deltas. Rust memory safety makes classical
  leaks unlikely; the highest-risk local growth paths reviewed here are caches
  and per-second cloned UI state.

## Low-risk optimizations implemented in this row

1. **Scorecard table presentation no longer deep-clones scored items.**
   Application rollups now retain item indexes/references and copy only the
   final bounded display fields after filtering. Previously both presentation
   modes cloned complete `ScoredItem` values (including connection details,
   history, context facts, and catalog vectors) before filtering, and the
   default Applications mode could clone every input row even when only one
   representative per application survived. The grouped destination text and
   filter semantics are unchanged, including the existing behavior that the
   presented `"N scored destinations"` text is searchable in Applications mode.
   A focused regression test covers that behavior.
2. **Scorecard history is batch-loaded.** One scoring run formerly performed
   one SQLite round trip per scored item merely to load 30-day history (up to
   1000 point queries in the saturated fixture). History is now loaded in
   parameterized chunks of at most 200 item keys, with a SQLite window-function
   rank enforcing the same latest-30-row SQL cap before in-memory grouping,
   while preserving the exact ascending/invalid-band semantics. A focused test
   exercises more than one chunk, duplicate/empty keys, parity with the
   single-item loader, and the invalid-band cap behavior.
3. **Catalog additive facts are borrowed from the per-run cache.** The cache
   still prevents repeated catalog lookups, but scoring no longer clones the
   complete additive-fact structure for every row that shares a catalog entry.
   Only the small fields actually copied into each `ScoredItem` are cloned as
   before; decision-boundary placement after scoring is unchanged.
4. **Network graph per-second model rebuilds borrow canonical state.** The
   visible graph update formerly cloned the complete network-device vector,
   layout result, expansion projection, device values in the id map, node id
   keys, gateway ids, remote-IP keys, and per-device traffic keys on every
   collector-driven refresh. It now borrows those structures and uses
   reference-keyed temporary maps. This preserves all rows/edges/filter dimming
   while removing clearly bounded deep-copy work at the 500-device/500-node cap.
5. **Scorecard row icon lookup metadata no longer clones app/exe/key strings.**
   The table rebuild uses borrowed references for its temporary item-key map;
   final Slint row fields still own their display strings exactly as before.

## Optimization ideas deliberately deferred

- `compute_layout` still clones/sorts device and member vectors inside the
  layout worker. This is bounded by 500 nodes, runs only when the layout input
  signature changes, and measured 5.597 ms in QL08; changing the public worker
  shape for this small off-UI cost was not worthwhile.
- Graph list sorting lowercases text inside comparators. Precomputing lowercase
  keys or changing Unicode comparison behavior would add duplicate row state or
  risk subtle ordering differences for a 500-row cap; deferred unless post-QL09
  measurements show it dominates.
- Scorecard filter evaluation lowercases fields per row/token. The table cache
  means this work occurs on actual filter/state changes rather than every tick;
  a prepared-filter redesign would be broader than justified here.
- Start-series loading reuses one prepared indexed statement for point lookups.
  Batching composite key pairs with SQLite row values could reduce round trips
  but has more compatibility/readability risk than the simple history `IN`
  batching and was not needed for a safe first optimization slice.
- Assistant item finding indexing can scan the bounded case set once per
  subject. Cases/findings are capped at 200 retained and 50 presented, so the
  absolute cost is small; the device fan-out path already uses a direct index.
- Repeated catalog purpose vectors remain cloned into `ScoredItem` because the
  item owns its metadata beyond the worker cache lifetime. Changing that to
  shared ownership would alter data-structure ownership broadly for limited gain.

## Before/after measurement plan

QL08 supplies the pre-optimization baseline from the same synthetic populated
harness: Scorecard worker 102.960 ms, warm table rebuild 5.164 ms, Scorecard
memory delta RSS 2200/HWM 2200/anonymous 3972 KiB; Network graph layout worker
5.597 ms, first populated update 3.813 ms, repeated update mean/max 2.700 ms,
and graph memory delta RSS 19588/HWM 15380/anonymous 19216 KiB.

The external QL09 gate must rerun the same populated harness and report
after-values next to these numbers. These are integrated whole-process,
same-host but separate-run measurements, not controlled microbenchmarks; small
differences can be host noise, while the removed clone/query counts are static
bounded benefits independent of timing noise.
```

## External preflight notes

```text
ql09-preflight: PASS
queue: QL09 is the only runnable row; DT15/DT16/SX01-SX07/NGX01-NGX04/QL08 are done
protected-files: approved playbook/golden bytes plus scorecard weight/band source hashes unchanged
network-access scan: no HTTP client, socket connect, or child-process primitive in reviewed scorecard/assistant/graph projection files
boundary tests: catalog/metadata decision exclusion, hostile SQL-like persistence, learned-export privacy, and spreadsheet guard evidence present
optimization invariants: reference-based table/graph presentation and batched scorecard history source shape present
```

## Remaining resource caveats and platform boundaries

- Linux compile/unit/Xvfb evidence only. QL09 does not claim Windows, macOS, or FreeBSD runtime validation, physical compositor behavior, physical heterogeneous-LAN behavior, or real tray/window-manager integration.
- Xvfb uses software rendering and no desktop window manager. Scale timing proves bounded work in this controlled harness, not hardware rendering or every interactive path.
- The Scorecard before/after table comparison uses the warm-reopen Rust table-model rebuild because that is the repeat-refresh path optimized in this row. The initial cold publication was 905.700 ms in QL08 and 959.22 ms in QL09 and also performs first-use icon/catalog/cache work, so it is separate X11 evidence rather than warm-path improvement or regression evidence. Network graph click-to-visible wall clock (2221.034 ms in QL09) is only a loose upper-bound visual-polling observation; the post-update rendered-frame callback (198.094 ms) and exact Rust-side model update are separate measurements.
- The scale fixture is synthetic/offline and saturated at 1000 Scorecard rows plus 500 displayed graph nodes. Whole-process memory includes allocator retention, GUI state, ambient host monitoring, catalog/icon state, and prior warmup; it is not allocator-exact feature attribution.
- QL08-before/QL09-after timing and memory rows are separate integrated runs, not controlled microbenchmarks. Small differences may be noise; the audit therefore also relies on the removed static work counts: eliminated full scored-item presentation clones, eliminated per-item history round trips (replaced by chunks of at most 200 keys), eliminated repeated additive-fact clones, and eliminated per-second deep clones of canonical graph state.
- Valgrind leak coverage remains support-crate unit-test coverage rather than full GUI/daemon Memcheck coverage; expanding it must remain sequential and inside the 4 GiB cgroup.
- Deferred optimization ideas and the reasons they were not taken are documented in the implementation audit above. No scoring weight, band threshold, approved card text, golden file, firewall behavior, dependency, polling timer, or network access changed.

## Completion

- finished: 2026-12-24T07:19:23+01:00
- elapsed seconds: 757
- cgroup memory peak while final gate was active: 3789 MiB
- result: PASS
