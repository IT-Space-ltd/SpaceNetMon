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
