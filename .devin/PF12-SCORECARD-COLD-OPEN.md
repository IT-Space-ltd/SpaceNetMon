# PF12 Scorecard cold-open scale report

Result: **PASS**

## Measurement scope

The measurements come from the existing isolated synthetic/offline populated Linux Xvfb scale harness. Click-to-publication values are upper-bound wall-clock observations because the driver polls benchmark log lines and X11 rendering; they are not renderer-only timings. Memory is whole-process RSS/anonymous memory and includes allocator retention plus unrelated integrated application state.

## Historical before evidence

The PF12 queue input records cold first publication at about 906-959 ms. Existing PF10/QL08 harness artifacts recorded warm reopen click-to-model upper bounds around 151 ms with single-shot table-model construction around 3.6-5.2 ms. Baseline artifact status for this run: local pre-PF12 harness artifact: warm reopen upper 151.255 ms.

## Current cold-open evidence

- Initial first publication rows: 50
- Initial first click-to-model upper bound: 151.096 ms (target: under about 300 ms)
- Initial first chunk construction/publication: 4.629 ms
- Initial full click-to-model upper bound: 253.048 ms
- Initial scoring worker: 96.970 ms for 1010 scored items
- Worker phase attribution ms: `{"scorecard_warmup": 73.141, "scorecard_worker_activity": 2.2, "scorecard_worker_assistant_inputs": 0.505, "scorecard_worker_baseline_inputs": 0.026, "scorecard_worker_catalog_load": 73.093, "scorecard_worker_context_build": 36.478, "scorecard_worker_feedback_inputs": 1.649, "scorecard_worker_history_inputs": 0.745, "scorecard_worker_item_scoring": 51.275, "scorecard_worker_learning_inputs": 2.307, "scorecard_worker_preference": 0.029}`
- Catalog/Geo lookup attribution microseconds: `{"catalog_lookup_us": 31753, "geo_lookup_us": 0}`
- Table-row/model/render attribution is present in the harness benchmark log as `scorecard_table_logical_rows`, `scorecard_table_ui_rows`, `scorecard_model_publish`, `scorecard_table_update`, `render_notifier`, and `render_frame` metrics; cache decisions are logged as `scorecard_table_cache` hit/miss/input-change events.

## Warm reopen and chunk completion

- Reopen first publication rows: 50
- Reopen first click-to-model upper bound: 151.514 ms
- Reopen first chunk construction/publication: 0.291 ms
- Reopen full click-to-model upper bound: 152.003 ms
- Reopen final chunk construction/publication: 0.531 ms
- Chunk count/rows: 11 chunks, rows [50, 150, 250, 350, 450, 550, 650, 750, 850, 950, 1000]
- Chunk starts: [0, 50, 150, 250, 350, 450, 550, 650, 750, 850, 950]
- Per-chunk construction/publication ms: [0.291, 0.421, 0.405, 0.39, 0.412, 0.459, 0.472, 0.496, 0.521, 0.774, 0.531]
- Chunk construction/publication total/max: 5.172 ms / 0.774 ms
- Hidden invalidation model release: 0.310 ms
- Post-update rendered-frame upper bound: unavailable ms

## One-shot startup warm-up trade-off

- Worker warm-up duration: 73.141 ms
- Shared Linux icon-index build duration: 173.704 ms
- Coarse whole-process CPU tick delta around warm-up: 9
- Warm-up memory before: `{"RssAnon": 35224, "VmHWM": 86364, "VmRSS": 85600, "VmSwap": 0}`
- Warm-up memory after: `{"RssAnon": 39488, "VmHWM": 89864, "VmRSS": 89864, "VmSwap": 0}`
- Warm-up memory delta: `{"RssAnon_delta_kib": 4264, "VmHWM_delta_kib": 3500, "VmRSS_delta_kib": 4264, "VmSwap_delta_kib": 0}`
- Before-sample overlapped an already-completed warm-up: False

These CPU/memory deltas are coarse whole-process startup-window observations, not isolated kernel attribution. They may include concurrent startup settling and the shared asynchronous icon index, and some icon-index work may precede the first sample. A false overlap value means the pre-warmup sample was taken before the warm-up completion log was present; it is still not a perfectly isolated control measurement.

## Scorecard publication memory impact evidence

- memory_before: `{"RssAnon": 54960, "VmHWM": 105816, "VmRSS": 105816, "VmSwap": 0}`
- memory_after: `{"RssAnon": 57972, "VmHWM": 107016, "VmRSS": 107016, "VmSwap": 0}`
- memory_delta: `{"RssAnon_delta_kib": 3012, "VmHWM_delta_kib": 1200, "VmRSS_delta_kib": 1200, "VmSwap_delta_kib": 0}`

The PF12 warm-up itself is one-shot and bounded: after startup settles it starts the existing shared asynchronous Linux icon index and queues one control message that opens the Scorecard worker-local catalog plus at most 512 rows per small scoring metadata table. It performs no scoring, emits no result, trains no preference model, reads no connection-history rows, and adds no continuous timer or polling loop. If Scorecard is never opened, the cost remains bounded to that one resource/catalog/index warm-up. Chunked publication keeps the same 1000-row cap and hidden-window model release behavior.

## Correctness evidence covered by the harness and focused tests

- Deterministic chunk boundaries are exact: first 50 rows, then bounded 100-row turns, with the final truncated chunk reaching exactly 1000 rows.
- The harness requires hidden invalidation (`rows=0`) before the measured reopen and compares initial/reopen populated screenshots for content similarity.
- Focused unit coverage exercised by workspace tests covers exact contiguous ranged rows, publication chunk boundaries/progress text, scan-order-preserving desktop icon alias lookup, warm-up coalescing that never displaces scoring, and the unchanged hidden-scoring predicate.
- Stable ordering, filter semantics, selection state, details behavior, stale-run dropping, scoring weights/cards, firewall behavior, daemon behavior, and network behavior were not intentionally changed.

## Verdict

PASS: cold first-row publication met the about-300 ms target, deterministic chunked completion reached exactly 1000 rows, hidden invalidation/reopen behavior remained explicit, and no clear warm-open regression was measured.
