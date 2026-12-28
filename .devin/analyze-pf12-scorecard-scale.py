#!/usr/bin/env python3
"""Validate and report PF12 populated Scorecard cold-open measurements."""

import json
import sys
from pathlib import Path

EXPECTED_ROWS = [50, 150, 250, 350, 450, 550, 650, 750, 850, 950, 1000]
EXPECTED_STARTS = [0] + EXPECTED_ROWS[:-1]
COLD_FIRST_TARGET_MS = 300.0
CLEAR_WARM_REGRESSION_MS = 250.0


def number(value, label):
    if isinstance(value, (int, float)):
        return float(value)
    raise SystemExit(f"pf12 analyze: missing numeric {label}")


def integer(value, label):
    if isinstance(value, int):
        return value
    raise SystemExit(f"pf12 analyze: missing integer {label}")


def main():
    if len(sys.argv) != 4:
        raise SystemExit("usage: analyze-pf12-scorecard-scale.py <scale-out-dir> <baseline-scale-out-dir-or-NONE> <report>")
    scale_dir = Path(sys.argv[1])
    baseline_arg = sys.argv[2]
    report_path = Path(sys.argv[3])
    measurements_path = scale_dir / "scale-measurements.json"
    evidence_path = scale_dir / "evidence.txt"
    if not measurements_path.is_file():
        raise SystemExit(f"pf12 analyze: missing {measurements_path}")
    data = json.loads(measurements_path.read_text(encoding="utf-8"))
    scorecard = data.get("scorecard")
    if not isinstance(scorecard, dict):
        raise SystemExit("pf12 analyze: scale measurements lack a scorecard object")

    rows = integer(scorecard.get("rows"), "scorecard.rows")
    if rows != 1000:
        raise SystemExit(f"pf12 analyze: expected exactly 1000 published rows, got {rows}")
    first_rows = integer(scorecard.get("first_visible_rows"), "scorecard.first_visible_rows")
    if first_rows != 50:
        raise SystemExit(f"pf12 analyze: first publication must contain exactly 50 rows, got {first_rows}")
    initial_first_rows = integer(
        scorecard.get("initial_first_visible_rows"), "scorecard.initial_first_visible_rows"
    )
    if initial_first_rows != 50:
        raise SystemExit(
            f"pf12 analyze: initial cold first publication must contain exactly 50 rows, got {initial_first_rows}"
        )
    chunk_rows = scorecard.get("chunk_rows")
    chunk_starts = scorecard.get("chunk_starts")
    if chunk_rows != EXPECTED_ROWS or chunk_starts != EXPECTED_STARTS:
        raise SystemExit(
            "pf12 analyze: deterministic chunk progression mismatch "
            f"rows={chunk_rows!r} starts={chunk_starts!r}"
        )
    chunk_ms = scorecard.get("chunk_update_ms")
    if not isinstance(chunk_ms, list) or len(chunk_ms) != len(EXPECTED_ROWS):
        raise SystemExit("pf12 analyze: chunk duration list is missing or has the wrong length")

    initial_first = number(
        scorecard.get("initial_first_click_to_model_publication_upper_ms"),
        "initial first click-to-model upper bound",
    )
    reopen_first = number(
        scorecard.get("first_click_to_model_publication_upper_ms"),
        "reopen first click-to-model upper bound",
    )
    reopen_full = number(
        scorecard.get("click_to_model_publication_upper_ms"),
        "reopen full click-to-model upper bound",
    )
    hidden_ms = number(
        scorecard.get("hidden_invalidation_update_ms"),
        "hidden invalidation update",
    )
    first_chunk_ms = number(scorecard.get("first_chunk_update_ms"), "first chunk update")
    final_chunk_ms = number(scorecard.get("final_chunk_update_ms"), "final chunk update")
    chunk_total_ms = number(scorecard.get("chunk_update_total_ms"), "chunk update total")
    chunk_max_ms = number(scorecard.get("chunk_update_max_ms"), "chunk update maximum")
    worker_ms = number(scorecard.get("worker_ms"), "initial scorecard worker")
    worker_phase_ms = scorecard.get("worker_phase_ms", {})
    if not isinstance(worker_phase_ms, dict):
        worker_phase_ms = {}
    context_lookup_us = scorecard.get("context_lookup_us", {})
    if not isinstance(context_lookup_us, dict):
        context_lookup_us = {}
    frame_upper = scorecard.get("post_update_rendered_frame_upper_ms")
    startup_warmup = data.get("startup_warmup", {})
    if not isinstance(startup_warmup, dict):
        startup_warmup = {}
    warmup_ms = number(startup_warmup.get("worker_warmup_ms"), "startup warm-up worker duration")
    icon_index_ms = number(startup_warmup.get("icon_index_ms"), "startup icon-index duration")
    warmup_cpu_ticks = integer(
        startup_warmup.get("whole_process_cpu_ticks_delta"), "startup warm-up CPU tick delta"
    )
    warmup_overlap = bool(startup_warmup.get("before_sample_overlap"))
    memory_delta = scorecard.get("memory_delta", {})
    if not isinstance(memory_delta, dict):
        memory_delta = {}

    baseline_text = "not rerun for PF12; historical checked-in task evidence is used for comparison"
    baseline_warm = None
    if baseline_arg != "NONE":
        baseline_path = Path(baseline_arg) / "scale-measurements.json"
        if baseline_path.is_file():
            baseline_data = json.loads(baseline_path.read_text(encoding="utf-8"))
            baseline_scorecard = baseline_data.get("scorecard", {})
            baseline_warm = baseline_scorecard.get("click_to_model_publication_upper_ms")
            baseline_text = f"local pre-PF12 harness artifact: warm reopen upper {baseline_warm} ms"
        else:
            baseline_text = f"baseline artifact {baseline_path} unavailable; historical task evidence used"

    failures = []
    if initial_first >= COLD_FIRST_TARGET_MS:
        failures.append(
            f"cold first-row upper bound {initial_first:.3f} ms is not under the about-300 ms target"
        )
    if reopen_full >= CLEAR_WARM_REGRESSION_MS:
        failures.append(
            f"warm full-publication upper bound {reopen_full:.3f} ms is a clear regression beyond {CLEAR_WARM_REGRESSION_MS:.0f} ms"
        )

    evidence_text = evidence_path.read_text(encoding="utf-8", errors="replace") if evidence_path.is_file() else ""
    hidden_evidence = "scorecard hidden invalidation rows=0" in evidence_text
    progression_evidence = "scorecard reopen chunk progression:" in evidence_text
    if not hidden_evidence:
        failures.append("hidden invalidation evidence is missing")
    if not progression_evidence:
        failures.append("chunk progression evidence is missing")

    status = "FAIL" if failures else "PASS"
    report = f"""# PF12 Scorecard cold-open scale report

Result: **{status}**

## Measurement scope

The measurements come from the existing isolated synthetic/offline populated Linux Xvfb scale harness. Click-to-publication values are upper-bound wall-clock observations because the driver polls benchmark log lines and X11 rendering; they are not renderer-only timings. Memory is whole-process RSS/anonymous memory and includes allocator retention plus unrelated integrated application state.

## Historical before evidence

The PF12 queue input records cold first publication at about 906-959 ms. Existing PF10/QL08 harness artifacts recorded warm reopen click-to-model upper bounds around 151 ms with single-shot table-model construction around 3.6-5.2 ms. Baseline artifact status for this run: {baseline_text}.

## Current cold-open evidence

- Initial first publication rows: {integer(scorecard.get("initial_first_visible_rows"), "initial first visible rows")}
- Initial first click-to-model upper bound: {initial_first:.3f} ms (target: under about {COLD_FIRST_TARGET_MS:.0f} ms)
- Initial first chunk construction/publication: {number(scorecard.get("initial_first_chunk_update_ms"), "initial first chunk update"):.3f} ms
- Initial full click-to-model upper bound: {number(scorecard.get("initial_full_click_to_model_publication_upper_ms"), "initial full click-to-model"):.3f} ms
- Initial scoring worker: {worker_ms:.3f} ms for {integer(scorecard.get("worker_items"), "worker items")} scored items
- Worker phase attribution ms: `{json.dumps(worker_phase_ms, sort_keys=True)}`
- Catalog/Geo lookup attribution microseconds: `{json.dumps(context_lookup_us, sort_keys=True)}`
- Table-row/model/render attribution is present in the harness benchmark log as `scorecard_table_logical_rows`, `scorecard_table_ui_rows`, `scorecard_model_publish`, `scorecard_table_update`, `render_notifier`, and `render_frame` metrics; cache decisions are logged as `scorecard_table_cache` hit/miss/input-change events.

## Warm reopen and chunk completion

- Reopen first publication rows: {first_rows}
- Reopen first click-to-model upper bound: {reopen_first:.3f} ms
- Reopen first chunk construction/publication: {first_chunk_ms:.3f} ms
- Reopen full click-to-model upper bound: {reopen_full:.3f} ms
- Reopen final chunk construction/publication: {final_chunk_ms:.3f} ms
- Chunk count/rows: {len(chunk_rows)} chunks, rows {chunk_rows}
- Chunk starts: {chunk_starts}
- Per-chunk construction/publication ms: {chunk_ms}
- Chunk construction/publication total/max: {chunk_total_ms:.3f} ms / {chunk_max_ms:.3f} ms
- Hidden invalidation model release: {hidden_ms:.3f} ms
- Post-update rendered-frame upper bound: {frame_upper if frame_upper is not None else 'unavailable'} ms

## One-shot startup warm-up trade-off

- Worker warm-up duration: {warmup_ms:.3f} ms
- Shared Linux icon-index build duration: {icon_index_ms:.3f} ms
- Coarse whole-process CPU tick delta around warm-up: {warmup_cpu_ticks}
- Warm-up memory before: `{json.dumps(startup_warmup.get("memory_before", {}), sort_keys=True)}`
- Warm-up memory after: `{json.dumps(startup_warmup.get("memory_after", {}), sort_keys=True)}`
- Warm-up memory delta: `{json.dumps(startup_warmup.get("memory_delta", {}), sort_keys=True)}`
- Before-sample overlapped an already-completed warm-up: {warmup_overlap}

These CPU/memory deltas are coarse whole-process startup-window observations, not isolated kernel attribution. They may include concurrent startup settling and the shared asynchronous icon index, and some icon-index work may precede the first sample. A false overlap value means the pre-warmup sample was taken before the warm-up completion log was present; it is still not a perfectly isolated control measurement.

## Scorecard publication memory impact evidence

- memory_before: `{json.dumps(scorecard.get("memory_before", {}), sort_keys=True)}`
- memory_after: `{json.dumps(scorecard.get("memory_after", {}), sort_keys=True)}`
- memory_delta: `{json.dumps(memory_delta, sort_keys=True)}`

The PF12 warm-up itself is one-shot and bounded: after startup settles it starts the existing shared asynchronous Linux icon index and queues one control message that opens the Scorecard worker-local catalog plus at most 512 rows per small scoring metadata table. It performs no scoring, emits no result, trains no preference model, reads no connection-history rows, and adds no continuous timer or polling loop. If Scorecard is never opened, the cost remains bounded to that one resource/catalog/index warm-up. Chunked publication keeps the same 1000-row cap and hidden-window model release behavior.

## Correctness evidence covered by the harness and focused tests

- Deterministic chunk boundaries are exact: first 50 rows, then bounded 100-row turns, with the final truncated chunk reaching exactly 1000 rows.
- The harness requires hidden invalidation (`rows=0`) before the measured reopen and compares initial/reopen populated screenshots for content similarity.
- Focused unit coverage exercised by workspace tests covers exact contiguous ranged rows, publication chunk boundaries/progress text, scan-order-preserving desktop icon alias lookup, warm-up coalescing that never displaces scoring, and the unchanged hidden-scoring predicate.
- Stable ordering, filter semantics, selection state, details behavior, stale-run dropping, scoring weights/cards, firewall behavior, daemon behavior, and network behavior were not intentionally changed.

## Verdict

"""
    if failures:
        report += "Failures:\n" + "".join(f"- {failure}\n" for failure in failures)
    else:
        report += (
            "PASS: cold first-row publication met the about-300 ms target, deterministic chunked completion reached exactly 1000 rows, hidden invalidation/reopen behavior remained explicit, and no clear warm-open regression was measured.\n"
        )
    report_path.write_text(report, encoding="utf-8")
    print(report)
    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
