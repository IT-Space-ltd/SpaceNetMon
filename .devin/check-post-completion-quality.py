#!/usr/bin/env python3
"""Read-only QL09 preflight and before/after scale comparison helpers."""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNNABLE_STATUSES = {"pending", "in_progress", "verify", "finalize"}

EXPECTED_HASHES = {
    "crates/snm-app/src/assistant/playbooks/catalog-cards.json": "be8070ad3ff4f177e81ff3f075db5e8bb4ce38b9e80cce8f51f479a195f8135e",
    "crates/snm-app/src/assistant/playbooks/catalog-golden-renders.txt": "c647910022d757c1539069da8eb18c3731bf0fb4d65210cd8a3fb3151173eb94",
    "crates/snm-app/src/assistant/playbooks/baseline-purpose-cards.json": "892fd4e141153e4d227e7d93ebe7e666a976fb6e9ae6a634ce54f2c6262e3fd3",
    "crates/snm-app/src/assistant/playbooks/baseline-purpose-golden-renders.txt": "6986fce2cf653e593c2f97f60ce547efc03442f3005541a2db4bfd9fcda99a93",
    "crates/snm-app/src/assistant/playbooks/cards.json": "9382d1b171cd236874a1ddfc452c53b9b1d5c21010f731c364009f7bcb27aacf",
    "crates/snm-app/src/assistant/playbooks/golden-renders.txt": "da82efac79ef8487479791f8654dbb19422bd7399dda14513b087610f72a68c3",
    "crates/snm-app/src/scorecard/factors.rs": "70f556e3ea8fdab5de10feb5f6f703bb805d1cb9afd602e39a9d6d7ac867808b",
    "crates/snm-app/src/scorecard/score.rs": "109d63c2c5f8d6b6aacd56d588d39fdfd977e5d608099f9438f2150f6006295e",
}

FEATURE_ROWS = [
    "DT15",
    "DT16",
    *(f"SX{number:02d}" for number in range(1, 8)),
    *(f"NGX{number:02d}" for number in range(1, 5)),
    "QL08",
]


def read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def sha256(relative: str) -> str:
    return hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()


def fail(errors: list[str], message: str) -> None:
    errors.append(message)


def task_rows() -> dict[str, list[str]]:
    rows: dict[str, list[str]] = {}
    for line in read(".devin/SpaceNetMon-Task.md").splitlines():
        if line.startswith("## Task details"):
            break
        text = line.strip()
        if not (text.startswith("|") and text.endswith("|")):
            continue
        cells = [cell.strip() for cell in text.strip("|").split("|")]
        if len(cells) == 5 and cells[0] not in {"ID", "----"} and not cells[0].startswith("---"):
            rows[cells[0]] = cells
    return rows


def preflight() -> int:
    errors: list[str] = []
    notes: list[str] = []
    rows = task_rows()
    ql09 = rows.get("QL09")
    if ql09 is None:
        fail(errors, "QL09 row is missing")
    elif ql09[2] not in {"in_progress", "verify", "finalize"}:
        fail(errors, f"QL09 has unexpected verification-time status {ql09[2]!r}")
    for row_id in FEATURE_ROWS:
        status = rows.get(row_id, [None, None, "missing"])[2]
        if status != "done":
            fail(errors, f"required QL09 feature/final prerequisite {row_id} is {status}, not done")
    for row_id, cells in sorted(rows.items()):
        if row_id != "QL09" and cells[2] in RUNNABLE_STATUSES:
            fail(errors, f"other runnable row {row_id} remains {cells[2]}; QL09 is not post-completion")
    if not errors:
        notes.append("queue: QL09 is the only runnable row; DT15/DT16/SX01-SX07/NGX01-NGX04/QL08 are done")

    for relative, expected in EXPECTED_HASHES.items():
        path = ROOT / relative
        if not path.exists():
            fail(errors, f"protected file is missing: {relative}")
            continue
        actual = sha256(relative)
        if actual != expected:
            fail(errors, f"protected card/weight/band file changed: {relative} sha256 {actual}, expected {expected}")
    notes.append("protected-files: approved playbook/golden bytes plus scorecard weight/band source hashes unchanged")

    network_free_files = sorted((ROOT / "crates/snm-app/src/scorecard").glob("*.rs"))
    network_free_files += [
        ROOT / "crates/snm-app/src/assistant/catalog.rs",
        ROOT / "crates/snm-app/src/assistant/baseline_purpose.rs",
        ROOT / "crates/snm-app/src/assistant/evidence.rs",
        ROOT / "crates/snm-app/src/assistant/facts.rs",
        ROOT / "crates/snm-app/src/assistant/review.rs",
        ROOT / "crates/snm-app/src/assistant/ui_glue.rs",
        ROOT / "crates/snm-app/src/network/graph_expand.rs",
        ROOT / "crates/snm-app/src/network/device_sections.rs",
        ROOT / "crates/snm-app/src/network/graph_info.rs",
        ROOT / "crates/snm-app/src/network/graph_filter.rs",
        ROOT / "crates/snm-app/src/network/graph.rs",
    ]
    forbidden = ("TcpStream", "reqwest", "ureq", "hyper::", "Command::new", "std::process::Command")
    for path in network_free_files:
        text = path.read_text(encoding="utf-8", errors="replace")
        for token in forbidden:
            if token in text:
                fail(errors, f"accidental network/process primitive {token!r} appears in {path.relative_to(ROOT)}")
    notes.append("network-access scan: no HTTP client, socket connect, or child-process primitive in reviewed scorecard/assistant/graph projection files")

    boundary_tests = {
        "crates/snm-app/src/scorecard/factors.rs": (
            "catalog_additive_facts_have_no_scorecard_decision_input",
            "local_application_metadata_has_no_scorecard_decision_input",
        ),
        "crates/snm-app/src/assistant/catalog.rs": (
            "additive_catalog_facts_have_not_entered_item_context_or_preference_features",
        ),
        "crates/snm-app/src/scorecard/store.rs": (
            "hostile_sql_like_names_are_bound_parameters_and_sanitized",
            "learned_rows_are_not_in_history_export",
        ),
        "crates/snm-app/src/scorecard/export.rs": (
            "spreadsheet",
        ),
    }
    for relative, needles in boundary_tests.items():
        text = read(relative)
        for needle in needles:
            if needle not in text:
                fail(errors, f"focused security/boundary evidence {needle!r} missing from {relative}")
    notes.append("boundary tests: catalog/metadata decision exclusion, hostile SQL-like persistence, learned-export privacy, and spreadsheet guard evidence present")

    ui_glue = read("crates/snm-app/src/scorecard/ui_glue.rs")
    history = read("crates/snm-app/src/scorecard/history.rs")
    main = read("crates/snm-app/src/main.rs")
    optimization_needles = {
        "struct PresentedScoreItem": ui_glue,
        "application_filtering_uses_the_presented_group_destination_text": ui_glue,
        "load_histories(db, items.iter().map(|item| item.item_key.as_str()))": ui_glue,
        "pub fn load_histories": history,
        "params_from_iter(chunk.iter().copied())": history,
        "ROW_NUMBER() OVER (PARTITION BY item_key ORDER BY day DESC)": history,
        "load_histories_batches_chunked_keys_with_single_item_semantics": history,
        "let devices = state.network_devices.as_slice();": main,
        "let Some(layout) = state.network_graph_layout.as_ref() else": main,
        "let expansion = &state.network_graph_expansion;": main,
    }
    for needle, text in optimization_needles.items():
        if needle not in text:
            fail(errors, f"QL09 optimization source invariant missing: {needle}")
    forbidden_optimizations = {
        "crates/snm-app/src/scorecard/ui_glue.rs": (
            "item.history = load_history(db",
            "items.iter().cloned().map(|item| (item, None))",
        ),
        "crates/snm-app/src/main.rs": (
            "let devices = state.network_devices.clone();",
            "let Some(layout) = state.network_graph_layout.clone() else",
            "let expansion = state.network_graph_expansion.clone();",
            "device.id.clone(), device.clone()",
        ),
    }
    for relative, needles in forbidden_optimizations.items():
        text = read(relative)
        for needle in needles:
            if needle in text:
                fail(errors, f"old per-row/per-second cloning pattern remains in {relative}: {needle}")
    notes.append("optimization invariants: reference-based table/graph presentation and batched scorecard history source shape present")

    audit_doc = read(".devin/QL09-IMPLEMENTATION-AUDIT.md")
    for needle in (
        "Focused security review",
        "Resource and continuous-work review",
        "Low-risk optimizations implemented in this row",
        "Optimization ideas deliberately deferred",
        "not controlled microbenchmarks",
    ):
        if needle not in audit_doc:
            fail(errors, f"implementation audit document is missing section/evidence: {needle}")
    for relative in (
        ".devin/check-static.sh",
        ".devin/check-leaks.sh",
        ".devin/check-cpu.sh",
        ".devin/check-security.sh",
        ".devin/quality-gate.sh",
        ".devin/gui-scorecard-network-scale.sh",
        ".devin/post-completion-quality-gate.sh",
    ):
        path = ROOT / relative
        if not path.is_file():
            fail(errors, f"required QL09 verification script is missing: {relative}")
    if "SPACENETMON_BENCHMARK_TIMINGS" not in read("crates/snm-app/src/benchmark.rs"):
        fail(errors, "benchmark instrumentation is not explicitly opt-in")
    verify_task = read(".devin/verify-task.sh")
    if 'if [ "$ID" = "QL09" ]; then' not in verify_task or "post-completion-quality-gate.sh" not in verify_task:
        fail(errors, "verify-task.sh does not unconditionally delegate QL09 to the dedicated final audit runner")

    if errors:
        print("ql09-preflight: FAIL", file=sys.stderr)
        for item in errors:
            print(f"- {item}", file=sys.stderr)
        return 1
    print("ql09-preflight: PASS")
    for item in notes:
        print(item)
    return 0


def ql08_metric(report: str, label: str) -> float | None:
    match = re.search(rf"^\| {re.escape(label)} \| ([0-9]+(?:\.[0-9]+)?)", report, re.MULTILINE)
    return float(match.group(1)) if match else None


def metric_row(label: str, before: float | None, after: float, unit: str) -> str:
    if before is None:
        return f"| {label} | unavailable | {after:.3f} {unit} | unavailable |"
    delta = after - before
    percent = (delta / before * 100.0) if before else 0.0
    return f"| {label} | {before:.3f} {unit} | {after:.3f} {unit} | {delta:+.3f} {unit} ({percent:+.1f}%) |"


def ql08_memory(report: str, label: str) -> dict[str, int] | None:
    match = re.search(
        rf"^\| {re.escape(label)} \| RSS ([0-9]+) KiB, HWM ([0-9]+) KiB, anonymous RSS ([0-9]+) KiB \|",
        report,
        re.MULTILINE,
    )
    if not match:
        return None
    return {
        "VmRSS_delta_kib": int(match.group(1)),
        "VmHWM_delta_kib": int(match.group(2)),
        "RssAnon_delta_kib": int(match.group(3)),
    }


def memory_metric_row(label: str, before: dict[str, int] | None, after: dict[str, int], key: str) -> str:
    after_value = int(after[key])
    if before is None:
        return f"| {label} | unavailable | {after_value} KiB | unavailable |"
    before_value = int(before[key])
    delta = after_value - before_value
    percent = (delta / before_value * 100.0) if before_value else 0.0
    return f"| {label} | {before_value} KiB | {after_value} KiB | {delta:+d} KiB ({percent:+.1f}%) |"


def compare(report_path: str, measurements_path: str) -> int:
    try:
        report = Path(report_path).read_text(encoding="utf-8")
        data = json.loads(Path(measurements_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ql09-compare: FAIL {exc}", file=sys.stderr)
        return 1
    scorecard = data["scorecard"]
    graph = data["network_graph"]
    rows = [
        metric_row(
            "Scorecard scoring worker time",
            ql08_metric(report, "Scorecard scoring worker time"),
            float(scorecard["worker_ms"]),
            "ms",
        ),
        metric_row(
            "Scorecard warm table-model rebuild",
            ql08_metric(report, "Scorecard warm-reopen Rust table-model rebuild time"),
            float(scorecard["table_update_ms"]),
            "ms",
        ),
        metric_row(
            "Network graph layout worker time",
            ql08_metric(report, "Network graph layout-worker time"),
            float(graph["layout_ms"]),
            "ms",
        ),
        metric_row(
            "Network graph populated update mean",
            ql08_metric(report, "Network graph update mean/max"),
            float(graph["update_mean_ms"]),
            "ms",
        ),
    ]
    print("| Measurement | QL08 before | QL09 after | Delta |")
    print("|---|---:|---:|---:|")
    for row in rows:
        print(row)
    print()
    scorecard_before_memory = ql08_memory(report, "Scorecard whole-process memory delta")
    graph_before_memory = ql08_memory(report, "Network graph whole-process memory delta")
    memory_rows = []
    for prefix, before, after in (
        ("Scorecard", scorecard_before_memory, scorecard["memory_delta"]),
        ("Network graph", graph_before_memory, graph["memory_delta"]),
    ):
        memory_rows.extend(
            [
                memory_metric_row(f"{prefix} RSS delta", before, after, "VmRSS_delta_kib"),
                memory_metric_row(f"{prefix} HWM delta", before, after, "VmHWM_delta_kib"),
                memory_metric_row(f"{prefix} anonymous RSS delta", before, after, "RssAnon_delta_kib"),
            ]
        )
    print("| Memory measurement (whole process, not allocator-exact) | QL08 before | QL09 after | Delta |")
    print("|---|---:|---:|---:|")
    for row in memory_rows:
        print(row)
    print()
    print(
        "Comparison boundary: QL08 and QL09 rows come from the same synthetic offline harness "
        "but separate application runs. They are not controlled microbenchmarks; small differences "
        "may be host/ambient noise. The removed deep-clone and per-item-SQLite query counts are "
        "static bounded benefits independent of timing noise."
    )
    return 0


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: check-post-completion-quality.py preflight|compare <QL08-FINAL.md> <scale-measurements.json>", file=sys.stderr)
        return 64
    mode = sys.argv[1]
    if mode == "preflight" and len(sys.argv) == 2:
        return preflight()
    if mode == "compare" and len(sys.argv) == 4:
        return compare(sys.argv[2], sys.argv[3])
    print("usage: check-post-completion-quality.py preflight|compare <QL08-FINAL.md> <scale-measurements.json>", file=sys.stderr)
    return 64


if __name__ == "__main__":
    raise SystemExit(main())
