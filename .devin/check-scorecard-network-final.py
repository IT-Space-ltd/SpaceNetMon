#!/usr/bin/env python3
"""Read-only QL08 final-gate preflight and populated-scale artifact validation."""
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


def read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def sha256(relative: str) -> str:
    return hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()


def task_rows() -> tuple[dict[str, list[str]], list[str]]:
    rows: dict[str, list[str]] = {}
    order: list[str] = []
    for line in read(".devin/SpaceNetMon-Task.md").splitlines():
        if line.startswith("## Task details"):
            break
        text = line.strip()
        if not (text.startswith("|") and text.endswith("|")):
            continue
        cells = [cell.strip() for cell in text.strip("|").split("|")]
        if len(cells) == 5 and cells[0] not in {"ID", "----"} and not cells[0].startswith("---"):
            rows[cells[0]] = cells
            order.append(cells[0])
    return rows, order


def fail(message: str, errors: list[str]) -> None:
    errors.append(message)


def preflight() -> int:
    errors: list[str] = []
    notes: list[str] = []
    rows, order = task_rows()
    ql08 = rows.get("QL08")
    if ql08 is None:
        fail("QL08 row is missing", errors)
    elif ql08[2] not in {"in_progress", "verify", "finalize"}:
        fail(f"QL08 has unexpected verification-time status {ql08[2]!r}", errors)

    if "QL08" in order:
        for row_id in order[: order.index("QL08")]:
            status = rows[row_id][2]
            if status in RUNNABLE_STATUSES:
                fail(f"runnable row {row_id} before QL08 remains {status}", errors)
    for row_id in [f"SX{number:02d}" for number in range(1, 8)] + [f"NGX{number:02d}" for number in range(1, 5)] + ["QL06", "QL07"]:
        status = rows.get(row_id, [None, None, "missing"])[2]
        if status != "done":
            fail(f"required QL08 prerequisite {row_id} is {status}, not done", errors)
    if rows.get("QL09", [None, None, "missing"])[2] != "pending":
        fail("QL09 must remain pending; QL08 must not consume the independent audit row", errors)

    for relative, expected in EXPECTED_HASHES.items():
        path = ROOT / relative
        if not path.exists():
            fail(f"protected file is missing: {relative}", errors)
            continue
        actual = sha256(relative)
        if actual != expected:
            fail(f"protected card/weight/band file changed: {relative} sha256 {actual}, expected {expected}", errors)
    notes.append("protected-files: approved playbook/golden bytes plus scorecard weight/band source hashes unchanged")

    documentation_needles = {
        "README.md": (
            "Scorecard table is capped at 1000 rendered rows",
            "Network graph layout is capped at 500 nodes",
            "Linux Xvfb scale evidence",
        ),
        "REQUIREMENTS.md": (
            "1000 rendered Scorecard rows",
            "500 Network graph nodes",
            "whole-process memory",
        ),
        "docs/assistant.md": (
            "normal-behaviour learning is local-only",
            "Scorecard history is stored only when learning is enabled",
        ),
        "crates/snm-app/src/scorecard/text.rs": (
            "normal-behaviour learning is local-only",
            "Scorecard history is stored only when learning is enabled",
        ),
        "crates/snm-app/src/scorecard/ui_glue.rs": (
            "The table renders at most 1000 rows",
            "reopening rebuilds the bounded rows",
        ),
        "crates/snm-app/src/main.rs": (
            "The device layout renders at most 500 nodes",
            "transient Internet-expansion cards are separately bounded",
        ),
        "CHANGELOG.md": (
            "Scorecard context lines",
            "30-day Scorecard history",
            "Network graph filters",
            "expandable Internet node",
        ),
    }
    for relative, needles in documentation_needles.items():
        try:
            text = read(relative)
        except OSError as exc:
            fail(f"could not read documentation file {relative}: {exc}", errors)
            continue
        for needle in needles:
            if needle not in text:
                fail(f"{relative} is missing QL08 disclosure text: {needle}", errors)

    if not (ROOT / ".devin/gui-scorecard-network-scale.sh").exists():
        fail("populated QL08 scale harness is missing", errors)
    if "SPACENETMON_BENCHMARK_TIMINGS" not in read("crates/snm-app/src/benchmark.rs"):
        fail("benchmark instrumentation is not explicitly opt-in", errors)

    if errors:
        print("ql08-preflight: FAIL", file=sys.stderr)
        for item in errors:
            print(f"- {item}", file=sys.stderr)
        return 1
    print("ql08-preflight: PASS")
    for item in notes:
        print(item)
    return 0


def network_inventory_capacity(errors: list[str]) -> int:
    try:
        source = read("crates/snm-core/src/lib.rs")
    except OSError as exc:
        fail(f"could not read centralized network inventory capacity: {exc}", errors)
        return 0
    match = re.search(
        r"pub const MAX_NETWORK_INVENTORY_DEVICES:\s*usize\s*=\s*(\d+)\s*;",
        source,
    )
    if match is None:
        fail("could not parse centralized MAX_NETWORK_INVENTORY_DEVICES", errors)
        return 0
    return int(match.group(1))


def number(value, name: str, errors: list[str]) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0:
        return float(value)
    fail(f"missing or invalid non-negative numeric measurement: {name}", errors)
    return 0.0


def benchmark(path_text: str) -> int:
    errors: list[str] = []
    path = Path(path_text)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ql08-benchmark: FAIL could not read {path}: {exc}", file=sys.stderr)
        return 1

    scorecard = data.get("scorecard", {})
    graph = data.get("network_graph", {})
    database = data.get("database", {})
    if data.get("fixture_is_synthetic_offline") is not True:
        fail("measurement artifact does not disclose the synthetic offline fixture boundary", errors)
    if "whole measured spacenetmon process" not in str(data.get("memory_scope", "")):
        fail("measurement artifact does not disclose whole-process memory scope", errors)
    if "upper-bound X11/Xvfb" not in str(data.get("visual_wall_clock_scope", "")):
        fail("measurement artifact does not disclose X11/Xvfb wall-clock upper-bound scope", errors)
    if scorecard.get("rows") != 1000:
        fail(f"Scorecard rendered rows must be exactly 1000, got {scorecard.get('rows')!r}", errors)
    if type(scorecard.get("worker_items")) is not int or scorecard.get("worker_items", 0) < 1000:
        fail("Scorecard worker did not score at least 1000 fixture items", errors)
    if graph.get("displayed_nodes") != 500:
        fail(f"Network graph displayed nodes must be exactly 500, got {graph.get('displayed_nodes')!r}", errors)
    if (
        type(graph.get("update_count_observed")) is not int
        or graph.get("update_count_observed", 0) < 1
    ):
        fail("Network graph recorded no populated 500-node update samples", errors)

    update_durations = graph.get("update_durations_ms")
    if not isinstance(update_durations, list) or len(update_durations) != graph.get("update_count_observed"):
        fail("Network graph per-update duration list does not match the observed update count", errors)
    else:
        for index, value in enumerate(update_durations):
            number(value, f"network_graph.update_durations_ms[{index}]", errors)

    for section, names in (
        (
            "scorecard",
            (
                "worker_ms",
                "table_update_ms",
                "click_to_model_publication_upper_ms",
                "click_to_visible_update_upper_ms",
            ),
        ),
        (
            "network_graph",
            (
                "layout_ms",
                "first_populated_update_ms",
                "update_mean_ms",
                "update_max_ms",
                "click_to_model_publication_upper_ms",
                "click_to_visible_update_upper_ms",
            ),
        ),
    ):
        source = scorecard if section == "scorecard" else graph
        for name in names:
            number(source.get(name), f"{section}.{name}", errors)
        if source.get("post_update_rendered_frame_upper_ms") is not None:
            number(
                source.get("post_update_rendered_frame_upper_ms"),
                f"{section}.post_update_rendered_frame_upper_ms",
                errors,
            )
        delta = source.get("memory_delta", {})
        for key in ("VmRSS_delta_kib", "VmHWM_delta_kib", "RssAnon_delta_kib"):
            if type(delta.get(key)) is not int:
                fail(f"missing integer memory delta {section}.memory_delta.{key}", errors)

    fixture = database.get("fixture", {})
    if fixture.get("scorecard_connection_activity_rows") != 1000:
        fail("database report does not contain exactly 1000 fixture connection-activity rows", errors)
    if fixture.get("network_device_rows") != 550:
        fail("database report does not contain exactly 550 fixture network-device rows", errors)
    if fixture.get("geo_auto_download_suppressed_for_offline_harness") is not True:
        fail("database report does not disclose throwaway GeoIP-download suppression", errors)
    if fixture.get("bundled_threat_feed_seed_suppressed_for_offline_harness") is not True:
        fail("database report does not disclose throwaway bundled-feed-seed suppression", errors)
    sizes = database.get("sizes", {})
    growth = database.get("growth_bytes", {})
    for name in ("baseline", "seeded", "final"):
        if type(sizes.get(name, {}).get("total", {}).get("physical_bytes")) is not int:
            fail(f"database sizes.{name}.total.physical_bytes is missing", errors)
    for name in ("fixture_input", "application_generated", "total"):
        if type(growth.get(name, {}).get("total", {}).get("physical_bytes")) is not int:
            fail(f"database growth_bytes.{name}.total.physical_bytes is missing", errors)
    counts = database.get("row_counts", {})
    if counts.get("fixture_connection_activity") != 1000:
        fail("final database does not retain the 1000 fixture connection-activity rows", errors)

    capacity = network_inventory_capacity(errors)
    retention = database.get("network_device_retention", {})
    fixture_network = counts.get("fixture_network_device")
    network_total = counts.get("network_device")
    if retention.get("seeded_fixture_rows") != 550:
        fail("network-device retention report does not disclose the 550 seeded fixture rows", errors)
    if retention.get("runtime_inventory_capacity") != capacity:
        fail("network-device retention report does not use the centralized runtime inventory capacity", errors)
    if retention.get("cap_saturated") is not True:
        fail("final network-device table does not demonstrate the intended saturated inventory cap", errors)
    if network_total != capacity or retention.get("final_total_rows") != network_total:
        fail(
            f"final network-device table must be saturated exactly at the centralized capacity {capacity}, "
            f"got {network_total!r}",
            errors,
        )
    if type(fixture_network) is not int or not 0 <= fixture_network <= min(550, capacity):
        fail(
            "final fixture network-device count is missing or outside the bounded cap-aware range",
            errors,
        )
    elif type(network_total) is int:
        if retention.get("final_fixture_rows") != fixture_network:
            fail("network-device retention report fixture-row count does not match the database count", errors)
        if retention.get("fixture_rows_not_retained_after_cap") != 550 - fixture_network:
            fail("network-device retention report does not account exactly for fixture rows not retained after the cap", errors)
        if retention.get("final_nonfixture_rows") != network_total - fixture_network:
            fail("network-device retention report does not account exactly for ambient/this-computer rows", errors)
    if type(counts.get("scorecard_history")) is not int or counts.get("scorecard_history", 0) < 1000:
        fail("final database does not contain daily Scorecard history for at least 1000 measured items", errors)

    if errors:
        print("ql08-benchmark: FAIL", file=sys.stderr)
        for item in errors:
            print(f"- {item}", file=sys.stderr)
        return 1
    print("ql08-benchmark: PASS")
    print(
        "scale-summary: "
        f"scorecard_rows=1000 table_ms={scorecard.get('table_update_ms')} "
        f"graph_nodes=500 layout_ms={graph.get('layout_ms')} update_mean_ms={graph.get('update_mean_ms')} "
        f"network_device_rows={counts.get('network_device')} fixture_network_retained={counts.get('fixture_network_device')}"
    )
    return 0


def usage() -> int:
    print("usage: check-scorecard-network-final.py preflight|benchmark <scale-measurements.json>", file=sys.stderr)
    return 64


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[1] == "preflight":
        return preflight()
    if len(argv) == 3 and argv[1] == "benchmark":
        return benchmark(argv[2])
    return usage()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
