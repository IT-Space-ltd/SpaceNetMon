#!/usr/bin/env python3
"""Compare the frozen PF08 idle profile with a PF09 post-implementation run.

The direct worker/phase checks are intentionally stronger than whole-process
Xvfb CPU comparisons: llvmpipe/UI raster noise dominates the whole-process
visible sample, while these rows measure the PF09 implementation surface.
"""
import sys
from pathlib import Path


def read(path):
    return Path(path).read_text(encoding="utf-8")


def markdown_rows(block):
    rows = []
    for line in block.splitlines():
        if not line.startswith("|") or line.startswith("|---") or "---:" in line:
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) > 1 and cells[0] and cells[0] != "thread label":
            rows.append(cells)
    return rows


def section(text, heading):
    marker = f"## {heading}"
    start = text.index(marker)
    end = text.find("\n## ", start + len(marker))
    return text[start:] if end == -1 else text[start:end]


def thread_rows(text, visibility):
    block = section(text, f"{visibility.capitalize()}-window thread attribution")
    result = {}
    for cells in markdown_rows(block):
        if len(cells) >= 6:
            result[cells[0].strip("`")] = {
                "ticks": float(cells[1]),
                "cpu_percent": float(cells[2]),
                "ticks_per_30s": float(cells[3]),
                "sched": float(cells[4]),
                "events_per_s": float(cells[5]),
            }
    return result


def zero_thread():
    return {
        "ticks": 0.0,
        "cpu_percent": 0.0,
        "ticks_per_30s": 0.0,
        "sched": 0.0,
        "events_per_s": 0.0,
    }


def whole_rows(text):
    block = section(text, "Whole-process idle summary")
    result = {}
    for cells in markdown_rows(block):
        if len(cells) >= 6 and cells[0] in ("visible", "hidden"):
            result[cells[0]] = {
                "cpu_percent": float(cells[3]),
                "events_per_s": float(cells[5]),
            }
    return result


def collector_rows(text, visibility):
    anchor = f"{visibility.capitalize()} collector lines:"
    start = text.index(anchor)
    end = text.find("\n\n", start)
    # The table begins after the one-line count summary; find its header then
    # read until the first blank line after that header.
    table_start = text.index("| collector phase |", start)
    table_end = text.find("\n\n", table_start)
    result = {}
    for cells in markdown_rows(text[table_start:table_end]):
        if len(cells) >= 3 and cells[0] != "collector phase":
            result[cells[0]] = {"mean_us": float(cells[1]), "max_us": float(cells[2])}
    return result


def ratio(after, before):
    if before == 0:
        return 0.0 if after == 0 else float("inf")
    return after / before


def fmt_ratio(value):
    if value == float("inf"):
        return "inf"
    return f"{value:.2f}x"


def main():
    if len(sys.argv) != 4:
        print("usage: compare-pf09-performance.py BEFORE.md AFTER.md OUTPUT.md", file=sys.stderr)
        return 64
    before_text, after_text, output_path = read(sys.argv[1]), read(sys.argv[2]), Path(sys.argv[3])
    before_threads = {
        visibility: thread_rows(before_text, visibility) for visibility in ("visible", "hidden")
    }
    after_threads = {
        visibility: thread_rows(after_text, visibility) for visibility in ("visible", "hidden")
    }
    before_whole = whole_rows(before_text)
    after_whole = whole_rows(after_text)
    before_collector = {
        visibility: collector_rows(before_text, visibility) for visibility in ("visible", "hidden")
    }
    after_collector = {
        visibility: collector_rows(after_text, visibility) for visibility in ("visible", "hidden")
    }

    def thread(visibility, name, source):
        rows = source[visibility]
        return rows.get(name, zero_thread())

    checks = []

    def add_thread_check(label, visibility, name, metric, max_ratio):
        before = thread(visibility, name, before_threads)[metric]
        after = thread(visibility, name, after_threads)[metric]
        value_ratio = ratio(after, before)
        passed = value_ratio <= max_ratio
        checks.append({
            "label": label,
            "before": before,
            "after": after,
            "ratio": value_ratio,
            "limit": max_ratio,
            "passed": passed,
        })

    # Quiescent sync workers move from 0.5 Hz polling to signal+slow fallback.
    # The 0.35 ratio bound leaves generous scheduler-noise headroom while still
    # proving that the fixed two-second loop is gone in both visibility states.
    for visibility in ("visible", "hidden"):
        add_thread_check(
            f"{visibility} threat-sync scheduler events", visibility, "snm-threat-sync", "events_per_s", 0.35
        )
        add_thread_check(
            f"{visibility} DNS-bypass scheduler events", visibility, "snm-dns-bypass", "events_per_s", 0.35
        )

    # Hidden status changes from the same 0.5 Hz cadence to 0.1 Hz plus rare
    # wakeups. Visible status remains fresh at 0.5 Hz by design and is not gated.
    add_thread_check(
        "hidden firewall-status scheduler events", "hidden", "snm-fw-status", "events_per_s", 0.65
    )

    # Collector proof is measured at the implementation surface: socket-table
    # owner scans should amortize, cached process/service resolution should be
    # small, and total collector CPU should move down despite quantization.
    phase_checks = [
        ("visible socket enumeration mean", "visible", "socket enumeration", 0.60),
        ("visible process/service resolution mean", "visible", "socket/process resolution", 0.80),
        ("visible service lookup mean", "visible", "service lookup", 0.60),
    ]
    for label, visibility, phase, max_ratio in phase_checks:
        before = before_collector[visibility][phase]["mean_us"]
        after = after_collector[visibility][phase]["mean_us"]
        value_ratio = ratio(after, before)
        checks.append({
            "label": label,
            "before": before,
            "after": after,
            "ratio": value_ratio,
            "limit": max_ratio,
            "passed": value_ratio <= max_ratio,
        })

    before_ticks = thread("visible", "snm-collector", before_threads)["ticks_per_30s"]
    after_ticks = thread("visible", "snm-collector", after_threads)["ticks_per_30s"]
    checks.append({
        "label": "visible collector CPU ticks/30s",
        "before": before_ticks,
        "after": after_ticks,
        "ratio": ratio(after_ticks, before_ticks),
        "limit": 0.80,
        "passed": ratio(after_ticks, before_ticks) <= 0.80,
    })

    lines = [
        "# PF09 idle performance before/after comparison",
        "",
        f"- before: `{sys.argv[1]}` (frozen PF08 measurement)",
        f"- after: `{sys.argv[2]}` (same instrumented harness in PF09 mode)",
        "- boundary: Linux/Xvfb software-rendered isolated first-run evidence only; whole-process visible cost is dominated by UI/raster work, so direct worker and collector-phase rows are the gated implementation-surface evidence.",
        "",
        "## Gated direct comparisons",
        "",
        "| metric | before | after | ratio | required | result |",
        "|---|---:|---:|---:|---:|---|",
    ]
    failed = []
    for check in checks:
        result = "PASS" if check["passed"] else "FAIL"
        if not check["passed"]:
            failed.append(check["label"])
        lines.append(
            f"| {check['label']} | {check['before']:.3f} | {check['after']:.3f} | "
            f"{fmt_ratio(check['ratio'])} | <= {check['limit']:.2f}x | {result} |"
        )

    lines.extend([
        "",
        "## Whole-process supporting measurements (informational, not gated)",
        "",
        "| visibility | CPU % before | CPU % after | events/s before | events/s after |",
        "|---|---:|---:|---:|---:|",
    ])
    for visibility in ("visible", "hidden"):
        before = before_whole.get(visibility, {"cpu_percent": 0.0, "events_per_s": 0.0})
        after = after_whole.get(visibility, {"cpu_percent": 0.0, "events_per_s": 0.0})
        lines.append(
            f"| {visibility} | {before['cpu_percent']:.3f} | {after['cpu_percent']:.3f} | "
            f"{before['events_per_s']:.2f} | {after['events_per_s']:.2f} |"
        )
    lines.extend([
        "",
        "The legacy owner target (about 2% idle GUI CPU and about 25 scheduler events/s) predates the instrumented PF08 harness. PF08 showed 10.163% CPU and 168.76 events/s in this visible Xvfb configuration because software rasterization and profiling dominate; therefore this comparison does not reinterpret those target numbers as a valid absolute gate. The gated evidence above verifies the PF09-specific worker/polling/collector reductions, while the whole-process rows document actual movement under the identical harness.",
        "",
    ])
    if failed:
        lines.append("Result: **FAIL** — " + ", ".join(failed) + "\n")
    else:
        lines.append("Result: **PASS** — all direct PF09 implementation-surface comparisons improved within the conservative ratio bounds.\n")
    output_path.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
