#!/usr/bin/env python3
"""Compare PF06 warm-fixture before/after GUI memory phases.

This gate intentionally checks measured behavior rather than implementation
details. Absolute Xvfb RSS is noisy, so the strict assertions combine a large
expected scorecard improvement from removing duplicate worker snapshots with a
relative hidden-window release requirement.
"""
import csv
import sys
from pathlib import Path

if len(sys.argv) != 3:
    raise SystemExit("usage: compare-pf06-memory.py <before-dir> <after-dir>")


def phases(root):
    path = Path(root) / "memory-phases.csv"
    if not path.exists():
        raise SystemExit(f"missing measurement CSV: {path}")
    with path.open(newline="", encoding="utf-8") as handle:
        return {row["phase"]: {key: float(value) for key, value in row.items() if key != "phase"} for row in csv.DictReader(handle)}


def meta(root):
    result = {}
    path = Path(root) / "run-metadata.txt"
    if path.exists():
        for line in path.read_text().splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                result[key] = value
    return result

before = phases(sys.argv[1])
after = phases(sys.argv[2])
before_meta = meta(sys.argv[1])
after_meta = meta(sys.argv[2])
required = ["01-startup-overview", "05-scorecard", "07-hidden"]
for phase in required:
    if phase not in before or phase not in after:
        raise SystemExit(f"missing phase {phase!r} in before/after measurements")

startup_delta = after["01-startup-overview"]["rss_end_kib"] - before["01-startup-overview"]["rss_end_kib"]
score_delta = after["05-scorecard"]["rss_end_kib"] - before["05-scorecard"]["rss_end_kib"]
hidden_delta = after["07-hidden"]["rss_end_kib"] - before["07-hidden"]["rss_end_kib"]
before_retained = before["07-hidden"]["rss_end_kib"] - before["01-startup-overview"]["rss_end_kib"]
after_retained = after["07-hidden"]["rss_end_kib"] - after["01-startup-overview"]["rss_end_kib"]
retained_delta = after_retained - before_retained
hidden_release_before = before["05-scorecard"]["rss_end_kib"] - before["07-hidden"]["rss_end_kib"]
hidden_release_after = after["05-scorecard"]["rss_end_kib"] - after["07-hidden"]["rss_end_kib"]

failures = []
# The pre-change heap profile proved one duplicate GeoIP pair and one duplicate
# blacklist matcher in the scorecard worker. Their combined live heap was about
# 30 MiB in the debug Massif run; 8 MiB is a deliberately conservative release
# threshold that avoids Xvfb noise while still catching loss of the sharing fix.
if score_delta > -8192:
    failures.append(f"scorecard RSS improved by only {-score_delta:.0f} KiB; expected at least 8192 KiB")
# Hidden-window release is a behavioral regression gate: baseline retained the
# entire scorecard RSS increase after hiding, while the changed build must measurably release rows.
if hidden_release_after < hidden_release_before + 2048:
    failures.append(
        f"hidden-window release improved by only {hidden_release_after-hidden_release_before:.0f} KiB; expected at least 2048 KiB"
    )
# Do not accept a startup regression while optimizing tab memory.
if startup_delta > 4096:
    failures.append(f"startup RSS regressed by {startup_delta:.0f} KiB; allowed regression is 4096 KiB")
# The tab/hidden memory retained above startup should materially fall. This is
# relative to each run's own startup phase, reducing renderer/noise sensitivity.
if retained_delta > -8192:
    failures.append(f"hidden retained-over-startup RSS improved by only {-retained_delta:.0f} KiB; expected at least 8192 KiB")

try:
    before_size = int(before_meta.get("binary_size_bytes", "0"))
    after_size = int(after_meta.get("binary_size_bytes", "0"))
except ValueError:
    before_size = after_size = 0
if before_size and after_size:
    size_delta = after_size - before_size
    if size_delta > max(262144, before_size // 100):
        failures.append(f"binary size grew by {size_delta} bytes beyond the 1%/256KiB allowance")
else:
    size_delta = 0

print("PF06 memory comparison (positive deltas are regressions):")
print(f"  startup end RSS delta: {startup_delta:.0f} KiB")
print(f"  scorecard end RSS delta: {score_delta:.0f} KiB")
print(f"  hidden end RSS delta: {hidden_delta:.0f} KiB")
print(f"  hidden retained-over-startup delta: {retained_delta:.0f} KiB")
print(f"  hidden release before/after: {hidden_release_before:.0f}/{hidden_release_after:.0f} KiB")
print(f"  binary size before/after/delta: {before_size}/{after_size}/{size_delta} bytes")
if failures:
    for failure in failures:
        print(f"FAIL: {failure}", file=sys.stderr)
    raise SystemExit(1)
print("PF06 memory comparison PASS")
