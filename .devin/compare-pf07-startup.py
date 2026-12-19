#!/usr/bin/env python3
import json
import sys
from pathlib import Path

if len(sys.argv) != 3:
    raise SystemExit("usage: compare-pf07-startup.py <baseline-root> <after-root>")

baseline_root = Path(sys.argv[1])
after_root = Path(sys.argv[2])
rows = []
for mode, before_name, after_name in [
    ("fresh", "startup-baseline", "startup-after-fresh"),
    ("warm", "startup-baseline-warm", "startup-after-warm"),
]:
    before_path = baseline_root / before_name / "startup-summary.json"
    after_path = after_root / after_name / "startup-summary.json"
    before = json.loads(before_path.read_text())
    after = json.loads(after_path.read_text())
    rows.append((mode, before, after))

print("PF07 startup comparison (Linux/Xvfb; lower is better)")
for mode, before, after in rows:
    print(f"[{mode}]")
    for key, label, unit in [
        ("first_paint_ms", "first paint", "ms"),
        ("first_viewable_ms", "first viewable", "ms"),
        ("final_cpu_percent_of_one_thread", "10s CPU", "% of one thread"),
        ("final_rss_kb", "final RSS", "KiB"),
        ("final_cpu_ticks", "10s CPU ticks", "ticks"),
    ]:
        b = before.get(key)
        a = after.get(key)
        if b is None or a is None:
            print(f"  {label}: before={b} after={a} (unmeasurable)")
            continue
        delta = a - b
        if key.endswith("_ms"):
            print(f"  {label}: before={b:.1f} {unit}, after={a:.1f} {unit}, delta={delta:+.1f} {unit}")
        elif key == "final_cpu_percent_of_one_thread":
            print(f"  {label}: before={b:.2f} {unit}, after={a:.2f} {unit}, delta={delta:+.2f}")
        else:
            print(f"  {label}: before={b} {unit}, after={a} {unit}, delta={delta:+} {unit}")
    print(f"  seeded rows: before={before.get('final_seed_rows')} after={after.get('final_seed_rows')}")
