#!/usr/bin/env python3
"""Validate the final applied PF11 executable-size delta against the conservative ceiling."""
import csv
import json
import sys
from pathlib import Path

if len(sys.argv) != 3:
    raise SystemExit("usage: check-pf11-final-size.py <pf11-output-dir> <repo-root>")

out = Path(sys.argv[1])
root = Path(sys.argv[2])
selection = json.loads((out / "selection.json").read_text(encoding="utf-8"))
baseline = None
with (out / "binary-sizes.csv").open(newline="", encoding="utf-8") as handle:
    for row in csv.DictReader(handle):
        if row["variant"] == "baseline":
            baseline = row
            break
if baseline is None:
    raise SystemExit("baseline binary-size row is missing")

result = {
    "selected_variant": selection.get("selected_variant", "none"),
    "selected_levels": selection.get("selected_levels") or {},
    "baseline_combined_bytes": int(baseline["combined_bytes"]),
    "ceiling_bytes": 1024 * 1024,
    "ceiling_percent": 2.0,
}
if selection.get("selected_variant", "none") == "none":
    result["status"] = "not-applicable-no-selected-override"
else:
    app = (root / "target/release/spacenetmon").stat().st_size
    daemon = (root / "target/release/spacenetmond").stat().st_size
    combined = app + daemon
    delta = combined - int(baseline["combined_bytes"])
    delta_pct = delta / int(baseline["combined_bytes"]) * 100.0
    result.update({
        "final_spacenetmon_bytes": app,
        "final_spacenetmond_bytes": daemon,
        "final_combined_bytes": combined,
        "combined_delta_bytes": delta,
        "combined_delta_percent": delta_pct,
    })
    if delta > result["ceiling_bytes"] or delta_pct > result["ceiling_percent"]:
        result["status"] = "fail"
        (out / "final-size-validation.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        raise SystemExit(
            f"final PF11 combined binary growth {delta} bytes ({delta_pct:.2f}%) exceeds the conservative ceiling"
        )
    result["status"] = "pass"
(out / "final-size-validation.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"pf11-final-size: {result['status']}")
