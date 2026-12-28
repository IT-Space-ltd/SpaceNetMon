#!/usr/bin/env python3
"""Validate the DT19 Store A budget artifact produced by the external Xvfb harness."""
import json
import sys
from pathlib import Path

path = Path(sys.argv[1] if len(sys.argv) > 1 else ".devin/verification/dt19-budget/assistant-budget.json")
if not path.is_file():
    print(f"dt19-budget: missing {path}", file=sys.stderr)
    raise SystemExit(1)
try:
    data = json.loads(path.read_text(encoding="utf-8"))
except (OSError, json.JSONDecodeError) as error:
    print(f"dt19-budget: cannot parse {path}: {error}", file=sys.stderr)
    raise SystemExit(1)

comparison = data.get("continuous_work_comparison")
if not isinstance(comparison, dict):
    print("dt19-budget: missing continuous work comparison", file=sys.stderr)
    raise SystemExit(1)
cpu_delta = comparison.get("cpu_percentage_point_delta_open_minus_closed")
wake_delta = comparison.get("scheduler_events_per_second_delta_open_minus_closed")
if not isinstance(cpu_delta, (int, float)) or not isinstance(wake_delta, (int, float)):
    print("dt19-budget: CPU/wake-up deltas are missing or non-numeric", file=sys.stderr)
    raise SystemExit(1)

store = data.get("assistant_store")
counts = store.get("counts") if isinstance(store, dict) else None
if not isinstance(counts, dict) or "assistant_status_history" not in counts:
    print("dt19-budget: assistant store summary lacks assistant_status_history count", file=sys.stderr)
    raise SystemExit(1)

print(f"dt19-budget: paused open-minus-closed CPU delta {cpu_delta:.3f} percentage points")
print(f"dt19-budget: paused open-minus-closed scheduler-event delta {wake_delta:.3f}/s")
print(f"dt19-budget: assistant_status_history rows {counts['assistant_status_history']}")
print(f"dt19-budget: logical assistant content {store.get('logical_size_bytes')} bytes")
if cpu_delta > 0.3:
    print("dt19-budget: FAIL idle CPU rose by more than 0.3 percentage points", file=sys.stderr)
    raise SystemExit(1)
if wake_delta > 2.0:
    print("dt19-budget: FAIL wake-ups rose by more than 2 per second", file=sys.stderr)
    raise SystemExit(1)
print("dt19-budget: PASS")
