#!/usr/bin/env python3
"""Validate the DT28b app-health wiring budget artifact produced by the external Xvfb harness."""
import json
import sys
from pathlib import Path

path = Path(sys.argv[1] if len(sys.argv) > 1 else ".devin/verification/dt28b-budget/assistant-budget.json")
if not path.is_file():
    print(f"dt28b-budget: missing {path}", file=sys.stderr)
    raise SystemExit(1)
try:
    data = json.loads(path.read_text(encoding="utf-8"))
except (OSError, json.JSONDecodeError) as error:
    print(f"dt28b-budget: cannot parse {path}: {error}", file=sys.stderr)
    raise SystemExit(1)

comparison = data.get("continuous_work_comparison")
if not isinstance(comparison, dict):
    print("dt28b-budget: missing continuous work comparison", file=sys.stderr)
    raise SystemExit(1)
cpu_delta = comparison.get("cpu_percentage_point_delta_open_minus_closed")
wake_delta = comparison.get("scheduler_events_per_second_delta_open_minus_closed")
if not isinstance(cpu_delta, (int, float)) or not isinstance(wake_delta, (int, float)):
    print("dt28b-budget: CPU/wake-up deltas are missing or non-numeric", file=sys.stderr)
    raise SystemExit(1)
if data.get("network_isolation") != "linux-user-network-namespace":
    print("dt28b-budget: idle evidence was not produced in the isolated Linux network namespace", file=sys.stderr)
    raise SystemExit(1)
if comparison.get("comparison_method") != "median_open_minus_closed_delta_of_adjacent_pairs" or comparison.get("paired_cycle_count", 0) < 3:
    print("dt28b-budget: idle evidence does not contain at least three paired open/closed cycles", file=sys.stderr)
    raise SystemExit(1)

store = data.get("assistant_store")
if not isinstance(store, dict) or not isinstance(store.get("logical_size_bytes"), int):
    print("dt28b-budget: missing assistant logical store size", file=sys.stderr)
    raise SystemExit(1)

print(f"dt28b-budget: paused open-minus-closed CPU delta {cpu_delta:.3f} percentage points")
print(f"dt28b-budget: paused open-minus-closed scheduler-event delta {wake_delta:.3f}/s")
print(f"dt28b-budget: logical assistant content {store.get('logical_size_bytes')} bytes")
if cpu_delta > 0.3:
    print("dt28b-budget: FAIL idle CPU rose by more than 0.3 percentage points", file=sys.stderr)
    raise SystemExit(1)
if wake_delta > 2.0:
    print("dt28b-budget: FAIL wake-ups rose by more than 2 per second", file=sys.stderr)
    raise SystemExit(1)
print("dt28b-budget: PASS")
