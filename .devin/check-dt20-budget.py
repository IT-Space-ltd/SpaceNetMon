#!/usr/bin/env python3
"""Validate the DT20 Store B budget artifact produced by the external Xvfb harness."""
import json
import sys
from pathlib import Path

path = Path(sys.argv[1] if len(sys.argv) > 1 else ".devin/verification/dt20-budget/assistant-budget.json")
if not path.is_file():
    print(f"dt20-budget: missing {path}", file=sys.stderr)
    raise SystemExit(1)
try:
    data = json.loads(path.read_text(encoding="utf-8"))
except (OSError, json.JSONDecodeError) as error:
    print(f"dt20-budget: cannot parse {path}: {error}", file=sys.stderr)
    raise SystemExit(1)

comparison = data.get("continuous_work_comparison")
if not isinstance(comparison, dict):
    print("dt20-budget: missing continuous work comparison", file=sys.stderr)
    raise SystemExit(1)
cpu_delta = comparison.get("cpu_percentage_point_delta_open_minus_closed")
wake_delta = comparison.get("scheduler_events_per_second_delta_open_minus_closed")
if not isinstance(cpu_delta, (int, float)) or not isinstance(wake_delta, (int, float)):
    print("dt20-budget: CPU/wake-up deltas are missing or non-numeric", file=sys.stderr)
    raise SystemExit(1)

store = data.get("assistant_store")
if not isinstance(store, dict):
    print("dt20-budget: missing assistant store summary", file=sys.stderr)
    raise SystemExit(1)
counts = store.get("counts")
required = [
    "assistant_app_seen",
    "assistant_app_port",
    "assistant_country_seen",
    "assistant_device_history",
]
if not isinstance(counts, dict) or any(table not in counts for table in required):
    print("dt20-budget: assistant store summary lacks one or more Store B counts", file=sys.stderr)
    raise SystemExit(1)
if not isinstance(store.get("network_history_logical_bytes"), int):
    print("dt20-budget: assistant store summary lacks Store B logical bytes", file=sys.stderr)
    raise SystemExit(1)

print(f"dt20-budget: paused open-minus-closed CPU delta {cpu_delta:.3f} percentage points")
print(f"dt20-budget: paused open-minus-closed scheduler-event delta {wake_delta:.3f}/s")
print("dt20-budget: Store B rows " + ",".join(f"{table}={counts[table]}" for table in required))
print(f"dt20-budget: logical assistant content {store.get('logical_size_bytes')} bytes")
if cpu_delta > 0.3:
    print("dt20-budget: FAIL idle CPU rose by more than 0.3 percentage points", file=sys.stderr)
    raise SystemExit(1)
if wake_delta > 2.0:
    print("dt20-budget: FAIL wake-ups rose by more than 2 per second", file=sys.stderr)
    raise SystemExit(1)
print("dt20-budget: PASS")
