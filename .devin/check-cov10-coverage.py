#!/usr/bin/env python3
"""COV10 verification: measure-check snm-app library 90% function coverage.

The measurement itself is produced by .devin/coverage-baseline.py --measure-only
in the external verifier. This script uses the same scope aggregation code,
records exact after-numbers in docs/coverage-decisions.md, and fails when the
Slint-independent snm-app library remains below the 90% function-coverage target.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE_SCRIPT = ROOT / ".devin" / "coverage-baseline.py"
DECISIONS_DOC = ROOT / "docs" / "coverage-decisions.md"
START = "<!-- COV10-RESULTS:START -->"
END = "<!-- COV10-RESULTS:END -->"

# Immediate pre-COV10 post-TORG06 production-source measurement. The queue row's
# 88.25% label is the stale pre-TORG COV07 figure (5468/6196), not a like-for-like
# denominator after tests moved out of measured production source files.
BASELINE_COVERED = 3520
BASELINE_COUNT = 4098

spec = importlib.util.spec_from_file_location("coverage_baseline", BASELINE_SCRIPT)
if spec is None or spec.loader is None:
    raise SystemExit(f"cannot load {BASELINE_SCRIPT}")
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)

scope = {scope.key: scope for scope in module.scopes()}["snm-app-lib"]
aggregate = module.aggregate_scope(scope, allow_incomplete=False)
if aggregate is None:
    raise SystemExit("snm-app library: missing measurement")

before_percent = BASELINE_COVERED * 100.0 / BASELINE_COUNT
percent = aggregate.functions_percent
delta = aggregate.functions_covered - BASELINE_COVERED
delta_text = f"+{delta}" if delta >= 0 else str(delta)
lines = [
    f"- `snm-app` library target: before {BASELINE_COVERED}/{BASELINE_COUNT} ({before_percent:.2f}%), "
    f"after {aggregate.functions_covered}/{aggregate.functions_count} ({percent:.2f}%), "
    f"delta {delta_text} executed functions."
]
if aggregate.functions_count != BASELINE_COUNT:
    lines.append(
        f"  Note: instrumented function count changed from {BASELINE_COUNT} to "
        f"{aggregate.functions_count}; inspect the current diff before interpreting the delta."
    )

replacement = "\n".join(
    [
        START,
        "",
        "External COV10 coverage measurement:",
        "",
        *lines,
        "",
        "No additional manual exclusion was applied to any function present in the Linux-instrumented denominator. The before number is the immediate post-TORG06 production-source measurement; the stale pre-TORG COV07 figure is documented only to explain the queue's original 88.25% baseline label and is not used as a COV10 exclusion. Target-specific Windows/macOS implementation branches absent from Linux coverage objects remain documented platform gaps rather than claimed runtime coverage. Capture, privileged-helper, IPC, LAN, GeoIP, icon, database, scorecard, Assistant, and parsing behavior is counted through hermetic, read-only, loopback, isolated-file, synthetic-fixture, absent-daemon, or explicitly non-public inputs; tests do not mutate the host firewall, system DNS, installed service registration, real capture devices, or real user state. The target is evaluated against the complete Linux-instrumented Slint-independent `snm-app` library scope.",
        "",
        END,
    ]
)

document = DECISIONS_DOC.read_text(encoding="utf-8")
if START not in document or END not in document:
    raise SystemExit(f"{DECISIONS_DOC} lacks COV10 result markers")
prefix, rest = document.split(START, 1)
_, suffix = rest.split(END, 1)
DECISIONS_DOC.write_text(prefix + replacement + suffix, encoding="utf-8")
print("\n".join(lines))

if percent < 90.0:
    print(
        f"COV10 coverage gate failed: snm-app library {percent:.2f}% is below the required 90.00%",
        file=sys.stderr,
    )
    raise SystemExit(1)
print("COV10 coverage gate passed")
