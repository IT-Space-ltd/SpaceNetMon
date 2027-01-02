#!/usr/bin/env python3
"""COV09 verification: measure-check snm-daemon 90% function coverage.

The measurement itself is produced by .devin/coverage-baseline.py --measure-only
in the external verifier. This script uses the same scope aggregation code,
records exact after-numbers in docs/coverage-decisions.md, and fails when
snm-daemon remains below the 90% function-coverage target.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE_SCRIPT = ROOT / ".devin" / "coverage-baseline.py"
DECISIONS_DOC = ROOT / "docs" / "coverage-decisions.md"
START = "<!-- COV09-RESULTS:START -->"
END = "<!-- COV09-RESULTS:END -->"

# Immediate pre-COV09 post-TORG06 production-source measurement. The earlier
# COV07 final report's 1164/1311 (88.79%) daemon number was generated before
# the TORG denominator correction and is not the like-for-like baseline.
BASELINE_COVERED = 743
BASELINE_COUNT = 874

spec = importlib.util.spec_from_file_location("coverage_baseline", BASELINE_SCRIPT)
if spec is None or spec.loader is None:
    raise SystemExit(f"cannot load {BASELINE_SCRIPT}")
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)

scope = {scope.key: scope for scope in module.scopes()}["snm-daemon"]
aggregate = module.aggregate_scope(scope, allow_incomplete=False)
if aggregate is None:
    raise SystemExit("snm-daemon: missing measurement")

before_percent = BASELINE_COVERED * 100.0 / BASELINE_COUNT
percent = aggregate.functions_percent
delta = aggregate.functions_covered - BASELINE_COVERED
delta_text = f"+{delta}" if delta >= 0 else str(delta)
lines = [
    f"- `snm-daemon`: before {BASELINE_COVERED}/{BASELINE_COUNT} ({before_percent:.2f}%), "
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
        "External COV09 coverage measurement:",
        "",
        *lines,
        "",
        "No additional manual exclusion was applied to any function present in the Linux-instrumented denominator. The before number is the immediate post-TORG06 production-source measurement; the stale pre-TORG COV07 figure is documented only to explain the queue's original 88.79% baseline label and is not used as a COV09 exclusion. Windows service/backend internals in `crates/snm-daemon/src/win_service.rs` and target-specific branches absent from Linux coverage objects remain documented platform gaps rather than claimed runtime coverage. Linux netns/NFQUEUE cases remain environment-limited evidence; loopback, isolated-state, malformed-input, validation, IPC, and fail-closed behavior is counted without mutating the host firewall, system DNS, installed service registration, or real user state. The target is evaluated against the complete Linux-instrumented `crates/snm-daemon/src/` scope.",
        "",
        END,
    ]
)

document = DECISIONS_DOC.read_text(encoding="utf-8")
if START not in document or END not in document:
    raise SystemExit(f"{DECISIONS_DOC} lacks COV09 result markers")
prefix, rest = document.split(START, 1)
_, suffix = rest.split(END, 1)
DECISIONS_DOC.write_text(prefix + replacement + suffix, encoding="utf-8")
print("\n".join(lines))

if percent < 90.0:
    print(f"COV09 coverage gate failed: snm-daemon {percent:.2f}% is below the required 90.00%", file=sys.stderr)
    raise SystemExit(1)
print("COV09 coverage gate passed")
