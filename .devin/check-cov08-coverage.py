#!/usr/bin/env python3
"""COV08 verification: measure-check small-crate 90% function coverage.

The measurement itself is produced by .devin/coverage-baseline.py --measure-only
in the external verifier. This script uses the same scope aggregation code,
records exact after-numbers in docs/coverage-decisions.md, and fails when
snm-ipc, snm-dns, or snm-fw remains below the 90% function-coverage target.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE_SCRIPT = ROOT / ".devin" / "coverage-baseline.py"
DECISIONS_DOC = ROOT / "docs" / "coverage-decisions.md"
START = "<!-- COV08-RESULTS:START -->"
END = "<!-- COV08-RESULTS:END -->"

# Immediate pre-COV08 measurements from the post-TORG06 final coverage gate.
# TORG removed test functions from measured production-source denominators, so
# these are intentionally not the earlier pre-TORG COV07 series numbers.
BASELINE = {
    "snm-ipc": (13, 15),
    "snm-dns": (229, 267),
    "snm-fw": (272, 313),
}

spec = importlib.util.spec_from_file_location("coverage_baseline", BASELINE_SCRIPT)
if spec is None or spec.loader is None:
    raise SystemExit(f"cannot load {BASELINE_SCRIPT}")
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)

scope_by_key = {scope.key: scope for scope in module.scopes()}
lines = []
failures = []
for key in ("snm-ipc", "snm-dns", "snm-fw"):
    aggregate = module.aggregate_scope(scope_by_key[key], allow_incomplete=False)
    if aggregate is None:
        failures.append(f"{key}: missing measurement")
        continue
    before_covered, before_count = BASELINE[key]
    before_percent = before_covered * 100.0 / before_count
    percent = aggregate.functions_percent
    delta = aggregate.functions_covered - before_covered
    delta_text = f"+{delta}" if delta >= 0 else str(delta)
    lines.append(
        f"- `{key}`: before {before_covered}/{before_count} ({before_percent:.2f}%), "
        f"after {aggregate.functions_covered}/{aggregate.functions_count} ({percent:.2f}%), "
        f"delta {delta_text} executed functions."
    )
    if aggregate.functions_count != before_count:
        lines.append(
            f"  Note: instrumented function count changed from {before_count} to "
            f"{aggregate.functions_count}; inspect the current diff before interpreting the delta."
        )
    if percent < 90.0:
        failures.append(f"{key}: {percent:.2f}% is below the required 90.00%")

replacement = "\n".join(
    [
        START,
        "",
        "External COV08 coverage measurement:",
        "",
        *lines,
        "",
        "No additional manual exclusion was applied to any function present in the Linux-instrumented denominator. The before numbers are the immediate post-TORG06 measurements because moving tests out of production source changed LLVM denominator accounting; they are not a new COV08 exclusion. Windows-only `crates/snm-fw/src/windows.rs` backend internals and target-specific branches absent from Linux coverage objects remain documented platform gaps rather than claimed runtime coverage. Host-independent Windows/macOS planner behavior is counted when compiled and run on Linux, but actual Windows/macOS enforcement is not runtime-validated. The target is evaluated against the complete Linux-instrumented scope.",
        "",
        END,
    ]
)

document = DECISIONS_DOC.read_text(encoding="utf-8")
if START not in document or END not in document:
    raise SystemExit(f"{DECISIONS_DOC} lacks COV08 result markers")
prefix, rest = document.split(START, 1)
_, suffix = rest.split(END, 1)
DECISIONS_DOC.write_text(prefix + replacement + suffix, encoding="utf-8")
print("\n".join(lines))

if failures:
    print("COV08 coverage gate failed:", file=sys.stderr)
    for failure in failures:
        print(f"- {failure}", file=sys.stderr)
    raise SystemExit(1)
print("COV08 coverage gate passed")
