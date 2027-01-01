#!/usr/bin/env bash
# Run all final quality gates strictly sequentially. No gate starts until the
# preceding process has exited; each heavyweight child is cgroup-capped.
# The coverage component is deliberately last because it performs the full
# sequential instrumented compile/test measurement and is the most expensive gate.
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
"$ROOT/.devin/check-static.sh"
"$ROOT/.devin/check-leaks.sh"
"$ROOT/.devin/check-cpu.sh"
"$ROOT/.devin/measure-pf05-protection-idle.sh" "$ROOT/target/release/spacenetmond" 10 "${PF05_DAEMON_WAKEUP_BUDGET:-8}"
"$ROOT/.devin/check-security.sh"
"$ROOT/.devin/check-coverage.sh"
echo "quality-gate: PASS"
