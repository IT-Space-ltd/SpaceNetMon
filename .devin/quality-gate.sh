#!/usr/bin/env bash
# Run all final quality gates strictly sequentially. No gate starts until the
# preceding process has exited; each heavyweight child is cgroup-capped.
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
"$ROOT/.devin/check-static.sh"
"$ROOT/.devin/check-leaks.sh"
"$ROOT/.devin/check-cpu.sh"
"$ROOT/.devin/check-security.sh"
echo "quality-gate: PASS"
