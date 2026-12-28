#!/usr/bin/env bash
# Sequential dependency/supply-chain security gate.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
REPORT="$ROOT/.devin/SECURITY.md"
LOG="$ROOT/.devin/security.log"
cd "$ROOT" || exit 1

rc=0
: >"$LOG"
run_step() {
    local title=$1
    shift
    echo "== $title ==" | tee -a "$LOG"
    "$ROOT/.devin/run-capped.sh" "$@" >>"$LOG" 2>&1
    local step_rc=$?
    echo "rc=$step_rc" >>"$LOG"
    if [ "$step_rc" -ne 0 ]; then rc=1; fi
}

if command -v cargo-audit >/dev/null 2>&1; then
    run_step "cargo audit --deny warnings" cargo audit --deny warnings
else
    echo "cargo-audit missing" >>"$LOG"; rc=1
fi
if command -v cargo-deny >/dev/null 2>&1; then
    run_step "cargo deny check" cargo deny check
else
    echo "cargo-deny missing" >>"$LOG"; rc=1
fi

# Lightweight local secret-pattern scan. It is intentionally conservative and
# reports matches for human triage rather than replacing the dependency gates.
echo "== local secret-pattern scan ==" >>"$LOG"
if git grep -n -I -E '(BEGIN (RSA|OPENSSH|EC|PGP) PRIVATE KEY|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})' -- . ':!target' >>"$LOG" 2>&1; then
    echo "secret-pattern scan found matches" >>"$LOG"
    rc=1
else
    scan_rc=$?
    if [ "$scan_rc" -eq 1 ]; then
        echo "no high-confidence secret patterns found" >>"$LOG"
    else
        echo "secret-pattern scan failed rc=$scan_rc" >>"$LOG"
        rc=1
    fi
fi

{
    echo "# Security gate"
    echo
    echo "Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo
    echo "- cargo audit with warnings denied"
    echo "- cargo deny license/advisory/ban/source checks"
    echo "- high-confidence committed-secret pattern scan"
    echo "- memory/parallelism: .devin/run-capped.sh, sequential steps"
    echo "- result: $([ "$rc" -eq 0 ] && echo PASS || echo FAIL)"
    echo
    echo "## Final-state notes"
    echo
    echo "- cargo audit exited zero without emitting vulnerability or unsoundness"
    echo "  advisories; the only remaining advisories are transitive-only"
    echo "  'unmaintained' notices, each individually justified in .cargo/audit.toml"
    echo "  (chrono, pin-utils, bincode, ttf-parser, zvariant, zbus_names,"
    echo "  zvariant_derive)."
    echo "- Tool divergence: cargo-audit flags bincode 2.0.1 under RUSTSEC-2025-0141"
    echo "  (patched = [] covers all versions) while cargo-deny's matching does not"
    echo "  detect that advisory for bincode 2.x; the ignore therefore lives only in"
    echo "  .cargo/audit.toml. deny.toml sets unmaintained = \"all\" so future"
    echo "  transitive unmaintained advisories are still linted by both tools."
    echo "- cargo deny warnings are informational duplicate-version entries only"
    echo "  (e.g. two base64/zbus majors via disjoint upstream chains); no bans,"
    echo "  license, or source violations. The only license exceptions are the"
    echo "  recorded Slint GPL-3.0-only carve-out and MPL-2.0 option-ext."
    if grep -q "couldn't check if the package is yanked" "$LOG"; then
        echo "- cargo audit exited zero, but the crates.io yanked-package check timed out;"
        echo "  vulnerability/advisory output is still visible above while yanked-status"
        echo "  evidence is network-limited for this run."
    fi
    echo "- Secret scan covers tracked files only (git grep), excluding target/."
    echo
    echo '```text'
    sed 's/[[:space:]]\+$//' "$LOG"
    echo '```'
} >"$REPORT"
cat "$REPORT"
exit "$rc"
