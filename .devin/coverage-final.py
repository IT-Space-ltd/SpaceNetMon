#!/usr/bin/env python3
"""Final coverage gate and report generator.

This script consumes the JSON measurements produced by coverage-baseline.py,
enforces the owner-visible 90% function-execution threshold for every required
scope, counts the lightweight Gherkin behaviour scenarios, and renders
docs/coverage-final-report.md.  COV07 created the repeatable gate at 85%;
COV12 raised the same metric's enforcement threshold to 90%.  It is
development-time tooling only.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE_SCRIPT = ROOT / ".devin" / "coverage-baseline.py"
FINAL_REPORT = ROOT / "docs" / "coverage-final-report.md"
FEATURE_DIR = ROOT / "tests" / "features"
MIN_GHERKIN_SCENARIOS = 22
THRESHOLD_PERCENT = 90

BASELINE = {
    "snm-core": (293, 395),
    "snm-ipc": (4, 17),
    "snm-dns": (235, 355),
    "snm-fw": (389, 491),
    "snm-daemon": (783, 1353),
    "snm-app-lib": (5044, 6196),
    "snm-app-binary": (338, 2257),
    "snm-app-ui": (0, 2),
}

# Post-TORG06 measurement immediately before the COV08-COV11 90% series.
# This is the like-for-like production-source baseline for that series; raw
# COV00 comparisons span the test relocation and therefore mix behavioral
# coverage with LLVM file-accounting changes.
SERIES90_BASELINE = {
    "snm-core": (314, 324),
    "snm-ipc": (13, 15),
    "snm-dns": (229, 267),
    "snm-fw": (272, 313),
    "snm-daemon": (743, 874),
    "snm-app-lib": (3520, 4098),
    "snm-app-binary": (1836, 2146),
    "snm-app-ui": (2, 2),
}

SCOPE_ORDER = (
    "snm-core",
    "snm-ipc",
    "snm-dns",
    "snm-fw",
    "snm-daemon",
    "snm-app-lib",
    "snm-app-binary",
    "snm-app-ui",
)

SCOPE_DISPLAY = {
    "snm-core": "snm-core",
    "snm-ipc": "snm-ipc",
    "snm-dns": "snm-dns",
    "snm-fw": "snm-fw",
    "snm-daemon": "snm-daemon",
    "snm-app-lib": "snm-app library target",
    "snm-app-binary": "snm-app binary modules",
    "snm-app-ui": "snm-app-ui generated Slint expansion",
}

SCOPE_UNCOVERED_WHY = {
    "snm-core": (
        "The residual zero-count entries are additional validation, parser, helper, error, closure, or generic-instantiation "
        "paths in shared domain code that the behaviour suite did not execute. They are not platform-absent code; "
        "the aggregate target leaves limited room for this residual surface without claiming that every branch is complete."
    ),
    "snm-ipc": (
        "The residual zero-count entries are rare endpoint-selection, framing, or socket error cleanup branches. "
        "The real in-process IPC round trip is covered, while unusual local-socket failure shapes remain host-dependent."
    ),
    "snm-dns": (
        "The dominant residual paths are live resolver/upstream failure shapes and system-DNS ownership or platform-command "
        "error branches that must not be exercised destructively against the host. Windows/macOS-only implementation branches "
        "are absent from Linux objects entirely rather than hidden in this table."
    ),
    "snm-fw": (
        "The dominant residual paths are privileged firewall mutation failures, uncommon kernel/tool error shapes, and "
        "platform backend operations that require their real operating system. Host-independent planners and parsers are in scope; "
        "inoperative Windows/macOS `cfg` implementation branches are absent from Linux objects rather than manually excluded."
    ),
    "snm-daemon": (
        "The dominant residual paths are privileged service installation, live kernel/netlink/socket failure shapes, shutdown "
        "ordering, and environment-limited enforcement paths. Network-namespace enforcement evidence remains dependent on the "
        "documented namespace environment, and Windows service internals do not exist in Linux coverage objects."
    ),
    "snm-app-lib": (
        "The dominant residual paths are live packet capture/device behaviour, active LAN probe outcomes, host icon/identity "
        "metadata variation, real network download/service integration, daemon interaction errors, and environment-dependent "
        "error branches. Tests intentionally use isolated, loopback, absent-daemon, disabled, or read-only seams rather than "
        "mutating host firewall/DNS/services/capture devices or contacting network services."
    ),
    "snm-app-binary": (
        "The dominant residual paths are real desktop/tray/window lifecycle integration, platform backends, real file dialogs, "
        "privileged service elevation, downloads, signal/shutdown ordering, and event-loop interleavings that the headless harness "
        "cannot honestly reproduce as desktop evidence. Some residual helper error branches also remain. The measured headless "
        "run is not claimed as real Windows/macOS/FreeBSD or physical-display runtime validation."
    ),
    "snm-app-ui": (
        "Generated Slint expansion is measured only for honesty and is outside the product target. Any residual generated code "
        "would test compiler output rather than hand-written product behaviour."
    ),
}


def load_baseline_module():
    spec = importlib.util.spec_from_file_location("coverage_baseline", BASELINE_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {BASELINE_SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


baseline_module = load_baseline_module()


@dataclass(frozen=True)
class GateRow:
    key: str
    title: str
    target_label: str
    target_required: bool
    baseline_covered: int
    baseline_count: int
    series_baseline_covered: int
    series_baseline_count: int
    covered: int
    count: int
    uncovered_files: tuple[object, ...]

    @property
    def baseline_percent(self) -> float:
        return baseline_module.percent(self.baseline_covered, self.baseline_count)

    @property
    def percent(self) -> float:
        return baseline_module.percent(self.covered, self.count)

    @property
    def series_baseline_percent(self) -> float:
        return baseline_module.percent(self.series_baseline_covered, self.series_baseline_count)

    @property
    def series_covered_delta(self) -> int:
        return self.covered - self.series_baseline_covered

    @property
    def series_denominator_note(self) -> str:
        if self.count == self.series_baseline_count:
            return "unchanged"
        return f"{self.series_baseline_count} → {self.count}"

    @property
    def uncovered_count(self) -> int:
        return self.count - self.covered

    @property
    def passes(self) -> bool:
        if not self.target_required:
            return True
        return self.count > 0 and self.covered * 100 >= self.count * THRESHOLD_PERCENT


@dataclass(frozen=True)
class FeatureStats:
    files: tuple[tuple[str, int], ...]

    @property
    def total(self) -> int:
        return sum(count for _, count in self.files)


def fmt_percent(value: float) -> str:
    return f"{value:.2f}%"


def signed(value: int) -> str:
    return f"+{value}" if value >= 0 else str(value)


def collect_gate_rows() -> tuple[GateRow, ...]:
    scope_by_key = {scope.key: scope for scope in baseline_module.scopes()}
    rows: list[GateRow] = []
    for key in SCOPE_ORDER:
        scope = scope_by_key[key]
        aggregate = baseline_module.aggregate_scope(scope, allow_incomplete=False)
        if aggregate is None:
            raise RuntimeError(f"missing coverage aggregate for {key}")
        baseline_covered, baseline_count = BASELINE[key]
        series_baseline_covered, series_baseline_count = SERIES90_BASELINE[key]
        uncovered = tuple(
            sorted(
                (row for row in aggregate.rows if row.uncovered_functions > 0),
                key=lambda row: (-row.uncovered_functions, row.functions_percent, row.filename),
            )
        )
        rows.append(
            GateRow(
                key=key,
                title=SCOPE_DISPLAY[key],
                target_label=scope.target_label,
                target_required=scope.target_required,
                baseline_covered=baseline_covered,
                baseline_count=baseline_count,
                series_baseline_covered=series_baseline_covered,
                series_baseline_count=series_baseline_count,
                covered=aggregate.functions_covered,
                count=aggregate.functions_count,
                uncovered_files=uncovered,
            )
        )
    return tuple(rows)


def count_gherkin_scenarios(feature_dir: Path = FEATURE_DIR) -> FeatureStats:
    files: list[tuple[str, int]] = []
    if feature_dir.is_dir():
        for path in sorted(feature_dir.glob("*.feature")):
            count = 0
            for line in path.read_text(encoding="utf-8").splitlines():
                if re.match(r"^\s*Scenario(?: Outline)?:\s*\S", line):
                    count += 1
            files.append((path.name, count))
    return FeatureStats(tuple(files))


def gate_failures(rows: tuple[GateRow, ...], feature_stats: FeatureStats) -> list[str]:
    failures: list[str] = []
    for row in rows:
        if row.target_required and row.count == 0:
            failures.append(f"{row.title}: measured scope contains zero functions")
        elif row.target_required and not row.passes:
            failures.append(
                f"{row.title}: {fmt_percent(row.percent)} is below the required {THRESHOLD_PERCENT}.00% "
                f"({row.covered}/{row.count})"
            )
    if not feature_stats.files:
        failures.append("no Gherkin .feature files were found")
    elif feature_stats.total < MIN_GHERKIN_SCENARIOS:
        failures.append(
            f"Gherkin scenario count {feature_stats.total} is below the established minimum {MIN_GHERKIN_SCENARIOS}"
        )
    return failures


def canonical_fingerprint(rows: tuple[GateRow, ...], feature_stats: FeatureStats) -> str:
    payload = {
        "threshold": THRESHOLD_PERCENT,
        "min_gherkin_scenarios": MIN_GHERKIN_SCENARIOS,
        "gherkin_total": feature_stats.total,
        "rows": [
            {
                "key": row.key,
                "baseline": [row.baseline_covered, row.baseline_count],
                "series90_baseline": [row.series_baseline_covered, row.series_baseline_count],
                "covered": row.covered,
                "count": row.count,
                "target_required": row.target_required,
                "uncovered_files": [
                    [item.filename, item.functions_covered, item.functions_count]
                    for item in row.uncovered_files
                ],
            }
            for row in rows
        ],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def markdown_escape(text: str) -> str:
    return text.replace("|", "\\|")


def render_report(
    rows: tuple[GateRow, ...],
    feature_stats: FeatureStats,
    metadata: dict[str, str],
) -> str:
    failures = gate_failures(rows, feature_stats)
    status = "PASS" if not failures else "FAIL"
    fingerprint = canonical_fingerprint(rows, feature_stats)
    generated_at = metadata.get("generated_at_utc", "unknown")
    total_uncovered = sum(row.uncovered_count for row in rows if row.target_required)

    lines: list[str] = [
        "# Coverage final report",
        "",
        "Generated by `.devin/coverage-final.py` as the current final coverage measurement. Do not edit the measurement tables by hand; rerun the documented coverage gate instead.",
        "",
        "## Gate result",
        "",
        f"- Gate status: **{status}**",
        f"- Generated at: {generated_at}",
        f"- Tool: `{metadata.get('cargo_llvm_cov', 'cargo-llvm-cov unknown')}` with `{metadata.get('rustc', 'rustc unknown')}`",
        f"- Host: `{metadata.get('host', 'unknown')}`",
        f"- Git HEAD at report generation: `{metadata.get('git_head', 'unknown')}` (the measured tree may contain uncommitted automation/docs for the row being finalized)",
        f"- Required threshold: at least {THRESHOLD_PERCENT}% of instrumented source functions executed at least once in every required crate/scope after the documented scope exclusions.",
        "- Canonical repeatable gate: `.devin/check-coverage.sh` (internally memory-capped through `.devin/run-capped.sh`).",
        "- Exact measurement implementation: `.devin/run-capped.sh python3 .devin/coverage-baseline.py --measure` followed by `.devin/run-capped.sh python3 .devin/coverage-final.py --write-report`.",
        "- Measurement hygiene: before using a custom coverage target directory/profile combination, the measurement wrapper fail-closed cleans all workspace-member artifacts in that exact directory and removes stale LLVM profile files. This prevents cargo-llvm-cov's object scan from merging pre-edit or prior-profile objects as zero-count functions at obsolete line numbers.",
        "- Cost boundary: this is deliberately heavyweight external-phase instrumentation. It performs seven sequential instrumented compile/test measurements, including the memory-heavy `snm-app` binary/generated-UI target; implementation, repair, and finalize agents must not run it inside their own agent scope.",
        "",
    ]
    if failures:
        lines.extend(["### Gate failures", ""])
        lines.extend(f"- {failure}" for failure in failures)
        lines.append("")

    lines.extend(
        [
            "## Per-scope before/after function coverage",
            "",
            "The COV00 before numbers are the fixed original baseline for provenance. Because TORG moved test functions out of measured production files, raw COV00-to-current numerator/denominator comparisons mix behavior coverage with test-location accounting. The 90% series before numbers are therefore the like-for-like post-TORG06 production-source measurement immediately before COV08; COV12 after numbers come from the current LLVM JSON measurement used to generate this report. A 90% covered delta is the change in functions executed at least once across COV08-COV12; denominator changes are called out separately.",
            "",
            "| Scope | COV00 before | 90% series before | COV12 after | 90% covered delta | Series denominator | Gate |",
            "| --- | ---: | ---: | ---: | ---: | --- | --- |",
        ]
    )
    for row in rows:
        gate = "excluded" if not row.target_required else ("PASS" if row.passes else "FAIL")
        lines.append(
            "| {} | {}/{} ({}) | {}/{} ({}) | {}/{} ({}) | {} | {} | {} |".format(
                row.title,
                row.baseline_covered,
                row.baseline_count,
                fmt_percent(row.baseline_percent),
                row.series_baseline_covered,
                row.series_baseline_count,
                fmt_percent(row.series_baseline_percent),
                row.covered,
                row.count,
                fmt_percent(row.percent),
                signed(row.series_covered_delta),
                row.series_denominator_note,
                gate,
            )
        )

    lines.extend(
        [
            "",
            "## Documented exclusions and interpretation boundaries",
            "",
            "- `snm-app-ui` generated Slint expansion is measured for honesty but excluded from the product target because it is compiler-generated layout/rendering glue; covering it primarily tests the Slint compiler rather than SpaceNetMon behaviour.",
            "- Utility binaries under `crates/snm-app/src/bin/` are outside the owner's COV00 scope list and are not separate required function-coverage scopes. Shared library code they exercise can still count in the app-library scope.",
            "- The COV05 headless harness file `cov05_tests.rs` and ordinary test-only modules are excluded from product binary-module scope as test scaffolding; they are not production behaviour.",
            "- No additional manual production-function exclusion is applied inside any required scope. COV12 raises the threshold without adding exceptions: every required percentage above is evaluated against the complete Linux-instrumented denominator for that scope using the established scope boundaries.",
            "- Windows-only and macOS-only implementation branches behind inoperative `cfg(target_os)` gates are absent from Linux coverage objects. They are neither counted nor claimed as covered; host-independent planners/parsers that compile on Linux remain in scope.",
            "- Ignored, network-dependent, release-performance, and externally gated tests are not part of the default measurement. Linux network-namespace enforcement evidence remains environment-limited.",
            "- LLVM counts a function as covered when it executes at least once. This is not line or branch completion inside every individual function. After TORG05, test functions live outside measured production source files; remaining cfg(test) scaffolding or alternate test implementations in production files are documented exceptions rather than a substitute for meaningful behavioural assertions.",
            "- LLVM can account closures and generic instantiations as separate functions. The remaining-uncovered inventory is therefore file-level rather than a misleading raw-symbol dump; exact zero-count symbols remain inspectable in the ignored LLVM JSON artifacts.",
            "",
            "## Gherkin behaviour suite",
            "",
            f"Total scenarios: **{feature_stats.total}** (established minimum: {MIN_GHERKIN_SCENARIOS}).",
            "",
            "| Feature file | Scenarios |",
            "| --- | ---: |",
        ]
    )
    for filename, count in feature_stats.files:
        lines.append(f"| `{markdown_escape(filename)}` | {count} |")
    lines.extend(
        [
            "",
            "The plain-language feature files are mapped to hand-written Rust integration tests in `tests/crates/snm-daemon/cov06_firewall_prompt_behaviour.rs`, `tests/crates/snm-app/cov06_behaviour.rs`, and `tests/crates/snm-dns/cov06_adblock_behaviour.rs`. `tests/support/gherkin.rs` validates feature shape and exact scenario-name registration drift during the ordinary workspace test run.",
            "",
            "## Remaining uncovered code",
            "",
            f"Across the required scopes, {total_uncovered} instrumented functions still have a zero execution count in this Linux measurement. The owner-visible target is an aggregate per-scope threshold, not a claim that every file or branch is complete. The tables below are the complete file-level inventory of scoped files with at least one zero-count function; they do not include target-specific implementation branches that were absent from Linux objects.",
            "",
            "Why these remain uncovered, honestly: they are principally narrow error/edge paths, closure/generic-instantiation accounting entries, and live host/kernel/network/desktop integration paths that the default Linux behaviour suite cannot execute safely or deterministically without privileged mutation, real devices/services, non-Linux runtime systems, or fake platform evidence. Because documented cfg(test) scaffolding can still occupy production files, a zero-count table entry is not automatically a production defect; it is the exact residual measurement surface rather than a hidden exclusion.",
        ]
    )

    for row in rows:
        lines.extend(["", f"### {row.title}", ""])
        lines.append(SCOPE_UNCOVERED_WHY[row.key])
        lines.append("")
        if not row.uncovered_files:
            lines.append("No zero-count functions remain in this measured scope.")
            continue
        lines.extend(
            [
                "| File | Functions covered | Uncovered functions | Function coverage |",
                "| --- | ---: | ---: | ---: |",
            ]
        )
        for item in row.uncovered_files:
            lines.append(
                f"| `{markdown_escape(item.filename)}` | {item.functions_covered}/{item.functions_count} | "
                f"{item.uncovered_functions} | {fmt_percent(item.functions_percent)} |"
            )

    lines.extend(
        [
            "",
            "## Repeatability",
            "",
            "1. Run `.devin/check-coverage.sh` from the repository root, or let external task verification run it.",
            f"2. The script sequentially measures all coverage scopes inside the fail-closed memory-capped harness, rewrites this report, writes `.devin/COVERAGE.md`, and exits nonzero when any required scope falls below {THRESHOLD_PERCENT}% or the established Gherkin suite regresses.",
            "3. Coverage JSON and instrumented build artifacts remain ignored local evidence under `target/coverage-baseline/`; the committed report is the inspectable summary.",
            "",
            "No release, tag, version bump, runtime dependency, application behavior change, platform-support expansion, or Windows/macOS/FreeBSD runtime-validation claim is part of COV12.",
            "",
            f"<!-- COVERAGE-FINAL-FINGERPRINT: {fingerprint} -->",
            "",
        ]
    )
    return "\n".join(lines)


def write_report() -> tuple[tuple[GateRow, ...], FeatureStats, list[str]]:
    rows = collect_gate_rows()
    feature_stats = count_gherkin_scenarios()
    metadata = baseline_module.current_metadata()
    content = render_report(rows, feature_stats, metadata)
    FINAL_REPORT.parent.mkdir(parents=True, exist_ok=True)
    FINAL_REPORT.write_text(content, encoding="utf-8")
    failures = gate_failures(rows, feature_stats)
    print(f"wrote {FINAL_REPORT.relative_to(ROOT)}")
    for row in rows:
        target = "required" if row.target_required else "excluded"
        print(
            f"{row.title}: {row.covered}/{row.count} ({fmt_percent(row.percent)}), "
            f"baseline {row.baseline_covered}/{row.baseline_count} ({fmt_percent(row.baseline_percent)}), {target}"
        )
    print(f"Gherkin scenarios: {feature_stats.total} across {len(feature_stats.files)} feature files")
    return rows, feature_stats, failures


def check_report() -> None:
    if not FINAL_REPORT.is_file():
        raise RuntimeError(f"missing {FINAL_REPORT}")
    rows = collect_gate_rows()
    feature_stats = count_gherkin_scenarios()
    document = FINAL_REPORT.read_text(encoding="utf-8")
    expected = canonical_fingerprint(rows, feature_stats)
    marker = f"<!-- COVERAGE-FINAL-FINGERPRINT: {expected} -->"
    errors: list[str] = []
    if marker not in document:
        errors.append("report fingerprint does not match the current measurement JSON and Gherkin suite")
    for required_text in (
        "## Per-scope before/after function coverage",
        "## Documented exclusions and interpretation boundaries",
        "## Gherkin behaviour suite",
        "## Remaining uncovered code",
        "snm-app-ui generated Slint expansion",
        "No additional manual production-function exclusion",
    ):
        if required_text not in document:
            errors.append(f"report lacks required section/text: {required_text}")
    failures = gate_failures(rows, feature_stats)
    errors.extend(failures)
    if errors:
        raise RuntimeError("; ".join(errors))
    print(f"coverage final report matches the current measurement JSON and passes the {THRESHOLD_PERCENT}% gate")


def self_test() -> None:
    row_type = baseline_module.CoverageRow
    aggregate_rows = (
        row_type("crates/example/src/lib.rs", 100, 90, 120, 100, 160, 130),
    )
    uncovered = tuple(row for row in aggregate_rows if row.uncovered_functions > 0)
    passing = GateRow("snm-core", "snm-core", "library target", True, 1, 2, 80, 100, 90, 100, uncovered)
    failing = GateRow("snm-core", "snm-core", "library target", True, 1, 2, 80, 100, 89, 100, uncovered)
    excluded = GateRow("snm-app-ui", "snm-app-ui generated Slint expansion", "generated UI", False, 0, 2, 0, 2, 0, 2, uncovered)
    stats = FeatureStats((("example.feature", MIN_GHERKIN_SCENARIOS),))
    if gate_failures((passing,), stats):
        raise RuntimeError("self-test: exact 90% coverage must pass")
    failing_messages = gate_failures((failing,), stats)
    if not failing_messages:
        raise RuntimeError("self-test: 89% coverage must fail")
    if not any("below the required 90.00%" in failure for failure in failing_messages):
        raise RuntimeError("self-test: below-threshold failure must name the required 90.00% gate")
    if gate_failures((excluded,), stats):
        raise RuntimeError("self-test: excluded generated UI must not enforce the target")
    low_stats = FeatureStats((("example.feature", MIN_GHERKIN_SCENARIOS - 1),))
    if not any("Gherkin scenario count" in failure for failure in gate_failures((passing,), low_stats)):
        raise RuntimeError("self-test: missing Gherkin regression failure")
    with tempfile.TemporaryDirectory() as temporary:
        feature_dir = Path(temporary)
        (feature_dir / "sample.feature").write_text(
            "Feature: Sample\n\n  Scenario: One\n    Given a thing\n  Scenario: Two\n    When it happens\n",
            encoding="utf-8",
        )
        counted = count_gherkin_scenarios(feature_dir)
        if counted.total != 2 or counted.files != (("sample.feature", 2),):
            raise RuntimeError(f"self-test: bad scenario count {counted}")
    metadata = {
        "generated_at_utc": "self-test",
        "cargo_llvm_cov": "self-test",
        "rustc": "self-test",
        "host": "self-test",
        "git_head": "self-test",
    }
    rendered = render_report((passing,), stats, metadata)
    for required in (
        "Gate status: **PASS**",
        "Total scenarios: **22**",
        "crates/example/src/lib.rs",
        "COVERAGE-FINAL-FINGERPRINT",
    ):
        if required not in rendered:
            raise RuntimeError(f"self-test: rendered report lacks {required}")
    failed_rendered = render_report((failing,), stats, metadata)
    for required in (
        "Gate status: **FAIL**",
        "snm-core: 89.00% is below the required 90.00% (89/100)",
    ):
        if required not in failed_rendered:
            raise RuntimeError(f"self-test: failed rendered report lacks {required}")
    print("coverage-final self-test passed")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write-report", action="store_true", help="write docs/coverage-final-report.md and enforce the gate")
    parser.add_argument("--check", action="store_true", help="validate the committed report against current measurement JSON and enforce the gate")
    parser.add_argument("--self-test", action="store_true", help="run dependency-free helper self-tests")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    try:
        selected = sum(1 for value in (args.write_report, args.check, args.self_test) if value)
        if selected != 1:
            raise RuntimeError("choose exactly one of --write-report, --check, or --self-test")
        if args.self_test:
            self_test()
            return 0
        if args.write_report:
            _, _, failures = write_report()
            if failures:
                print("coverage final gate failed:", file=sys.stderr)
                for failure in failures:
                    print(f"- {failure}", file=sys.stderr)
                return 1
            print("coverage final gate passed")
            return 0
        if args.check:
            check_report()
            return 0
    except Exception as error:
        print(f"coverage-final: error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
