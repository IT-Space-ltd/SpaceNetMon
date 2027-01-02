#!/usr/bin/env python3
"""COV00 coverage measurement and baseline report generation.

The script is intentionally sequential: the repository's memory-capped task
workflow forbids parallel build/test execution.  It is a development-time
wrapper around cargo-llvm-cov only; no coverage dependency is added to any
shipped crate.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

ROOT = Path(__file__).resolve().parents[1]
COVERAGE_ROOT = ROOT / "target" / "coverage-baseline"
JSON_DIR = COVERAGE_ROOT / "json"
BUILD_ROOT = COVERAGE_ROOT / "build"
METADATA_PATH = COVERAGE_ROOT / "generation-metadata.json"
BASELINE_DOC = ROOT / "docs" / "coverage-baseline.md"


@dataclass(frozen=True)
class Measurement:
    key: str
    title: str
    package: str
    target_dir_name: str
    selection: tuple[str, ...]
    features: tuple[str, ...] = ()
    extra_report_packages: tuple[str, ...] = ()
    profile: str | None = None

    @property
    def json_path(self) -> Path:
        return JSON_DIR / f"{self.key}.json"

    @property
    def target_dir(self) -> Path:
        return BUILD_ROOT / self.target_dir_name


MEASUREMENTS: tuple[Measurement, ...] = (
    Measurement("snm-core", "snm-core library", "snm-core", "support", ("--tests",)),
    Measurement("snm-ipc", "snm-ipc library", "snm-ipc", "support", ("--tests",)),
    Measurement("snm-dns", "snm-dns library", "snm-dns", "support", ("--tests",)),
    Measurement("snm-fw", "snm-fw library", "snm-fw", "support", ("--tests",)),
    Measurement("snm-daemon", "snm-daemon binary", "snm-daemon", "support", ("--tests",)),
    Measurement(
        "snm-app-lib",
        "snm-app library target",
        "snm-app",
        "app-lib",
        ("--tests",),
        ("--no-default-features",),
    ),
    Measurement(
        "snm-app-binary",
        "snm-app spacenetmon binary target",
        "snm-app",
        "app-binary",
        ("--bin", "spacenetmon"),
        (),
        ("snm-app-ui",),
        "coverage-app-binary",
    ),
)

MEASUREMENT_BY_KEY = {measurement.key: measurement for measurement in MEASUREMENTS}


@dataclass(frozen=True)
class CoverageRow:
    filename: str
    functions_count: int
    functions_covered: int
    lines_count: int
    lines_covered: int
    regions_count: int
    regions_covered: int

    @property
    def functions_percent(self) -> float:
        return percent(self.functions_covered, self.functions_count)

    @property
    def lines_percent(self) -> float:
        return percent(self.lines_covered, self.lines_count)

    @property
    def regions_percent(self) -> float:
        return percent(self.regions_covered, self.regions_count)

    @property
    def uncovered_functions(self) -> int:
        return self.functions_count - self.functions_covered

    @property
    def additional_functions_for_85(self) -> int:
        if self.functions_count == 0:
            return 0
        return max(0, math.ceil(self.functions_count * 0.85) - self.functions_covered)


@dataclass(frozen=True)
class Aggregate:
    rows: tuple[CoverageRow, ...]

    @property
    def functions_count(self) -> int:
        return sum(row.functions_count for row in self.rows)

    @property
    def functions_covered(self) -> int:
        return sum(row.functions_covered for row in self.rows)

    @property
    def lines_count(self) -> int:
        return sum(row.lines_count for row in self.rows)

    @property
    def lines_covered(self) -> int:
        return sum(row.lines_covered for row in self.rows)

    @property
    def regions_count(self) -> int:
        return sum(row.regions_count for row in self.rows)

    @property
    def regions_covered(self) -> int:
        return sum(row.regions_covered for row in self.rows)

    @property
    def functions_percent(self) -> float:
        return percent(self.functions_covered, self.functions_count)

    @property
    def lines_percent(self) -> float:
        return percent(self.lines_covered, self.lines_count)

    @property
    def regions_percent(self) -> float:
        return percent(self.regions_covered, self.regions_count)

    @property
    def uncovered_functions(self) -> int:
        return self.functions_count - self.functions_covered

    @property
    def additional_functions_for_85(self) -> int:
        if self.functions_count == 0:
            return 0
        return max(0, math.ceil(self.functions_count * 0.85) - self.functions_covered)


def percent(covered: int, count: int) -> float:
    if count == 0:
        return 100.0
    return covered * 100.0 / count


def fmt_percent(value: float) -> str:
    return f"{value:.2f}%"


def shell_join(args: Iterable[str]) -> str:
    import shlex

    return " ".join(shlex.quote(arg) for arg in args)


def run_capture(args: list[str]) -> str:
    result = subprocess.run(args, cwd=ROOT, text=True, capture_output=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"{shell_join(args)} failed: {result.stderr.strip()}")
    return result.stdout.strip()


def measurement_command(measurement: Measurement) -> list[str]:
    command = [
        "cargo",
        "llvm-cov",
        *(arg for package in (measurement.package, *measurement.extra_report_packages) for arg in ("-p", package)),
        *measurement.selection,
        *measurement.features,
        *(("--profile", measurement.profile) if measurement.profile is not None else ()),
        "--no-fail-fast",
        "--locked",
        "--json",
        "--output-path",
        str(measurement.json_path.relative_to(ROOT)),
        "--",
        "--test-threads=1",
    ]
    return command


CARGO_CACHEDIR_TAG = """Signature: 8a477f597d28d172789f06886806bc55
# This file is a cache directory tag created by cargo.
# For information about cache directory tags see https://bford.info/cachedir/
"""


def ensure_cargo_cachedir_tag(target_dir: Path) -> None:
    """Mark script-created target dirs as Cargo cache dirs.

    Cargo refuses `cargo clean --target-dir` without this marker.  Creating the
    directory ourselves before Cargo runs otherwise turns every cargo-llvm-cov
    clean step into a warning and makes repeated measurements less isolated.
    """

    tag = target_dir / "CACHEDIR.TAG"
    if not tag.is_file():
        tag.write_text(CARGO_CACHEDIR_TAG, encoding="utf-8")


def remove_stale_ui_objects(target_dir: Path) -> int:
    """Remove generated snm-app-ui objects from a target dir where they must not appear.

    cargo-llvm-cov scans object files by filename.  The generated UI crate's
    source lives inside crates/snm-app/src/ui.rs, so a stale object in the
    no-default-features library measurement would otherwise be misinterpreted
    as in-scope uncovered code.  Only files under this script's own ignored
    coverage build directory are removed.
    """

    if not target_dir.exists():
        return 0
    removed = 0
    for path in target_dir.rglob("*"):
        if not path.is_file():
            continue
        name = path.name
        if "snm_app_ui" in name or "snm-app-ui" in name:
            path.unlink()
            removed += 1
    return removed


def measurement_env(target_dir: Path) -> dict[str, str]:
    env = os.environ.copy()
    env.update(
        {
            "CARGO_BUILD_JOBS": "1",
            "CARGO_NET_CONCURRENCY": "1",
            "MAKEFLAGS": "-j1",
            "RAYON_NUM_THREADS": "1",
            "TOKIO_WORKER_THREADS": "1",
            "CARGO_LLVM_COV_TARGET_DIR": str(target_dir.relative_to(ROOT)),
        }
    )
    return env


def clean_workspace_measurement_artifacts(target_dir: Path, profile: str | None = None) -> None:
    """Remove stale workspace-owned objects before a measurement invocation.

    cargo-llvm-cov discovers object files by scanning its target directory.  Its
    automatic per-command cleanup is package-scoped, and the COV07 failure
    showed that stale pre-edit `snm-core` objects left by dependent-crate
    measurements could be merged as zero-count functions at their old line
    numbers.  Clean every workspace member in the exact custom target directory
    once per invocation instead: current-source duplicates are merged by LLVM,
    while stale pre-edit objects cannot masquerade as newly uncovered code.
    Third-party build cache entries are intentionally retained. A named
    measurement profile needs its own clean invocation because Cargo's default
    clean does not remove custom-profile artifacts. LLVM profile files and
    doctest executables are measurement-local state rather than Cargo package
    artifacts, so they are removed explicitly as well.
    """

    if not target_dir.exists():
        return
    relative_target = str(target_dir.relative_to(ROOT))
    base_command = [
        "cargo",
        "clean",
        "--workspace",
        "--target-dir",
        relative_target,
        "--locked",
    ]
    commands = [base_command]
    if profile is not None:
        commands.append([*base_command, "--profile", profile])
    for command in commands:
        print(f"==> {shell_join(command)}", flush=True)
        result = subprocess.run(command, cwd=ROOT, check=False)
        if result.returncode != 0:
            raise RuntimeError(f"workspace coverage-artifact cleanup failed for {relative_target}")

    for pattern in ("*.profraw", "*.profdata", "*-profraw-list"):
        for path in target_dir.glob(pattern):
            if path.is_file() or path.is_symlink():
                path.unlink()
    doctest_dir = target_dir / "doctestbins"
    if doctest_dir.exists():
        shutil.rmtree(doctest_dir)


def measure_one(measurement: Measurement) -> None:
    measurement.json_path.parent.mkdir(parents=True, exist_ok=True)
    measurement.target_dir.mkdir(parents=True, exist_ok=True)
    ensure_cargo_cachedir_tag(measurement.target_dir)
    if measurement.key == "snm-app-lib":
        removed = remove_stale_ui_objects(measurement.target_dir)
        if removed:
            print(f"removed {removed} stale snm-app-ui object(s) from {measurement.target_dir}")
    measurement.json_path.unlink(missing_ok=True)

    command = measurement_command(measurement)
    env = measurement_env(measurement.target_dir)
    print(f"==> {shell_join(command)}", flush=True)
    print(f"    CARGO_LLVM_COV_TARGET_DIR={env['CARGO_LLVM_COV_TARGET_DIR']}", flush=True)
    result = subprocess.run(command, cwd=ROOT, env=env, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"coverage measurement failed for {measurement.key} with exit {result.returncode}")
    if not measurement.json_path.is_file():
        raise RuntimeError(f"coverage measurement did not write {measurement.json_path}")


def measure(selected: set[str] | None = None) -> None:
    subprocess.run(
        ["cargo", "llvm-cov", "--version"],
        cwd=ROOT,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    cleaned_target_dirs: set[tuple[Path, str | None]] = set()
    for measurement in MEASUREMENTS:
        if selected is not None and measurement.key not in selected:
            continue
        clean_key = (measurement.target_dir, measurement.profile)
        if clean_key not in cleaned_target_dirs:
            clean_workspace_measurement_artifacts(measurement.target_dir, measurement.profile)
            cleaned_target_dirs.add(clean_key)
        measure_one(measurement)


def normalize_filename(filename: str) -> str:
    normalized = filename.replace("\\", "/")
    path = Path(normalized)
    if path.is_absolute():
        try:
            return path.resolve().relative_to(ROOT).as_posix()
        except ValueError:
            return path.as_posix()
    return os.path.normpath(normalized).replace("\\", "/")


def load_rows(path: Path) -> tuple[CoverageRow, ...]:
    with path.open(encoding="utf-8") as handle:
        report = json.load(handle)
    data = report.get("data")
    if not isinstance(data, list) or len(data) != 1:
        raise RuntimeError(f"{path} does not contain exactly one merged llvm-cov data object")
    rows: dict[str, CoverageRow] = {}
    for file_entry in data[0].get("files", []):
        filename = normalize_filename(file_entry.get("filename", ""))
        summary = file_entry.get("summary", {})
        functions = summary.get("functions", {})
        lines = summary.get("lines", {})
        regions = summary.get("regions", {})
        row = CoverageRow(
            filename=filename,
            functions_count=int(functions.get("count", 0)),
            functions_covered=int(functions.get("covered", 0)),
            lines_count=int(lines.get("count", 0)),
            lines_covered=int(lines.get("covered", 0)),
            regions_count=int(regions.get("count", 0)),
            regions_covered=int(regions.get("covered", 0)),
        )
        if filename in rows:
            raise RuntimeError(f"{path} contains duplicate file summary for {filename}")
        rows[filename] = row
    return tuple(rows.values())


def binary_module_files() -> set[str]:
    main = ROOT / "crates" / "snm-app" / "src" / "main.rs"
    result = {"crates/snm-app/src/main.rs"}
    for line in main.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^mod\s+([A-Za-z0-9_]+)\s*;\s*$", line)
        if not match:
            continue
        module = match.group(1)
        if module in {"tests", "cov05_tests"}:
            # Test-only harness modules are not product binary modules. Keeping
            # them out preserves the documented preference for separate test
            # files instead of letting scaffolding alter the product target.
            continue
        flat = Path("crates/snm-app/src") / f"{module}.rs"
        nested = Path("crates/snm-app/src") / module / "mod.rs"
        if (ROOT / flat).is_file():
            result.add(flat.as_posix())
        elif (ROOT / nested).is_file():
            result.add(nested.as_posix())
        else:
            raise RuntimeError(f"binary module declared in main.rs has no source file: {module}")
    return result


def is_app_ui_file(filename: str) -> bool:
    return (
        filename == "crates/snm-app/src/ui.rs"
        or (filename.startswith("crates/snm-app/src/") and filename.endswith(".slint"))
        or filename.startswith("crates/snm-app-ui/src/")
    )


def is_app_binary_file(filename: str, binary_files: set[str]) -> bool:
    if filename in binary_files:
        return True
    for binary_file in binary_files:
        if binary_file.endswith("/mod.rs"):
            prefix = binary_file[: -len("/mod.rs")] + "/"
            if filename.startswith(prefix):
                return True
    return False


def is_app_library_file(filename: str, binary_files: set[str]) -> bool:
    if not filename.startswith("crates/snm-app/src/") or not filename.endswith(".rs"):
        return False
    if filename.startswith("crates/snm-app/src/bin/"):
        return False
    if is_app_ui_file(filename) or is_app_binary_file(filename, binary_files):
        return False
    return True


def support_package_filter(package: str) -> Callable[[str], bool]:
    prefix = f"crates/{package}/src/"

    def accept(filename: str) -> bool:
        return filename.startswith(prefix) and filename.endswith(".rs")

    return accept


@dataclass(frozen=True)
class Scope:
    key: str
    title: str
    measurement_key: str
    target_label: str
    target_required: bool
    accept: Callable[[str], bool]


def scopes() -> tuple[Scope, ...]:
    binary_files = binary_module_files()
    return (
        Scope("snm-core", "snm-core", "snm-core", "library target", True, support_package_filter("snm-core")),
        Scope("snm-ipc", "snm-ipc", "snm-ipc", "library target", True, support_package_filter("snm-ipc")),
        Scope("snm-dns", "snm-dns", "snm-dns", "library target", True, support_package_filter("snm-dns")),
        Scope("snm-fw", "snm-fw", "snm-fw", "library target", True, support_package_filter("snm-fw")),
        Scope("snm-daemon", "snm-daemon", "snm-daemon", "binary crate", True, support_package_filter("snm-daemon")),
        Scope(
            "snm-app-lib",
            "snm-app library target",
            "snm-app-lib",
            "library target",
            True,
            lambda filename: is_app_library_file(filename, binary_files),
        ),
        Scope(
            "snm-app-binary",
            "snm-app binary modules",
            "snm-app-binary",
            "spacenetmon binary target",
            True,
            lambda filename: is_app_binary_file(filename, binary_files),
        ),
        Scope(
            "snm-app-ui",
            "snm-app-ui generated Slint expansion",
            "snm-app-binary",
            "generated UI (measured, excluded from the 85% product target)",
            False,
            is_app_ui_file,
        ),
    )


def aggregate_scope(scope: Scope, allow_incomplete: bool) -> Aggregate | None:
    measurement = MEASUREMENT_BY_KEY[scope.measurement_key]
    if not measurement.json_path.is_file():
        if allow_incomplete:
            return None
        raise RuntimeError(f"missing coverage JSON for {measurement.key}: {measurement.json_path}")
    rows = tuple(row for row in load_rows(measurement.json_path) if scope.accept(row.filename))
    if not rows and not allow_incomplete:
        raise RuntimeError(f"no files matched coverage scope {scope.key} in {measurement.json_path}")
    return Aggregate(rows)


def collect_aggregates(allow_incomplete: bool) -> dict[str, Aggregate | None]:
    return {scope.key: aggregate_scope(scope, allow_incomplete) for scope in scopes()}


def current_metadata() -> dict[str, str]:
    try:
        git_head = run_capture(["git", "rev-parse", "HEAD"])
    except Exception:
        git_head = "unknown"
    return {
        "generated_at_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "cargo_llvm_cov": run_capture(["cargo", "llvm-cov", "--version"]),
        "rustc": run_capture(["rustc", "--version"]),
        "host": platform.platform(),
        "git_head": git_head,
    }


def load_or_create_metadata(write: bool) -> dict[str, str]:
    if not write and METADATA_PATH.is_file():
        return json.loads(METADATA_PATH.read_text(encoding="utf-8"))
    metadata = current_metadata()
    if write:
        METADATA_PATH.parent.mkdir(parents=True, exist_ok=True)
        METADATA_PATH.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return metadata


def markdown_escape(text: str) -> str:
    return text.replace("|", "\\|")


def render_measurement_commands() -> list[str]:
    lines = []
    for measurement in MEASUREMENTS:
        env_prefix = f"CARGO_LLVM_COV_TARGET_DIR={measurement.target_dir.relative_to(ROOT)}"
        lines.append(f"- `{env_prefix} {shell_join(measurement_command(measurement))}`")
    return lines


def render_baseline(metadata: dict[str, str], allow_incomplete: bool) -> str:
    aggregates = collect_aggregates(allow_incomplete)
    scope_list = scopes()
    lines: list[str] = [
        "# Coverage baseline",
        "",
        "Generated by `.devin/coverage-baseline.py` for COV00. Do not edit the measurement tables by hand; rerun the documented measurement instead.",
        "",
        "## Measurement provenance",
        "",
        f"- Generated at: {metadata.get('generated_at_utc', 'unknown')}",
        f"- Tool: `{metadata.get('cargo_llvm_cov', 'cargo-llvm-cov unknown')}` with `{metadata.get('rustc', 'rustc unknown')}`",
        f"- Host: `{metadata.get('host', 'unknown')}`",
        f"- Git HEAD at measurement: `{metadata.get('git_head', 'unknown')}` (the measured working tree may additionally contain uncommitted COV00 automation/docs before finalize)",
        "- Profile data comes from non-release test binaries with LLVM source-based instrumentation. Ignored tests are not run, matching `cargo test` defaults. Six scopes use the ordinary test/dev profiles; the `snm-app` binary measurement uses the dedicated `coverage-app-binary` profile, which keeps the product binary unoptimized but compiles only the generated `snm-app-ui` dependency with size optimization and finer codegen partitioning to reduce LLVM-instrumented rustc codegen memory pressure inside the 4 GiB external memory cap.",
        "- Function coverage means LLVM's count of source functions with a non-zero execution count divided by all instrumented source functions in the scoped files. It is not per-function line coverage.",
        "",
        "## Exact measurement commands",
        "",
        "The supported top-level invocation is:",
        "",
        "```bash",
        ".devin/run-capped.sh python3 .devin/coverage-baseline.py --measure --write-docs",
        "```",
        "",
        "Before the first measurement in each custom target directory/profile combination, the script fail-closed cleans all workspace-member artifacts in that exact directory and removes stale LLVM profile files. The `snm-app` binary measurement performs both the default clean and an explicit `coverage-app-binary` profile clean because Cargo does not remove custom-profile artifacts through the default clean. This is required because cargo-llvm-cov scans object files in the target directory; otherwise objects compiled from a pre-edit source layout or prior profile can be merged as zero-count functions at obsolete line numbers. Third-party dependency build cache entries are retained.",
        "",
        "The script then executes these cargo-llvm-cov commands strictly sequentially:",
        "",
        *render_measurement_commands(),
        "",
        "## Per-scope function coverage",
        "",
        "| Scope | Target | Functions covered | Function coverage | Line coverage | Region coverage | Additional covered functions needed for 85% |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]

    missing: list[str] = []
    for scope in scope_list:
        aggregate = aggregates[scope.key]
        if aggregate is None:
            missing.append(scope.title)
            lines.append(
                f"| {scope.title} | {scope.target_label} | not measured | not measured | not measured | not measured | not measured |"
            )
            continue
        additional_for_85: int | str = (
            aggregate.additional_functions_for_85 if scope.target_required else "excluded"
        )
        lines.append(
            "| {} | {} | {}/{} | {} | {} | {} | {} |".format(
                scope.title,
                scope.target_label,
                aggregate.functions_covered,
                aggregate.functions_count,
                fmt_percent(aggregate.functions_percent),
                fmt_percent(aggregate.lines_percent),
                fmt_percent(aggregate.regions_percent),
                additional_for_85,
            )
        )

    lines.extend(
        [
            "",
            "## Gap analysis ordered for COV01-COV05",
            "",
            "Files are ordered by the estimated number of additional covered functions needed for that file to reach 85%, then by total uncovered functions and ascending function coverage. This is a work ordering aid for the per-crate target, not a claim that each file has an individual 85% requirement or that every uncovered function is equally important. Generated UI is listed for measurement honesty but is excluded from the product target for the reasons in `docs/coverage-decisions.md`.",
            "",
        ]
    )

    for scope in scope_list:
        aggregate = aggregates[scope.key]
        lines.extend(["", f"### {scope.title}", ""])
        if aggregate is None:
            lines.append("Not measured in this incomplete report; run the full external measurement.")
            continue
        if not aggregate.rows:
            lines.append("No scoped files were present in the LLVM report.")
            continue
        ordered = sorted(
            aggregate.rows,
            key=lambda row: (-row.additional_functions_for_85, -row.uncovered_functions, row.functions_percent, row.filename),
        )
        lines.extend(
            [
                "| Rank | File | Functions covered | Function coverage | Uncovered functions |",
                "| ---: | --- | ---: | ---: | ---: |",
            ]
        )
        for rank, row in enumerate(ordered, 1):
            lines.append(
                f"| {rank} | `{markdown_escape(row.filename)}` | {row.functions_covered}/{row.functions_count} | {fmt_percent(row.functions_percent)} | {row.uncovered_functions} |"
            )

    lines.extend(["", "## Incomplete measurements", ""])
    if missing:
        for title in missing:
            lines.append(f"- {title}: not measured in this partial report.")
    else:
        lines.append("None; every required COV00 measurement completed.")
    lines.extend(
        [
            "",
            "## Platform and interpretation caveats",
            "",
            "- This is Linux x86_64 compile/test coverage. Windows-only and macOS-only code behind inoperative `cfg(target_os)` branches is not instrumented in this run, so it is neither counted nor claimed as covered. Host-independent Windows/macOS planners and parser fixtures that compile on Linux are counted.",
            "- `snm-app-ui` is measured because the owner asked for a baseline, but it is generated Slint compiler output rather than hand-written product logic; see `docs/coverage-decisions.md` before treating its percentage as a product defect.",
            "- Utility binaries under `crates/snm-app/src/bin/` are outside the owner's COV00 scope list and their entrypoint files are not included in either snm-app target aggregate.",
            "- LLVM coverage counts inline unit-test functions when they live in the same source file as production code. This is the standard cargo-llvm-cov function metric used for comparability across COV01-COV07; COV01 and later rows must still write real behavior tests rather than relying on that accounting artifact.",
            "",
        ]
    )
    return "\n".join(lines)


def write_docs() -> None:
    metadata = load_or_create_metadata(write=True)
    content = render_baseline(metadata, allow_incomplete=False)
    BASELINE_DOC.parent.mkdir(parents=True, exist_ok=True)
    BASELINE_DOC.write_text(content, encoding="utf-8")
    print(f"wrote {BASELINE_DOC.relative_to(ROOT)}")


def write_incomplete_docs() -> None:
    metadata = load_or_create_metadata(write=True)
    content = render_baseline(metadata, allow_incomplete=True)
    BASELINE_DOC.parent.mkdir(parents=True, exist_ok=True)
    BASELINE_DOC.write_text(content, encoding="utf-8")
    print(f"wrote incomplete implementation-phase report {BASELINE_DOC.relative_to(ROOT)}")


def parse_summary_table(document: str) -> dict[str, tuple[int, int]]:
    rows: dict[str, tuple[int, int]] = {}
    in_table = False
    for line in document.splitlines():
        if line.startswith("| Scope | Target |"):
            in_table = True
            continue
        if in_table and line.startswith("| ---"):
            continue
        if in_table:
            if not line.startswith("|"):
                break
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            if len(cells) >= 3 and "/" in cells[2]:
                covered, count = cells[2].split("/", 1)
                rows[cells[0]] = (int(covered), int(count))
    return rows


def check_docs() -> None:
    if not BASELINE_DOC.is_file():
        raise RuntimeError(f"missing {BASELINE_DOC}")
    document = BASELINE_DOC.read_text(encoding="utf-8")
    expected = collect_aggregates(allow_incomplete=False)
    actual = parse_summary_table(document)
    errors: list[str] = []
    for scope in scopes():
        aggregate = expected[scope.key]
        assert aggregate is not None
        got = actual.get(scope.title)
        want = (aggregate.functions_covered, aggregate.functions_count)
        if got != want:
            errors.append(f"{scope.title}: document summary {got!r} != measured {want!r}")
        if aggregate.functions_count == 0:
            errors.append(f"{scope.title}: zero functions in measured scope")
    if "not measured" in document:
        errors.append("document still contains an incomplete 'not measured' row")
    if "cargo-llvm-cov" not in document or "CARGO_LLVM_COV_TARGET_DIR" not in document:
        errors.append("document lacks exact cargo-llvm-cov invocation evidence")
    if errors:
        raise RuntimeError("; ".join(errors))
    print("coverage baseline documentation matches the committed measurement JSON")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--measure", action="store_true", help="run all coverage measurements sequentially")
    parser.add_argument(
        "--measure-only",
        choices=sorted(MEASUREMENT_BY_KEY),
        nargs="+",
        help="run only selected measurements (used by per-crate COV verification; not the canonical full baseline)",
    )
    parser.add_argument("--write-docs", action="store_true", help="write docs/coverage-baseline.md from complete measurements")
    parser.add_argument(
        "--write-incomplete-docs",
        action="store_true",
        help="write a clearly partial implementation-phase report when app measurements are intentionally deferred",
    )
    parser.add_argument("--check", action="store_true", help="validate docs/coverage-baseline.md against measurement JSON")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    try:
        if args.measure or args.measure_only:
            selected = set(args.measure_only) if args.measure_only else None
            measure(selected)
        if args.write_docs:
            write_docs()
        if args.write_incomplete_docs:
            write_incomplete_docs()
        if args.check:
            check_docs()
        if not (args.measure or args.measure_only or args.write_docs or args.write_incomplete_docs or args.check):
            raise RuntimeError("choose --measure, --write-docs, --write-incomplete-docs, or --check")
    except Exception as error:
        print(f"coverage-baseline: error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
