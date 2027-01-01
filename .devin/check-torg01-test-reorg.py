#!/usr/bin/env python3
"""TORG01 pilot test-reorganization static and coverage checks."""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "crates/snm-ipc/src/lib.rs"
UNIT = ROOT / "tests/unit/snm-ipc/lib.rs"
INTEGRATION = ROOT / "tests/crates/snm-ipc/transport.rs"
OLD_INTEGRATION = ROOT / "crates/snm-ipc/tests/transport.rs"
MANIFEST = ROOT / "crates/snm-ipc/Cargo.toml"
DOC = ROOT / "docs/test-organization.md"
COVERAGE_JSON = ROOT / "target/coverage-baseline/json/snm-ipc.json"
BASELINE_SCRIPT = ROOT / ".devin/coverage-baseline.py"

RESIDUE = '#[cfg(test)]\n#[path = "../../../tests/unit/snm-ipc/lib.rs"]\nmod tests;\n'
MANIFEST_TARGET = '[[test]]\nname = "transport"\npath = "../../tests/crates/snm-ipc/transport.rs"\n'

EXPECTED_UNIT_TESTS = (
    "request_envelope_roundtrip",
    "oversized_length_is_rejected",
)
EXPECTED_INTEGRATION_TESTS = (
    "endpoint_names_and_paths_follow_the_selected_namespace",
    "serialization_and_decode_failures_are_invalid_data_not_panics",
    "request_roundtrips_a_frame_over_a_real_local_socket",
    "protocol_mismatch_is_reported_as_an_ipc_error_result",
)

# The pre-migration snm-ipc summary was 15/17. Exactly two covered/countable
# functions were the two inline test functions; relocation removes only that
# same-file accounting artifact while the production functions and tests stay
# mechanically identical.
EXPECTED_PRODUCTION_COVERED = 13
EXPECTED_PRODUCTION_COUNT = 15


def test_functions(text: str) -> tuple[str, ...]:
    return tuple(
        re.findall(
            r"#\[test\]\s*^fn\s+([A-Za-z0-9_]+)\s*\(",
            text,
            flags=re.MULTILINE,
        )
    )


def check_static() -> list[str]:
    errors: list[str] = []
    if not SOURCE.is_file():
        return [f"missing {SOURCE.relative_to(ROOT)}"]
    source_text = SOURCE.read_text(encoding="utf-8")
    if source_text.count(RESIDUE) != 1:
        errors.append("snm-ipc lib.rs does not contain exactly one exact external-test residue")
    without_residue = source_text.replace(RESIDUE, "")
    if "#[cfg(test)]" in without_residue:
        errors.append("snm-ipc lib.rs contains additional cfg(test) logic beyond the path residue")
    if re.search(r"^mod\s+tests\s*\{", without_residue, flags=re.MULTILINE):
        errors.append("snm-ipc lib.rs still contains an inline tests module")

    if not UNIT.is_file():
        errors.append("missing relocated unit test file tests/unit/snm-ipc/lib.rs")
    else:
        unit_text = UNIT.read_text(encoding="utf-8")
        if re.search(r"^mod\s+tests\s*\{", unit_text, flags=re.MULTILINE):
            errors.append("external unit test file must not wrap itself in mod tests")
        got = test_functions(unit_text)
        if got != EXPECTED_UNIT_TESTS:
            errors.append(f"unit test inventory {got!r} != expected {EXPECTED_UNIT_TESTS!r}")

    if not INTEGRATION.is_file():
        errors.append("missing relocated integration test tests/crates/snm-ipc/transport.rs")
    else:
        integration_text = INTEGRATION.read_text(encoding="utf-8")
        got = test_functions(integration_text)
        if sorted(got) != sorted(EXPECTED_INTEGRATION_TESTS):
            errors.append(f"integration test inventory {sorted(got)!r} != expected {sorted(EXPECTED_INTEGRATION_TESTS)!r}")
    if OLD_INTEGRATION.exists():
        errors.append("old crates/snm-ipc/tests/transport.rs still exists")

    manifest_text = MANIFEST.read_text(encoding="utf-8") if MANIFEST.is_file() else ""
    if MANIFEST_TARGET not in manifest_text:
        errors.append("snm-ipc Cargo.toml lacks the explicit relocated transport test target")

    if not DOC.is_file():
        errors.append("missing docs/test-organization.md")
    else:
        doc_text = DOC.read_text(encoding="utf-8")
        for required in (
            "tests/unit/<crate>/<module-path>.rs",
            "tests/crates/<crate>/<test-name>.rs",
            "minimal `#[path]` residue",
            "Why visibility widening is rejected",
            "Nested inline-module limitation",
            "TORG06 enforcement-gate design",
            "13/15 functions (86.67%)",
        ):
            if required not in doc_text:
                errors.append(f"docs/test-organization.md lacks required text: {required}")
    return errors


def load_baseline_module():
    spec = importlib.util.spec_from_file_location("coverage_baseline", BASELINE_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {BASELINE_SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def normalize_filename(filename: str) -> str:
    normalized = filename.replace("\\", "/")
    path = Path(normalized)
    if path.is_absolute():
        try:
            return path.resolve().relative_to(ROOT).as_posix()
        except ValueError:
            return path.as_posix()
    return normalized


def check_coverage() -> list[str]:
    errors: list[str] = []
    if not COVERAGE_JSON.is_file():
        return [f"missing measured coverage JSON {COVERAGE_JSON.relative_to(ROOT)}"]
    report = json.loads(COVERAGE_JSON.read_text(encoding="utf-8"))
    data = report.get("data")
    if not isinstance(data, list) or len(data) != 1:
        return ["snm-ipc coverage JSON does not contain exactly one merged data object"]
    rows: dict[str, tuple[int, int]] = {}
    for file_entry in data[0].get("files", []):
        filename = normalize_filename(file_entry.get("filename", ""))
        functions = file_entry.get("summary", {}).get("functions", {})
        rows[filename] = (int(functions.get("covered", 0)), int(functions.get("count", 0)))

    production = rows.get("crates/snm-ipc/src/lib.rs")
    expected = (EXPECTED_PRODUCTION_COVERED, EXPECTED_PRODUCTION_COUNT)
    if production != expected:
        errors.append(f"snm-ipc production coverage row {production!r} != relocated expectation {expected!r}")
    elif production[0] * 100 < production[1] * 85:
        errors.append(f"snm-ipc production coverage {production[0]}/{production[1]} is below 85%")

    try:
        baseline_module = load_baseline_module()
        scope = next(scope for scope in baseline_module.scopes() if scope.key == "snm-ipc")
        aggregate = baseline_module.aggregate_scope(scope, allow_incomplete=False)
        if aggregate is None:
            errors.append("snm-ipc production coverage aggregate is missing")
        elif (aggregate.functions_covered, aggregate.functions_count) != expected:
            errors.append(
                "snm-ipc scoped production aggregate "
                f"{aggregate.functions_covered}/{aggregate.functions_count} != expected {expected[0]}/{expected[1]}"
            )
    except Exception as error:  # noqa: BLE001 - report the exact measurement-shape failure
        errors.append(f"cannot evaluate snm-ipc scoped coverage aggregate: {error}")

    external = rows.get("tests/unit/snm-ipc/lib.rs")
    if external is None:
        print("note: llvm report does not list the external unit-test file itself; production attribution is checked above")
    else:
        print(f"note: external unit-test file instrumentation row is {external[0]}/{external[1]}")
    return errors


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--static", action="store_true", help="check the relocated files, manifest wiring, inventory, and documentation")
    parser.add_argument("--coverage", action="store_true", help="check the measured snm-ipc coverage attribution after external measurement")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    if args.static == args.coverage:
        print("check-torg01-test-reorg: choose exactly one of --static or --coverage", file=sys.stderr)
        return 64
    errors = check_static() if args.static else check_coverage()
    if errors:
        for error in errors:
            print(f"check-torg01-test-reorg: error: {error}", file=sys.stderr)
        return 1
    mode = "static" if args.static else "coverage"
    print(f"TORG01 test-reorganization {mode} checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
