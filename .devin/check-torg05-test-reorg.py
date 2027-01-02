#!/usr/bin/env python3
"""TORG05 snm-app binary/utility test-reorganization static checks."""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs/test-organization.md"
CRATE = "snm-app"
SRC_ROOT = ROOT / "crates" / CRATE / "src"
UNIT_ROOT = ROOT / "tests" / "unit" / CRATE

# Keys are relocated external unit-test files relative to tests/unit/snm-app.
# Counts/hashes are the exact pre-migration source-order test-name inventories.
UNIT_EXPECTATIONS = {
    "main.rs": (47, "ce8c6dfde9d3e1fecaf7399a6b03f268c6a189701fd13636b27c9c9eea355f89"),
    "cov05_tests.rs": (1, "7bd844b47f2f2edef6066ca9771ae9629c9841d50b765f5e541497c96ce7b4d9"),
    "render_backend.rs": (1, "19510082c7660e3b39645601ecebf9314d15f72e266601c4454b103497aa5e99"),
    "firewall_ui.rs": (36, "09480fa663e258608eb3dd58925a2637a09191ac0f4b80ecd741a33195a593df"),
    "tray.rs": (9, "fad3f82d2f1ee78da0b8b8639999da32776241f8dd575c22575bfa5b116ead99"),
    "tray/platform.rs": (1, "742356df95e4bf666e9520bb26d645d936f96f37eba01a56daef348e60cb5b8e"),
    "tray_x11.rs": (2, "6127dfb7fcffb122089e44eacbe5aa3f8373728f936073de8648568dc5fe04ca"),
    "bin/catalog-builder.rs": (43, "92a0ee84157df04d2126dc6af7c2665fee1e33765a8990d59dc0acf434086d75"),
}

# Post-cleanup pin: semantic-preserving clippy repairs in the relocated COV05
# test file replaced the migration-time byte-identical content. The ordered
# test-name inventory above remains the no-add/remove/rename/reorder evidence.
COV05_FILE_SHA256 = "75617e1ab5ab899b1e6f2a73bafab90219903df1ad85d9e5b732bf81db500af0"

MAIN_COV05_RESIDUE = (
    "#[cfg(test)]\n"
    '#[path = "../../../tests/unit/snm-app/cov05_tests.rs"]\n'
    "mod cov05_tests;\n"
)
MAIN_TESTS_RESIDUE = (
    "#[cfg(test)]\n"
    '#[path = "../../../tests/unit/snm-app/main.rs"]\n'
    "mod tests;\n"
)
TRAY_NESTED_INCLUDE_RESIDUE = (
    "    #[cfg(test)]\n"
    "    mod tests {\n"
    '        include!("../../../tests/unit/snm-app/tray/platform.rs");\n'
    "    }\n"
)

SOURCE_RESIDUES = {
    "main.rs": [MAIN_COV05_RESIDUE, MAIN_TESTS_RESIDUE],
    "render_backend.rs": [
        "#[cfg(all(test, target_os = \"linux\"))]\n"
        '#[path = "../../../tests/unit/snm-app/render_backend.rs"]\n'
        "mod tests;\n"
    ],
    "firewall_ui.rs": [
        "#[cfg(test)]\n"
        '#[path = "../../../tests/unit/snm-app/firewall_ui.rs"]\n'
        "mod tests;\n"
    ],
    "tray.rs": [
        TRAY_NESTED_INCLUDE_RESIDUE,
        "#[cfg(test)]\n"
        '#[path = "../../../tests/unit/snm-app/tray.rs"]\n'
        "mod tests;\n",
    ],
    "tray_x11.rs": [
        "#[cfg(test)]\n"
        '#[path = "../../../tests/unit/snm-app/tray_x11.rs"]\n'
        "mod tests;\n"
    ],
    "bin/catalog-builder.rs": [
        "#[cfg(test)]\n"
        '#[path = "../../../../tests/unit/snm-app/bin/catalog-builder.rs"]\n'
        "mod tests;\n"
    ],
}

MAIN_COV05_EXCEPTION_SNIPPETS = {
    "test AppFileDialog struct": "struct AppFileDialog {\n    filters: Vec<(String, Vec<String>)>,",
    "test AppFileDialog counter": "static APP_FILE_DIALOG_COUNTER: AtomicUsize = AtomicUsize::new(0);",
    "test AppFileDialog implementation": "impl AppFileDialog {\n    fn new() -> Self {\n        Self {\n            filters: Vec::new(),",
    "file-dialog test directory helper": "fn app_file_dialog_test_directory() -> std::path::PathBuf",
    "file-dialog slug helper": "fn app_file_dialog_slug(text: &str) -> String",
    "offline fixture gate": "fn cov05_offline_fixtures_enabled() -> bool {\n    std::env::var_os(\"SPACENETMON_COV05_HEADLESS\").is_some()",
    "headless pause hook": "#[cfg(test)]\n    if std::env::var_os(\"SPACENETMON_COV05_HEADLESS\").is_some()",
    "headless event sender tuple": "#[cfg(test)]\n    let (\n        cov05_snapshot_event_tx,",
    "headless exercise call": "#[cfg(test)]\n    cov05_tests::exercise_main_ui_before_event_loop(",
}

TEST_NAME_RE = re.compile(
    r"#\[(?:tokio::)?test(?:\([^]]*\))?\]\s*(?:#\[[^]]+\]\s*)*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z0-9_]+)",
    flags=re.DOTALL,
)
INLINE_TEST_MOD_RE = re.compile(r"^\s*mod\s+tests\s*\{", flags=re.MULTILINE)
TEST_ATTRIBUTE_RE = re.compile(r"#\[(?:tokio::)?test\b")
CFG_TEST_LINE_RE = re.compile(r"^\s*#\[cfg\(test\)\]\s*$")


def test_inventory(text: str) -> tuple[int, str]:
    names = TEST_NAME_RE.findall(text)
    digest = hashlib.sha256(("\n".join(names) + "\n").encode("utf-8")).hexdigest()
    return len(names), digest


def strip_exact_residues(source_text: str, residues: list[str], source_label: str, errors: list[str]) -> str:
    remaining = source_text
    for residue in residues:
        if source_text.count(residue) != 1:
            errors.append(f"{source_label} does not contain exactly one exact residue: {residue!r}")
        remaining = remaining.replace(residue, "")
    return remaining


def check_units() -> list[str]:
    errors: list[str] = []
    total = 0
    for source_rel, residues in SOURCE_RESIDUES.items():
        source = SRC_ROOT / source_rel
        if not source.is_file():
            errors.append(f"missing binary/utility source file {source.relative_to(ROOT)}")
            continue
        source_text = source.read_text(encoding="utf-8")
        remaining = strip_exact_residues(source_text, residues, f"{CRATE}/{source_rel}", errors)
        if TEST_ATTRIBUTE_RE.search(remaining):
            errors.append(f"{CRATE}/{source_rel} still contains a test attribute")
        if INLINE_TEST_MOD_RE.search(remaining):
            errors.append(f"{CRATE}/{source_rel} still contains an inline tests module")

        cfg_lines = [line.strip() for line in remaining.splitlines() if CFG_TEST_LINE_RE.match(line)]
        if source_rel == "main.rs":
            if len(cfg_lines) != 9:
                errors.append(f"{CRATE}/main.rs COV05 cfg(test) exception count {len(cfg_lines)} != 9")
            for description, snippet in MAIN_COV05_EXCEPTION_SNIPPETS.items():
                if snippet not in remaining:
                    errors.append(f"{CRATE}/main.rs lacks documented COV05 exception: {description}")
        elif cfg_lines:
            errors.append(f"{CRATE}/{source_rel} contains cfg(test) logic beyond exact residues: {cfg_lines!r}")

    for unit_rel, expected in UNIT_EXPECTATIONS.items():
        total += expected[0]
        unit = UNIT_ROOT / unit_rel
        if not unit.is_file():
            errors.append(f"missing relocated binary/utility unit test {unit.relative_to(ROOT)}")
            continue
        text = unit.read_text(encoding="utf-8")
        if INLINE_TEST_MOD_RE.search(text):
            errors.append(f"{unit.relative_to(ROOT)} must not wrap itself in mod tests")
        got = test_inventory(text)
        if got != expected:
            errors.append(f"{unit.relative_to(ROOT)} unit test inventory {got!r} != expected {expected!r}")
    if total != 140:
        errors.append(f"internal unit expectation total {total} != 140")

    cov05 = UNIT_ROOT / "cov05_tests.rs"
    if cov05.is_file():
        got_file = hashlib.sha256(cov05.read_bytes()).hexdigest()
        if got_file != COV05_FILE_SHA256:
            errors.append(f"cov05_tests.rs sha256 {got_file} != pinned post-migration expectation {COV05_FILE_SHA256}")

    bin_dir = UNIT_ROOT / "bin"
    if bin_dir.is_dir():
        actual_bin = {path.name for path in bin_dir.glob("*.rs") if path.is_file()}
        if actual_bin != {"catalog-builder.rs"}:
            errors.append(f"unexpected files under tests/unit/{CRATE}/bin: {sorted(actual_bin)!r}")
    tray_dir = UNIT_ROOT / "tray"
    if tray_dir.is_dir():
        actual_tray = {path.name for path in tray_dir.glob("*.rs") if path.is_file()}
        if actual_tray != {"platform.rs"}:
            errors.append(f"unexpected files under tests/unit/{CRATE}/tray: {sorted(actual_tray)!r}")
    return errors


def check_include_paths() -> list[str]:
    errors: list[str] = []
    main_tests = UNIT_ROOT / "main.rs"
    if not main_tests.is_file():
        return errors
    includes = re.findall(r'include_(?:str|bytes)!\(\s*"([^"\\]+)"', main_tests.read_text(encoding="utf-8"))
    if includes != ["../../../.devin/dt29-protection-checklist-golden.txt"]:
        errors.append(f"main.rs relocated include inventory {includes!r} != dt29 golden only")
    for include in includes:
        if not (main_tests.parent / include).exists():
            errors.append(f"main.rs relocated include target does not exist: {include}")
    return errors


def check_binary_scope_boundary() -> list[str]:
    errors: list[str] = []
    for source in sorted(SRC_ROOT.rglob("*.rs")):
        text = source.read_text(encoding="utf-8")
        source_rel = source.relative_to(SRC_ROOT).as_posix()
        if TEST_ATTRIBUTE_RE.search(text):
            errors.append(f"production source {source.relative_to(ROOT)} still contains a test attribute")
        if INLINE_TEST_MOD_RE.search(text):
            if source_rel != "tray.rs" or text.count(TRAY_NESTED_INCLUDE_RESIDUE) != 1:
                errors.append(f"production source {source.relative_to(ROOT)} still contains an inline tests module")
    tray = SRC_ROOT / "tray.rs"
    if tray.is_file():
        text = tray.read_text(encoding="utf-8")
        conditional = '#[cfg(any(test, not(target_os = "linux")))]'
        count = text.count(conditional)
        if count != 18:
            errors.append(f"tray.rs conditional native-menu production item count {count} != 18")
    return errors


def check_documentation() -> list[str]:
    errors: list[str] = []
    if not DOC.is_file():
        return ["missing docs/test-organization.md"]
    text = DOC.read_text(encoding="utf-8")
    for required in (
        "TORG05 migration state",
        "140 binary/utility-target tests",
        "`main.rs` (47)",
        "`firewall_ui.rs` (36)",
        "`bin/catalog-builder.rs` (43)",
        "`tray::platform`",
        "nested `include!` exception",
        "COV05 headless harness",
        "conditional native-menu production items",
    ):
        if required not in text:
            errors.append(f"docs/test-organization.md lacks required TORG05 text: {required}")
    return errors


def check_static() -> list[str]:
    return check_units() + check_include_paths() + check_binary_scope_boundary() + check_documentation()


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--static", action="store_true", help="check mechanical migration layout, inventory, exceptions, and documentation")
    args = parser.parse_args(argv)
    if not args.static:
        print("check-torg05-test-reorg: use --static", file=sys.stderr)
        return 64
    errors = check_static()
    if errors:
        for error in errors:
            print(f"check-torg05-test-reorg: error: {error}", file=sys.stderr)
        return 1
    print("TORG05 test-reorganization static checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
