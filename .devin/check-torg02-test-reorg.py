#!/usr/bin/env python3
"""TORG02 small-crate test-reorganization static checks."""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs/test-organization.md"

# The count is the exact pre-migration source-order test inventory. The SHA-256
# is over the ordered Rust test function names, one per line. Rustfmt-required
# width rewrapping after dedenting does not affect this inventory.
UNIT_EXPECTATIONS = {
    ("snm-core", "cache.rs"): (3, "96560dfa02b435383e5b1ec86a9df360f4a71702832196ae3327133be83ac09d"),
    ("snm-core", "catalog_path.rs"): (5, "7c965a0cedbe8b978439ea7d97647451fd444b04a8832a2722fd3a1c95564b6a"),
    ("snm-core", "catalog_publisher.rs"): (2, "3cf8f60a297ac9dc7f2b4dc64069b029c9657f3cb28e295472c405410e017f7d"),
    ("snm-core", "filter.rs"): (11, "8c71897854068b8bf90d346b736371dc00e8adf5cb20fa38721ea42a10c82677"),
    ("snm-core", "lib.rs"): (26, "8cc9b916b881e7eeda13fc1caaffe1aec0af6229175dcd80162a773532ef8170"),
    ("snm-dns", "encrypted.rs"): (11, "cd92aa2741044e7b60205a79e37f46d6abe63e652839e3d93d4b7f36d53d411d"),
    ("snm-dns", "lib.rs"): (2, "0d9d6c4553ddeb4e6c62ed6b31dbfe00966dee7627b9ccfdf5edfaf822af2d3f"),
    ("snm-dns", "resolver.rs"): (51, "0542f223d418af435ca9a6871f84d0f583116742a51e369cb28673d4752f2b06"),
    ("snm-dns", "system.rs"): (20, "adfe98a8ee062ddd42239ec976949c9c511c54f47f6c11990735c6ea13267976"),
    ("snm-fw", "lib.rs"): (2, "32de93166aaccca2054071470e921d0730251022522dcd096fcd932e5ebe13da"),
    ("snm-fw", "linux.rs"): (53, "7bb8e2bf933c034fe1829b507337f5e47d09ac59f146c8c0c22206aa4cf8df78"),
    ("snm-fw", "macos.rs"): (45, "62e597271dc629575b7d16cb595ed663869d980f96f3bec8ac273d4586a23ad9"),
    ("snm-fw", "tls_process.rs"): (5, "b0e598625d54b880ac2647163d10fda15c274c79074ccbe88e70567614110a3f"),
    ("snm-fw", "windows.rs"): (3, "4792e390a7cdda8934431b34954d430372c66ec0336925c61e6c9a389097dd1e"),
    ("snm-fw", "windows_plan.rs"): (21, "94686081d01c3b2a5aa3f09d0ed38b1621b5e161be063ec0ff7b31c4cda558d9"),
}

# Integration files are whole-file SHA-256 pinned because TORG02 moved them
# byte-identically. TORG06 final quality-gate verification later required one
# semantic-preserving clippy cleanup in domain_behavior.rs; its pin below is
# therefore the exact post-cleanup content while the unchanged test-name
# inventory still proves that no test was added, removed, renamed, or reordered.
# The test-name inventory hash uses the same ordering rule as the unit files
# above.
INTEGRATION_EXPECTATIONS = {
    ("snm-core", "cache_behavior.rs"): (
        1,
        "65f6054ca97f9c059db50ac4872ad48e21133436e6354e6f36092395a24e636a",
        "a82576c12c682d6e7f464320ce06ff5745c7c28190ab22fe5b6df6018794a979",
    ),
    ("snm-core", "domain_behavior.rs"): (
        8,
        "e029bd293d1e276f59d3df4f50a742fc6e56745e37f21a4caba2401fa851c7e9",
        "e91d1270a010eb614ea6f7d70d74be3e7917e4618afba1d50a96a1f664d91b8b",
    ),
    ("snm-core", "filter_mapped_index.rs"): (
        3,
        "1a150be0ab4063562fdb5a744b0db3e3b9b4b5765f6ce2f16446fdb4deae7ed3",
        "1ddbd7f35c11902dc67d85aff7171e545748222ce477a7fbdb7b90dc18b34b1f",
    ),
    ("snm-core", "no_alloc_lookup.rs"): (
        1,
        "f19933a335517cae352075e46fd7b1b2611aaefc85bd820c149bd812d6278da3",
        "5dac93edf669de254bd4ecb7984afe57c3019ac8b87253e55811174e61e115b9",
    ),
    ("snm-dns", "cov06_adblock_behaviour.rs"): (
        4,
        "7551f6c4e09827756c586acc89e706d7e75ca372ab8419cc127bd81c840c427c",
        "0f2dc9de1c751e5fd788a86c6a72201fedd70bf9d1067ed7857a1bbe7189279e",
    ),
}

TEST_NAME_RE = re.compile(
    r"#\[(?:tokio::)?test(?:\([^]]*\))?\]\s*(?:#\[[^]]+\]\s*)*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z0-9_]+)",
    flags=re.DOTALL,
)


def test_inventory(text: str) -> tuple[int, str]:
    names = TEST_NAME_RE.findall(text)
    digest = hashlib.sha256(("\n".join(names) + "\n").encode("utf-8")).hexdigest()
    return len(names), digest


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_units() -> list[str]:
    errors: list[str] = []
    total = 0
    for (crate, filename), expected in UNIT_EXPECTATIONS.items():
        total += expected[0]
        source = ROOT / "crates" / crate / "src" / filename
        unit = ROOT / "tests" / "unit" / crate / filename
        residue = (
            "#[cfg(test)]\n"
            f'#[path = "../../../tests/unit/{crate}/{filename}"]\n'
            "mod tests;\n"
        )
        if not source.is_file():
            errors.append(f"missing source file {source.relative_to(ROOT)}")
            continue
        source_text = source.read_text(encoding="utf-8")
        if source_text.count(residue) != 1:
            errors.append(f"{crate}/{filename} does not contain exactly one exact external-test residue")
        without_residue = source_text.replace(residue, "")
        if "#[cfg(test)]" in without_residue:
            errors.append(f"{crate}/{filename} contains cfg(test) logic beyond the path residue")
        if re.search(r"^mod\s+tests\s*\{", without_residue, flags=re.MULTILINE):
            errors.append(f"{crate}/{filename} still contains an inline tests module")

        if not unit.is_file():
            errors.append(f"missing relocated unit test file {unit.relative_to(ROOT)}")
            continue
        unit_text = unit.read_text(encoding="utf-8")
        if re.search(r"^mod\s+tests\s*\{", unit_text, flags=re.MULTILINE):
            errors.append(f"{unit.relative_to(ROOT)} must not wrap itself in mod tests")
        got = test_inventory(unit_text)
        if got != expected:
            errors.append(f"{crate}/{filename} unit test inventory {got!r} != expected {expected!r}")

    resolver_unit = ROOT / "tests/unit/snm-dns/resolver.rs"
    if resolver_unit.is_file():
        resolver_text = resolver_unit.read_text(encoding="utf-8")
        if "fn process_query_packet(" not in resolver_text or "process_query_packet_client(packet, runtime, config, None)" not in resolver_text:
            errors.append("snm-dns resolver external unit test lacks the relocated process_query_packet test helper")
    linux_unit = ROOT / "tests/unit/snm-fw/linux.rs"
    if linux_unit.is_file():
        linux_text = linux_unit.read_text(encoding="utf-8")
        if "use snm_core::RulePriority;" not in linux_text:
            errors.append("snm-fw linux external unit test lacks the relocated RulePriority import")
    if total != 260:
        errors.append(f"internal unit expectation total {total} != 260")
    return errors


def check_integrations() -> list[str]:
    errors: list[str] = []
    total = 0
    for (crate, filename), (expected_count, expected_names, expected_file) in INTEGRATION_EXPECTATIONS.items():
        total += expected_count
        integration = ROOT / "tests" / "crates" / crate / filename
        old = ROOT / "crates" / crate / "tests" / filename
        manifest = ROOT / "crates" / crate / "Cargo.toml"
        target_name = filename.removesuffix(".rs")
        if not integration.is_file():
            errors.append(f"missing relocated integration test {integration.relative_to(ROOT)}")
            continue
        if old.exists():
            errors.append(f"old conventional integration test {old.relative_to(ROOT)} still exists")
        text = integration.read_text(encoding="utf-8")
        got = test_inventory(text)
        if got != (expected_count, expected_names):
            errors.append(f"{crate}/{filename} integration inventory {got!r} != expected {(expected_count, expected_names)!r}")
        got_file = file_sha256(integration)
        if got_file != expected_file:
            errors.append(f"{crate}/{filename} integration file sha256 {got_file} != pinned post-migration expectation {expected_file}")
        manifest_text = manifest.read_text(encoding="utf-8") if manifest.is_file() else ""
        target = f'[[test]]\nname = "{target_name}"\npath = "../../tests/crates/{crate}/{filename}"\n'
        if target not in manifest_text:
            errors.append(f"{crate} Cargo.toml lacks explicit relocated target {target_name}")
    if total != 17:
        errors.append(f"internal integration expectation total {total} != 17")

    for crate in ("snm-core", "snm-dns", "snm-fw"):
        conventional = ROOT / "crates" / crate / "tests"
        if conventional.exists() and any(conventional.glob("*.rs")):
            errors.append(f"migrated crate still has conventional Rust tests under {conventional.relative_to(ROOT)}")
    return errors


def check_documentation() -> list[str]:
    errors: list[str] = []
    if not DOC.is_file():
        return ["missing docs/test-organization.md"]
    text = DOC.read_text(encoding="utf-8")
    for required in (
        "TORG02 migration state",
        "260 direct file-level unit tests",
        "17 crate integration tests",
        "snm-core",
        "snm-dns",
        "snm-fw",
        "No nested-inline-module exception",
        "process_query_packet",
        "RulePriority",
        "Multiline string literal bytes",
    ):
        if required not in text:
            errors.append(f"docs/test-organization.md lacks required TORG02 text: {required}")
    return errors


def check_static() -> list[str]:
    return check_units() + check_integrations() + check_documentation()


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--static", action="store_true", help="check mechanical migration layout, inventory, wiring, and documentation")
    args = parser.parse_args(argv)
    if not args.static:
        print("check-torg02-test-reorg: use --static", file=sys.stderr)
        return 64
    errors = check_static()
    if errors:
        for error in errors:
            print(f"check-torg02-test-reorg: error: {error}", file=sys.stderr)
        return 1
    print("TORG02 test-reorganization static checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
