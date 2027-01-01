#!/usr/bin/env python3
"""TORG03 snm-daemon test-reorganization static checks."""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs/test-organization.md"
CRATE = "snm-daemon"

# The counts and hashes are the exact pre-migration source-order unit-test
# inventories. Formatting and mechanical helper-path adjustments do not change
# the names or ordering covered by these digests.
UNIT_EXPECTATIONS = {
    "adblock.rs": (9, "21e43fa3f078fefe99f5f2313724c5ca9f2e68db5c00485442e03b67b36e75cc"),
    "firewall.rs": (36, "22b6ec2ba3f5d9f17bad966960d4e8bbbdf318e633b308287a3b3f9b7c9bc48a"),
    "firewall_prompt.rs": (17, "37d23fa8ebfb6b005994d62018595d2d3916a3d270f4552f7d40369339f14d91"),
    "inet_destroy.rs": (4, "d2cf98aa9eae0179ccd09e48b5313e5ff1c8e3fb171d108652941d949d62e21c"),
    "nfq_wait.rs": (4, "6f769b88e03449597143278da29176b591136551d33ed4ff6804f63bdaf6cc81"),
    "quic.rs": (13, "9613b6602e1499d22185af7cf34c632a378860fb4ae399a51c2d8becd3400244"),
    "server.rs": (7, "54f6c3f23f4dcacd42fd9c43067d35a281fea91d558b7191b88f99c788a49fd3"),
    "service.rs": (12, "0bbb42641a16579caee9d50e935211153b243a8fbf48bfa623c4559719a0889a"),
    "state.rs": (7, "0bcbcd3218365bf61d7a0c4695111f01cfe1b8cc90f1f61a5f1b30a0386c3471"),
    "threat_hits.rs": (8, "35012aaf654085d38c726cf7ce846e30b36b08135222041566d1ea1577b6d918"),
    "tls.rs": (16, "15fb10ff41cf7945a070370ac8b333b81169e0d6f52afd2adcd01f082b373f30"),
    "tls_disabled.rs": (1, "7be4b9db6caed39273798617bdc89e88d77b0f3fdad992f053f5ab0861bea3b0"),
    "tls_proxy.rs": (87, "90946ae859dfd10cc976109a4a2c6f199e212ffe7be797596563851236e0552d"),
    "tls_redirect.rs": (11, "f0183f53a5dadee7aed64aa6ac0716e7405ba0cbce2f5b7f97d00c97984580ff"),
}

# Integration files are whole-file SHA-256 pinned because TORG03 moved them
# byte-identically. The test-name inventory hash uses source order.
INTEGRATION_EXPECTATIONS = {
    "cov06_firewall_prompt_behaviour.rs": (
        5,
        "8b4a81743a78c736db2b0c83e4a579046976e9687f87e936cb3cc3bccf10e191",
        "781543ef6465c1e1cb8a330cafb92d07d0d8fb494efaeb73474431b922a1d573",
    ),
    "ipc.rs": (
        29,
        "1c5376300c4be0df5fa4699c1b97457750993714bd67278af92594a080b89bc3",
        "c24a3700baf69597911e174e04e70b00d121c413562577545f5e34983900599f",
    ),
}

TEST_NAME_RE = re.compile(
    r"#\[(?:tokio::)?test(?:\([^]]*\))?\]\s*(?:#\[[^]]+\]\s*)*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z0-9_]+)",
    flags=re.DOTALL,
)
CFG_TEST_LINE_RE = re.compile(r"^\s*#\[(?:cfg\(test\)|cfg\(all\(test[^\]]*\))\]\s*$")


def test_inventory(text: str) -> tuple[int, str]:
    names = TEST_NAME_RE.findall(text)
    digest = hashlib.sha256(("\n".join(names) + "\n").encode("utf-8")).hexdigest()
    return len(names), digest


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_residue(filename: str) -> str:
    cfg = "#[cfg(test)]"
    if filename == "firewall.rs":
        cfg = '#[cfg(all(test, target_os = "linux"))]'
    elif filename == "tls_redirect.rs":
        cfg = '#[cfg(all(test, target_os = "linux", feature = "tls-inspection"))]'
    return (
        f"{cfg}\n"
        f'#[path = "../../../tests/unit/{CRATE}/{filename}"]\n'
        "mod tests;\n"
    )


def support_residue(module: str) -> str:
    return (
        "#[cfg(test)]\n"
        f'#[path = "../../../tests/unit/{CRATE}/{module}/test_support.rs"]\n'
        "pub(crate) mod test_support;\n"
    )


def check_units() -> list[str]:
    errors: list[str] = []
    total = 0
    for filename, expected in UNIT_EXPECTATIONS.items():
        total += expected[0]
        source = ROOT / "crates" / CRATE / "src" / filename
        unit = ROOT / "tests" / "unit" / CRATE / filename
        if not source.is_file():
            errors.append(f"missing source file {source.relative_to(ROOT)}")
            continue
        source_text = source.read_text(encoding="utf-8")
        residues = [test_residue(filename)]
        if filename in {"state.rs", "tls.rs"}:
            residues.append(support_residue(filename.removesuffix(".rs")))
        remaining = source_text
        for residue in residues:
            if source_text.count(residue) != 1:
                errors.append(f"{CRATE}/{filename} does not contain exactly one exact residue: {residue!r}")
            remaining = remaining.replace(residue, "")
        if re.search(r"^mod\s+tests\s*\{", remaining, flags=re.MULTILINE):
            errors.append(f"{CRATE}/{filename} still contains an inline tests module")

        cfg_lines = [line.strip() for line in remaining.splitlines() if CFG_TEST_LINE_RE.match(line)]
        if filename == "firewall.rs":
            if cfg_lines != ["#[cfg(test)]"] * 3:
                errors.append(f"{CRATE}/{filename} cfg(test) exception inventory changed: {cfg_lines!r}")
            for required in (
                "const NEIGHBOUR_SCAN_INTERVAL: Duration = Duration::from_millis(50);",
                "const FORWARDING_TRAFFIC_SCAN_INTERVAL: Duration = Duration::from_millis(500);",
                "const FORWARDING_TRAFFIC_POST_APPLY_MIN_INTERVAL: Duration = Duration::from_millis(150);",
            ):
                if required not in remaining:
                    errors.append(f"{CRATE}/{filename} lacks documented fast-test cadence exception {required}")
        elif filename == "tls_proxy.rs":
            if cfg_lines != ["#[cfg(test)]"]:
                errors.append(f"{CRATE}/{filename} cfg(test) exception inventory changed: {cfg_lines!r}")
            if "fn upstream_tls_client_config() -> Result<ClientConfig, String>" not in remaining:
                errors.append(f"{CRATE}/{filename} lacks the documented cfg(test) upstream verifier override")
            if "tests::test_platform_extra_root()" not in remaining:
                errors.append(f"{CRATE}/{filename} does not use the relocated extra-root test hook")
            if "TEST_PLATFORM_EXTRA_ROOT" in remaining:
                errors.append(f"{CRATE}/{filename} still contains the relocated extra-root static")
        elif cfg_lines:
            errors.append(f"{CRATE}/{filename} contains cfg(test) logic beyond path residues: {cfg_lines!r}")

        if not unit.is_file():
            errors.append(f"missing relocated unit test file {unit.relative_to(ROOT)}")
            continue
        unit_text = unit.read_text(encoding="utf-8")
        if re.search(r"^mod\s+tests\s*\{", unit_text, flags=re.MULTILINE):
            errors.append(f"{unit.relative_to(ROOT)} must not wrap itself in mod tests")
        got = test_inventory(unit_text)
        if got != expected:
            errors.append(f"{CRATE}/{filename} unit test inventory {got!r} != expected {expected!r}")

    support_expectations = {
        "state": (
            "pub(crate) static STATE_ENV_TEST_LOCK",
            "pub(crate) struct StateDirTestGuard",
            "pub(crate) fn isolated_state_dir",
        ),
        "tls": (
            "pub(crate) fn test_leaf_issuer",
            "pub(super) fn issuer_from_stored",
            "pub(crate) fn test_ca_issuer",
        ),
    }
    for module, required_items in support_expectations.items():
        support = ROOT / "tests" / "unit" / CRATE / module / "test_support.rs"
        if not support.is_file():
            errors.append(f"missing relocated shared test-support file {support.relative_to(ROOT)}")
            continue
        text = support.read_text(encoding="utf-8")
        for required in required_items:
            if required not in text:
                errors.append(f"{support.relative_to(ROOT)} lacks required support item {required}")
        if test_inventory(text)[0] != 0:
            errors.append(f"{support.relative_to(ROOT)} unexpectedly contains test functions")

    tls_unit = ROOT / "tests" / "unit" / CRATE / "tls.rs"
    if tls_unit.is_file() and "impl TlsInspectionManager" not in tls_unit.read_text(encoding="utf-8"):
        errors.append("tls external unit test lacks the relocated issue_leaf_for_host inherent impl")
    proxy_unit = ROOT / "tests" / "unit" / CRATE / "tls_proxy.rs"
    if proxy_unit.is_file():
        proxy_text = proxy_unit.read_text(encoding="utf-8")
        for required in ("static TEST_PLATFORM_EXTRA_ROOT", "pub(super) fn test_platform_extra_root", "fn set_test_platform_extra_root"):
            if required not in proxy_text:
                errors.append(f"tls_proxy external unit test lacks relocated hook {required}")
    if total != 232:
        errors.append(f"internal unit expectation total {total} != 232")
    return errors


def check_integrations() -> list[str]:
    errors: list[str] = []
    total = 0
    manifest = ROOT / "crates" / CRATE / "Cargo.toml"
    manifest_text = manifest.read_text(encoding="utf-8") if manifest.is_file() else ""
    for filename, (expected_count, expected_names, expected_file) in INTEGRATION_EXPECTATIONS.items():
        total += expected_count
        integration = ROOT / "tests" / "crates" / CRATE / filename
        old = ROOT / "crates" / CRATE / "tests" / filename
        target_name = filename.removesuffix(".rs")
        if not integration.is_file():
            errors.append(f"missing relocated integration test {integration.relative_to(ROOT)}")
            continue
        if old.exists():
            errors.append(f"old conventional integration test {old.relative_to(ROOT)} still exists")
        text = integration.read_text(encoding="utf-8")
        got = test_inventory(text)
        if got != (expected_count, expected_names):
            errors.append(f"{CRATE}/{filename} integration inventory {got!r} != expected {(expected_count, expected_names)!r}")
        got_file = file_sha256(integration)
        if got_file != expected_file:
            errors.append(f"{CRATE}/{filename} integration file sha256 {got_file} != byte-identical expectation {expected_file}")
        target = f'[[test]]\nname = "{target_name}"\npath = "../../tests/crates/{CRATE}/{filename}"\n'
        if target not in manifest_text:
            errors.append(f"{CRATE} Cargo.toml lacks explicit relocated target {target_name}")
    if total != 34:
        errors.append(f"internal integration expectation total {total} != 34")
    conventional = ROOT / "crates" / CRATE / "tests"
    if conventional.exists() and any(conventional.glob("*.rs")):
        errors.append(f"migrated crate still has conventional Rust tests under {conventional.relative_to(ROOT)}")
    return errors


def check_documentation() -> list[str]:
    errors: list[str] = []
    if not DOC.is_file():
        return ["missing docs/test-organization.md"]
    text = DOC.read_text(encoding="utf-8")
    for required in (
        "TORG03 migration state",
        "232 direct file-level unit tests",
        "34 crate integration tests",
        "snm-daemon",
        "state::test_support",
        "tls::test_support",
        "upstream_tls_client_config",
        "fast neighbour/forwarding scan cadence constants",
    ):
        if required not in text:
            errors.append(f"docs/test-organization.md lacks required TORG03 text: {required}")
    return errors


def check_static() -> list[str]:
    return check_units() + check_integrations() + check_documentation()


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--static", action="store_true", help="check mechanical migration layout, inventory, wiring, and documentation")
    args = parser.parse_args(argv)
    if not args.static:
        print("check-torg03-test-reorg: use --static", file=sys.stderr)
        return 64
    errors = check_static()
    if errors:
        for error in errors:
            print(f"check-torg03-test-reorg: error: {error}", file=sys.stderr)
        return 1
    print("TORG03 test-reorganization static checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
