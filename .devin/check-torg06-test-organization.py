#!/usr/bin/env python3
"""Permanent TORG06 test-organization enforcement gate.

The gate is intentionally dependency-free.  It scans production Rust sources for
test logic, validates the exact external-module declaration residues and their
logical targets, validates relocated integration-test manifest wiring, and keeps
the small documented conditional-production/test exception surface explicit.
"""

from __future__ import annotations

import argparse
import re
import shutil
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs/test-organization.md"

TEST_ATTRIBUTE_RE = re.compile(r"#\[(?:tokio::)?test\b")
INLINE_TEST_MOD_RE = re.compile(r"^\s*mod\s+tests\s*\{", flags=re.MULTILINE)
CFG_LINE_RE = re.compile(r"^#\s*\[\s*cfg\s*\((.*)\)\s*\]\s*$")
CFG_START_RE = re.compile(r"^#\s*\[\s*cfg\s*\(")
CFG_ATTR_START_RE = re.compile(r"^#\s*\[\s*cfg_attr\s*\(")
TEST_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_])test(?![A-Za-z0-9_])")
ANY_TEST_CFG_RE = re.compile(r"#\[cfg\(any\([^\]]*\btest\b[^\]]*\)\)\]")
PATH_ATTRIBUTE_RE = re.compile(
    r'#\[path = "((?:\.\./)+)(tests/unit/([^/]+)/([^"]+\.rs))"\]'
)
TEST_RESULT_RE = re.compile(
    r"test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; "
    r"(\d+) measured; (\d+) filtered out"
)

# The pre-TORG/recorded series baseline for the complete ordinary workspace
# test run.  Counting cargo test-result sections is part of the contract so a
# target cannot silently disappear while aggregate counts happen to survive.
WORKSPACE_TEST_BASELINE = {
    "sections": 36,
    "passed": 1695,
    "failed": 0,
    "ignored": 14,
    "measured": 0,
    "filtered": 126,
}

TRAY_INCLUDE_RESIDUE = (
    "    #[cfg(test)]\n"
    "    mod tests {\n"
    '        include!("../../../tests/unit/snm-app/tray/platform.rs");\n'
    "    }\n"
)

# cfg(test) items that are not module declarations.  These are exact keyed
# exceptions already documented in docs/test-organization.md; the mod tests /
# support declarations themselves are validated separately as residues.
CFG_TEST_EXCEPTIONS = {
    "crates/snm-app/src/main.rs": [
        ("struct", "AppFileDialog", ""),
        ("static", "APP_FILE_DIALOG_COUNTER", ""),
        ("impl", "AppFileDialog", ""),
        ("fn", "app_file_dialog_test_directory", ""),
        ("fn", "app_file_dialog_slug", ""),
        ("fn", "cov05_offline_fixtures_enabled", ""),
        ("fn", "cov05_offline_download_blocked", ""),
        ("statement", 'if std::env::var_os("SPACENETMON_COV05_HEADLESS").is_some() {', ""),
        ("statement", "let (", ""),
        ("statement", "cov05_tests::exercise_main_ui_before_event_loop(", ""),
    ],
    "crates/snm-app/src/service_install.rs": [
        ("fn", "keys", "pub(crate)"),
    ],
    "crates/snm-daemon/src/firewall.rs": [
        ("const", "NEIGHBOUR_SCAN_INTERVAL", ""),
        ("const", "FORWARDING_TRAFFIC_SCAN_INTERVAL", ""),
        ("const", "FORWARDING_TRAFFIC_POST_APPLY_MIN_INTERVAL", ""),
    ],
    "crates/snm-daemon/src/tls_proxy.rs": [
        ("fn", "upstream_tls_client_config", ""),
    ],
}

# Production implementations that are deliberately compiled in test mode so
# host-independent parser/planner behavior can be tested on Linux.  They are
# production code, not test bodies; adding or widening any item requires an
# explicit docs/test-organization.md exception update and a change to this
# exact ordered inventory.
CONDITIONAL_PRODUCTION_ITEMS = {
    "crates/snm-app/src/app_metadata.rs": [
        ('#[cfg(any(target_os = "macos", test))]', "fn", "read_file_capped", ""),
        ('#[cfg(any(target_os = "macos", test))]', "fn", "canonical_inside", ""),
        ('#[cfg(any(target_os = "macos", test))]', "fn", "read_macos_app_metadata", ""),
        ('#[cfg(any(target_os = "macos", test))]', "fn", "metadata_from_macos_plist_bytes", ""),
        ('#[cfg(any(target_os = "windows", test))]', "struct", "WindowsVersionResourceStrings", ""),
        ('#[cfg(any(target_os = "windows", test))]', "struct", "VersionNode", ""),
        ('#[cfg(any(target_os = "windows", test))]', "fn", "align_version_position", ""),
        ('#[cfg(any(target_os = "windows", test))]', "fn", "read_u16_le", ""),
        ('#[cfg(any(target_os = "windows", test))]', "fn", "utf16le_string", ""),
        ('#[cfg(any(target_os = "windows", test))]', "fn", "version_key", ""),
        ('#[cfg(any(target_os = "windows", test))]', "fn", "parse_version_node", ""),
        ('#[cfg(any(target_os = "windows", test))]', "fn", "choose_string_table", ""),
        ('#[cfg(any(target_os = "windows", test))]', "fn", "parse_windows_version_resource", ""),
        ('#[cfg(any(target_os = "macos", test))]', "enum", "BinaryPlistValue", ""),
        ('#[cfg(any(target_os = "macos", test))]', "struct", "BinaryPlistLimits", ""),
        ('#[cfg(any(target_os = "macos", test))]', "struct", "BinaryPlist", ""),
        ('#[cfg(any(target_os = "macos", test))]', "impl", "BinaryPlist<'a>", ""),
        ('#[cfg(any(target_os = "macos", test))]', "fn", "read_be_uint_at", ""),
        ('#[cfg(any(target_os = "macos", test))]', "fn", "binary_plist_string_value", ""),
    ],
    "crates/snm-app/src/capture.rs": [
        ('#[cfg(any(target_os = "macos", test))]', "fn", "shell_quote", ""),
        ('#[cfg(any(target_os = "macos", test))]', "fn", "macos_helper_shell_command", ""),
        ('#[cfg(any(target_os = "windows", test))]', "fn", "powershell_quote", ""),
        ('#[cfg(any(target_os = "windows", test))]', "fn", "powershell_process_argument_quote", ""),
        ('#[cfg(any(target_os = "windows", test))]', "fn", "windows_helper_script", ""),
    ],
    "crates/snm-app/src/collector.rs": [
        ('#[cfg(any(target_os = "linux", target_os = "android", test))]', "const", "SOCKET_OWNER_REVALIDATE_INTERVAL", ""),
        ('#[cfg(any(target_os = "linux", target_os = "android", test))]', "struct", "SocketOwnershipKey", ""),
        ('#[cfg(any(target_os = "linux", target_os = "android", test))]', "struct", "SocketOwnershipCache", ""),
        ('#[cfg(any(target_os = "linux", target_os = "android", test))]', "impl", "SocketOwnershipCache", ""),
        ('#[cfg(any(target_os = "linux", target_os = "android", test))]', "fn", "socket_ownership_key", ""),
    ],
    "crates/snm-app/src/icons.rs": [
        ('#[cfg(any(target_os = "linux", test))]', "fn", "name_aliases", ""),
    ],
    "crates/snm-app/src/network/mod.rs": [
        ('#[cfg(any(target_os = "linux", test))]', "mod", "linux", ""),
        ('#[cfg(any(target_os = "macos", test))]', "mod", "macos", ""),
        ('#[cfg(any(target_os = "windows", test))]', "mod", "windows_shape", ""),
    ],
    "crates/snm-app/src/notifier.rs": [
        ('#[cfg(any(target_os = "macos", test))]', "use", "std::path::Path", ""),
        ('#[cfg(any(target_os = "macos", test))]', "const", "MACOS_APP_BUNDLE_ID", ""),
        ('#[cfg(any(target_os = "macos", test))]', "const", "MACOS_FALLBACK_NOTIFICATION_BUNDLE_ID", ""),
        ('#[cfg(any(target_os = "macos", test))]', "fn", "macos_notification_bundle_id", ""),
    ],
    "crates/snm-app/src/service_install.rs": [
        ('#[cfg(any(target_os = "macos", test))]', "fn", "shell_single_quote", ""),
        ('#[cfg(any(target_os = "macos", test))]', "fn", "applescript_escape", ""),
        ('#[cfg(any(windows, test))]', "fn", "powershell_single_quote", ""),
        ('#[cfg(any(windows, test))]', "fn", "base64_encode", ""),
        ('#[cfg(any(windows, test))]', "fn", "powershell_encoded_command", ""),
        ('#[cfg(any(windows, test))]', "fn", "windows_elevated_inner_command", ""),
        ('#[cfg(any(windows, test))]', "fn", "windows_elevated_launch_script", ""),
        ('#[cfg(any(windows, test))]', "fn", "read_windows_capture", ""),
        ('#[cfg(any(windows, test))]', "fn", "decode_windows_capture", ""),
    ],
    "crates/snm-app/src/tray.rs": [
        ('#[cfg(any(test, not(target_os = "linux")))]', "const", "PROTECTION_MENU_ID", ""),
        ('#[cfg(any(test, not(target_os = "linux")))]', "const", "OPEN_QUICK_MENU_ID", ""),
        ('#[cfg(any(test, not(target_os = "linux")))]', "const", "OPEN_MAIN_MENU_ID", ""),
        ('#[cfg(any(test, not(target_os = "linux")))]', "const", "TOGGLE_ADBLOCK_MENU_ID", ""),
        ('#[cfg(any(test, not(target_os = "linux")))]', "const", "PAUSE_ADBLOCK_MENU_ID", ""),
        ('#[cfg(any(test, not(target_os = "linux")))]', "const", "UPDATE_LISTS_MENU_ID", ""),
        ('#[cfg(any(test, not(target_os = "linux")))]', "const", "TOGGLE_FIREWALL_MENU_ID", ""),
        ('#[cfg(any(test, not(target_os = "linux")))]', "const", "FIREWALL_MODE_MENU_ID", ""),
        ('#[cfg(any(test, not(target_os = "linux")))]', "const", "INPUT_POLICY_MENU_ID", ""),
        ('#[cfg(any(test, not(target_os = "linux")))]', "const", "REVIEW_PENDING_MENU_ID", ""),
        ('#[cfg(any(test, not(target_os = "linux")))]', "const", "TOGGLE_ENCRYPTED_DNS_MENU_ID", ""),
        ('#[cfg(any(test, not(target_os = "linux")))]', "const", "OPEN_ADBLOCK_MENU_ID", ""),
        ('#[cfg(any(test, not(target_os = "linux")))]', "const", "OPEN_FIREWALL_MENU_ID", ""),
        ('#[cfg(any(test, not(target_os = "linux")))]', "const", "QUIT_MENU_ID", ""),
        ('#[cfg(any(test, not(target_os = "linux")))]', "const", "QUIT_STOP_MENU_ID", ""),
        ('#[cfg(any(test, not(target_os = "linux")))]', "enum", "NativeTrayMenuElement", ""),
        ('#[cfg(any(test, not(target_os = "linux")))]', "const", "NATIVE_TRAY_MENU_ELEMENTS", ""),
        ('#[cfg(any(test, not(target_os = "linux")))]', "fn", "native_tray_menu_command", ""),
    ],
    "crates/snm-daemon/src/service.rs": [
        ('#[cfg(any(target_os = "macos", test))]', "use", "std::fmt", ""),
        ('#[cfg(any(target_os = "macos", test))]', "const", "INSTALL_BIN", ""),
        ('#[cfg(any(target_os = "macos", test))]', "const", "LEGACY_INSTALL_BIN", ""),
        ('#[cfg(any(target_os = "macos", test))]', "const", "MACOS_PLIST", ""),
        ('#[cfg(any(target_os = "macos", test))]', "enum", "PathCheckError", "pub(crate)"),
        ('#[cfg(any(target_os = "macos", test))]', "impl", "fmt::Display for PathCheckError", ""),
        ('#[cfg(any(target_os = "macos", test))]', "impl", "std::error::Error for PathCheckError", ""),
        ('#[cfg(any(target_os = "macos", test))]', "fn", "check_root_owned_path", "pub(crate)"),
    ],
    "crates/snm-daemon/src/tls_proxy.rs": [
        ('#[cfg(any(target_os = "linux", test))]', "fn", "transparent_proxy_process_identity", ""),
        ('#[cfg(any(target_os = "linux", test))]', "fn", "parse_tls_client_hello_sni", ""),
        ('#[cfg(any(target_os = "linux", test))]', "fn", "tls_client_hello_body_sni", "pub(crate)"),
        ('#[cfg(any(target_os = "linux", test))]', "fn", "peek_client_hello_sni", ""),
        ('#[cfg(any(target_os = "linux", test))]', "fn", "handle_transparent_client", ""),
        ('#[cfg(any(target_os = "linux", test))]', "fn", "pass_through_direct", ""),
    ],
    "crates/snm-dns/src/system.rs": [
        ('#[cfg(any(target_os = "linux", test))]', "fn", "parse_resolvectl_dns_servers", ""),
        ('#[cfg(any(target_os = "linux", test))]', "fn", "parse_resolv_conf_dns_servers", ""),
        ('#[cfg(any(target_os = "linux", test))]', "fn", "parse_resolved_links", ""),
        ('#[cfg(any(target_os = "linux", test))]', "fn", "parse_default_route_interfaces", ""),
        ('#[cfg(any(target_os = "linux", test))]', "fn", "parse_nm_active_connections", ""),
        ('#[cfg(any(target_os = "macos", test))]', "fn", "parse_networksetup_services", ""),
        ('#[cfg(any(target_os = "windows", test))]', "fn", "base64_decode", ""),
    ],
    "crates/snm-fw/src/tls_process.rs": [
        ('#[cfg(any(test, target_os = "macos"))]', "fn", "macos_socket_port", ""),
        ('#[cfg(any(test, target_os = "macos"))]', "fn", "macos_ipv4_addr", ""),
    ],
}

# cfg(not(test)) items are production alternatives rather than test logic.
# Their inventory is pinned with the corresponding cfg(test) exception so the
# paired production/test implementation shape cannot silently expand.
NOT_TEST_PRODUCTION_ITEMS = {
    "crates/snm-app/src/main.rs": [
        ("struct", "AppFileDialog", ""),
        ("impl", "AppFileDialog", ""),
        ("fn", "cov05_offline_fixtures_enabled", ""),
        ("fn", "cov05_offline_download_blocked", ""),
    ],
    "crates/snm-daemon/src/firewall.rs": [
        ("const", "NEIGHBOUR_SCAN_INTERVAL", ""),
        ("const", "FORWARDING_TRAFFIC_SCAN_INTERVAL", ""),
        ("const", "FORWARDING_TRAFFIC_POST_APPLY_MIN_INTERVAL", ""),
    ],
    "crates/snm-daemon/src/tls_proxy.rs": [
        ("use", "rustls_platform_verifier::ConfigVerifierExt", ""),
        ("fn", "upstream_tls_client_config", ""),
    ],
}

CONDITIONAL_RESIDUE_CFGS = {
    "crates/snm-app/src/render_backend.rs": '#[cfg(all(test, target_os = "linux"))]',
    "crates/snm-daemon/src/firewall.rs": '#[cfg(all(test, target_os = "linux"))]',
    "crates/snm-daemon/src/tls_redirect.rs": '#[cfg(all(test, target_os = "linux", feature = "tls-inspection"))]',
}

SUPPORT_RESIDUES = {
    ("crates/snm-app/src/assistant/status_history.rs", "test_support"): (
        "tests/unit/snm-app/assistant/status_history/test_support.rs"
    ),
    ("crates/snm-app/src/assistant/glossary.rs", "test_support"): (
        "tests/unit/snm-app/assistant/glossary/test_support.rs"
    ),
    ("crates/snm-daemon/src/state.rs", "test_support"): (
        "tests/unit/snm-daemon/state/test_support.rs"
    ),
    ("crates/snm-daemon/src/tls.rs", "test_support"): (
        "tests/unit/snm-daemon/tls/test_support.rs"
    ),
}

TEST_SUPPORT_FILES = {
    "snm-app/assistant/status_history/test_support.rs",
    "snm-app/assistant/glossary/test_support.rs",
    "snm-daemon/state/test_support.rs",
    "snm-daemon/tls/test_support.rs",
}


def logical_unit_rel(source_rel: str) -> str:
    if source_rel.endswith("/mod.rs"):
        return source_rel[: -len("/mod.rs")] + ".rs"
    return source_rel


def significant_line(lines: list[str], index: int) -> str:
    for cursor in range(index + 1, min(len(lines), index + 25)):
        stripped = lines[cursor].strip()
        if not stripped or stripped.startswith("#[") or stripped.startswith("//"):
            continue
        return re.sub(r"\s+", " ", stripped)
    return ""


def item_key(lines: list[str], index: int) -> tuple[str, str, str]:
    significant = significant_line(lines, index)
    visibility = ""
    rest = significant
    vis_match = re.match(r"(pub(?:\([^)]*\))?)\s+", rest)
    if vis_match:
        visibility = vis_match.group(1)
        rest = rest[vis_match.end() :]

    simple = re.match(r"(const|static|struct|enum|mod|type)\s+([A-Za-z0-9_]+)", rest)
    if simple:
        return simple.group(1), simple.group(2), visibility
    function = re.match(r"fn\s+([A-Za-z0-9_]+)", rest)
    if function:
        return "fn", function.group(1), visibility
    use_item = re.match(r"use\s+(.+?);?$", rest)
    if use_item:
        return "use", use_item.group(1).rstrip(";"), visibility
    impl_item = re.match(r"impl(?:<[^>]*>)?\s+([^\s{]+(?:\s+for\s+[^\s{]+)?)", rest)
    if impl_item:
        return "impl", impl_item.group(1), visibility
    return "statement", significant[:100], visibility


def source_files(root: Path) -> list[Path]:
    files: list[Path] = []
    crates = root / "crates"
    if not crates.is_dir():
        return files
    for crate in sorted(path for path in crates.iterdir() if path.is_dir()):
        src = crate / "src"
        if src.is_dir():
            files.extend(sorted(src.rglob("*.rs")))
    return files


def validate_path_residue(
    root: Path,
    source_rel: str,
    crate: str,
    lines: list[str],
    index: int,
    referenced: set[str],
) -> tuple[bool, list[str]]:
    """Validate a residue starting at index.

    Returns (attempted, errors).  `attempted` is true whenever the following
    line is a tests/unit #[path] attribute, even if the complete shape is bad;
    this prevents malformed residues from being misread as ordinary exceptions.
    """

    errors: list[str] = []
    if index + 2 >= len(lines):
        return False, errors
    path_match = PATH_ATTRIBUTE_RE.fullmatch(lines[index + 1].strip())
    if not path_match:
        return False, errors

    label = f"{source_rel}:{index + 1}"
    cfg = lines[index].strip()
    expected_cfg = CONDITIONAL_RESIDUE_CFGS.get(source_rel, "#[cfg(test)]")
    if cfg != expected_cfg:
        errors.append(f"{label} residue cfg {cfg!r} != expected {expected_cfg!r}")
    if lines[index] != cfg or lines[index + 1] != lines[index + 1].strip() or lines[index + 2] != lines[index + 2].strip():
        errors.append(f"{label} external test-module residue must be unindented rustfmt-stable lines")

    ups, target, target_crate, unit_rel = path_match.groups()
    if target_crate != crate:
        errors.append(f"{label} residue target crate {target_crate!r} != source crate {crate!r}")
    expected_ups = 3 + source_rel.removeprefix(f"crates/{crate}/src/").count("/")
    if ups.count("../") != expected_ups:
        errors.append(f"{label} residue has {ups.count('../')} ../ segments, expected {expected_ups}")

    declaration = lines[index + 2].strip()
    module_match = re.fullmatch(r"(pub\(crate\) )?mod ([A-Za-z0-9_]+);", declaration)
    if not module_match:
        errors.append(f"{label} residue declaration {declaration!r} is not a plain module declaration")
        return True, errors
    visibility, module_name = module_match.groups()

    source_within_crate = source_rel.removeprefix(f"crates/{crate}/src/")
    expected_target = f"tests/unit/{crate}/{logical_unit_rel(source_within_crate)}"
    expected_declaration = "mod tests;"
    if module_name == "test_support":
        expected_target = SUPPORT_RESIDUES.get((source_rel, module_name), "<unsupported>")
        expected_declaration = "pub(crate) mod test_support;"
    elif module_name == "cov05_tests":
        if source_rel == "crates/snm-app/src/main.rs":
            expected_target = "tests/unit/snm-app/cov05_tests.rs"
            expected_declaration = "mod cov05_tests;"
        else:
            expected_target = "<unsupported>"
            expected_declaration = "<unsupported>"
    elif module_name == "tests" and source_rel == "crates/snm-app/src/assistant/network_history.rs":
        expected_declaration = "pub(crate) mod tests;"
    elif module_name != "tests":
        expected_target = "<unsupported>"
        expected_declaration = "<unsupported>"

    if target != expected_target:
        errors.append(f"{label} residue target {target!r} != expected logical target {expected_target!r}")
    if declaration != expected_declaration:
        errors.append(f"{label} residue declaration {declaration!r} != expected {expected_declaration!r}")
    if visibility and declaration not in {"pub(crate) mod tests;", "pub(crate) mod test_support;"}:
        errors.append(f"{label} unexpectedly widens test-module visibility")

    if target in referenced:
        errors.append(f"{label} references duplicate external unit-test target {target}")
    referenced.add(target)
    if not (root / target).is_file():
        errors.append(f"{label} external unit-test target is missing: {target}")
    return True, errors


def scan_source_tree(root: Path) -> tuple[list[str], set[str]]:
    errors: list[str] = []
    referenced: set[str] = set()

    for source in source_files(root):
        source_rel = source.relative_to(root).as_posix()
        crate = source_rel.split("/")[1]
        text = source.read_text(encoding="utf-8")
        lines = text.splitlines()

        if TEST_ATTRIBUTE_RE.search(text):
            errors.append(f"{source_rel} contains a test attribute in production source")

        without_tray_include = text.replace(TRAY_INCLUDE_RESIDUE, "") if source_rel == "crates/snm-app/src/tray.rs" else text
        if INLINE_TEST_MOD_RE.search(without_tray_include):
            errors.append(f"{source_rel} contains an inline mod tests block")

        conditional_actual: list[tuple[str, str, str, str]] = []
        not_test_actual: list[tuple[str, str, str]] = []
        exception_actual: list[tuple[str, str, str]] = []
        tray_include_count = text.count(TRAY_INCLUDE_RESIDUE) if source_rel == "crates/snm-app/src/tray.rs" else 0

        index = 0
        while index < len(lines):
            stripped = lines[index].strip()
            cfg_match = CFG_LINE_RE.fullmatch(stripped)
            if not cfg_match:
                if CFG_START_RE.match(stripped) or CFG_ATTR_START_RE.match(stripped):
                    parts = []
                    for cursor in range(index, min(len(lines), index + 25)):
                        parts.append(lines[cursor].strip())
                        if "]" in lines[cursor]:
                            break
                    joined = " ".join(parts)
                    if TEST_TOKEN_RE.search(joined):
                        errors.append(
                            f"{source_rel}:{index + 1} unsupported malformed or multiline cfg/cfg_attr involving test: {joined}"
                        )
                index += 1
                continue
            if not TEST_TOKEN_RE.search(cfg_match.group(1)):
                index += 1
                continue

            cfg_body = cfg_match.group(1)
            if cfg_body == "not(test)":
                not_test_actual.append(item_key(lines, index))
                index += 1
                continue

            if ANY_TEST_CFG_RE.fullmatch(stripped):
                conditional_actual.append((stripped, *item_key(lines, index)))
                index += 1
                continue

            if cfg_body == "test" or cfg_body.startswith("all(test"):
                if (
                    source_rel == "crates/snm-app/src/tray.rs"
                    and index + 3 < len(lines)
                    and "\n".join(lines[index : index + 4]) + "\n" == TRAY_INCLUDE_RESIDUE
                ):
                    target = "tests/unit/snm-app/tray/platform.rs"
                    if target in referenced:
                        errors.append(f"{source_rel}:{index + 1} duplicate tray platform include target")
                    referenced.add(target)
                    if not (root / target).is_file():
                        errors.append(f"{source_rel}:{index + 1} tray platform include target is missing: {target}")
                    index += 4
                    continue

                attempted, residue_errors = validate_path_residue(
                    root, source_rel, crate, lines, index, referenced
                )
                if attempted:
                    errors.extend(residue_errors)
                else:
                    exception_actual.append(item_key(lines, index))
                index += 1
                continue

            errors.append(f"{source_rel}:{index + 1} unsupported cfg involving test: {stripped}")
            index += 1

        if source_rel == "crates/snm-app/src/tray.rs":
            if tray_include_count != 1:
                errors.append(f"{source_rel} nested tray::platform include residue count {tray_include_count} != 1")
        elif tray_include_count:
            errors.append(f"{source_rel} unexpectedly contains the tray::platform include residue")

        expected_conditional = CONDITIONAL_PRODUCTION_ITEMS.get(source_rel, [])
        if conditional_actual != expected_conditional:
            errors.append(
                f"{source_rel} conditional-production inventory differs; "
                f"expected {expected_conditional!r}, got {conditional_actual!r}"
            )
        expected_not_test = NOT_TEST_PRODUCTION_ITEMS.get(source_rel, [])
        if not_test_actual != expected_not_test:
            errors.append(
                f"{source_rel} cfg(not(test)) production-alternative inventory differs; "
                f"expected {expected_not_test!r}, got {not_test_actual!r}"
            )
        expected_exceptions = CFG_TEST_EXCEPTIONS.get(source_rel, [])
        if exception_actual != expected_exceptions:
            errors.append(
                f"{source_rel} cfg(test) exception inventory differs; "
                f"expected {expected_exceptions!r}, got {exception_actual!r}"
            )

    return errors, referenced


def check_unit_tree(root: Path, referenced: set[str]) -> list[str]:
    errors: list[str] = []
    unit_root = root / "tests" / "unit"
    if not unit_root.is_dir():
        return ["missing tests/unit directory"]

    actual = {
        path.relative_to(unit_root).as_posix()
        for path in sorted(unit_root.rglob("*.rs"))
        if path.is_file()
    }
    expected_referenced = {target.removeprefix("tests/unit/") for target in referenced}
    for orphan in sorted(actual - expected_referenced):
        errors.append(f"tests/unit/{orphan} is not referenced by an exact production-source residue")
    for missing in sorted(expected_referenced - actual):
        errors.append(f"referenced unit-test file tests/unit/{missing} does not exist")

    for rel in sorted(actual):
        path = unit_root / rel
        text = path.read_text(encoding="utf-8")
        if INLINE_TEST_MOD_RE.search(text):
            errors.append(f"tests/unit/{rel} wraps itself in mod tests")
        has_tests = bool(TEST_ATTRIBUTE_RE.search(text))
        if rel in TEST_SUPPORT_FILES:
            if has_tests:
                errors.append(f"tests/unit/{rel} is documented test support but contains test functions")
        elif not has_tests:
            errors.append(f"tests/unit/{rel} contains no test functions and is not a documented support module")
    return errors


def check_integration_layout(root: Path) -> list[str]:
    errors: list[str] = []
    crates_root = root / "crates"
    relocated_root = root / "tests" / "crates"
    crates = sorted(path for path in crates_root.iterdir() if path.is_dir()) if crates_root.is_dir() else []

    crate_names = {crate_dir.name for crate_dir in crates}
    if relocated_root.is_dir():
        for direct_file in sorted(path for path in relocated_root.glob("*.rs") if path.is_file()):
            errors.append(f"tests/crates/{direct_file.name} is not inside a crate-specific integration-test directory")
        for test_crate_dir in sorted(path for path in relocated_root.iterdir() if path.is_dir()):
            if test_crate_dir.name not in crate_names:
                errors.append(f"tests/crates/{test_crate_dir.name} has no corresponding crate directory")

    for crate_dir in crates:
        crate = crate_dir.name
        conventional = crate_dir / "tests"
        if conventional.exists():
            errors.append(f"conventional integration-test directory must not exist: {conventional.relative_to(root)}")

        manifest_path = crate_dir / "Cargo.toml"
        manifest_entries: dict[str, str] = {}
        if manifest_path.is_file():
            try:
                manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
            except tomllib.TOMLDecodeError as exc:
                errors.append(f"cannot parse {manifest_path.relative_to(root)}: {exc}")
                continue
            raw_entries = manifest.get("test", [])
            if not isinstance(raw_entries, list):
                errors.append(f"{manifest_path.relative_to(root)} has a malformed [test] table instead of [[test]] entries")
                continue
            for entry in raw_entries:
                if not isinstance(entry, dict):
                    errors.append(f"{manifest_path.relative_to(root)} has a malformed non-table [[test]] entry")
                    continue
                name = entry.get("name")
                path_value = entry.get("path")
                if not isinstance(name, str) or not isinstance(path_value, str):
                    errors.append(f"{manifest_path.relative_to(root)} has a [[test]] entry without string name/path")
                    continue
                expected_prefix = f"../../tests/crates/{crate}/"
                if not path_value.startswith(expected_prefix) or not path_value.endswith(".rs"):
                    errors.append(
                        f"{manifest_path.relative_to(root)} [[test]] {name} path {path_value!r} "
                        f"is outside tests/crates/{crate}/"
                    )
                    continue
                filename = path_value.removeprefix(expected_prefix)
                if "/" in filename or filename.removesuffix(".rs") != name:
                    errors.append(
                        f"{manifest_path.relative_to(root)} [[test]] {name} does not preserve the file-stem target name"
                    )
                    continue
                if filename in manifest_entries:
                    errors.append(f"{manifest_path.relative_to(root)} declares duplicate integration target file {filename}")
                manifest_entries[filename] = path_value
                if not (root / "tests" / "crates" / crate / filename).is_file():
                    errors.append(f"manifest integration target is missing: tests/crates/{crate}/{filename}")

        crate_test_dir = relocated_root / crate
        actual_files = {
            path.relative_to(crate_test_dir).as_posix()
            for path in sorted(crate_test_dir.rglob("*.rs"))
            if path.is_file()
        } if crate_test_dir.is_dir() else set()
        for filename in sorted(actual_files - set(manifest_entries)):
            errors.append(f"tests/crates/{crate}/{filename} lacks an explicit [[test]] manifest target")
        for filename in sorted(set(manifest_entries) - actual_files):
            errors.append(f"tests/crates/{crate}/{filename} is declared in the manifest but missing")
    return errors


def check_documentation(root: Path) -> list[str]:
    errors: list[str] = []
    doc = root / "docs/test-organization.md"
    if not doc.is_file():
        return ["missing docs/test-organization.md"]
    text = doc.read_text(encoding="utf-8")
    required = (
        "TORG06 final enforcement state",
        "check-torg06-test-organization.py",
        "exact rustfmt-stable declaration residue",
        "nested `tray::platform` include",
        "COV05 headless harness",
        "conditional-production inventory",
        "crates/*/tests/ directories must not reappear",
        "quality-gate.sh",
    )
    for needle in required:
        if needle not in text:
            errors.append(f"docs/test-organization.md lacks required TORG06 text: {needle}")

    agents = root / "AGENTS.md"
    if agents.is_file() and "check-torg06-test-organization.py" not in agents.read_text(encoding="utf-8"):
        errors.append("AGENTS.md does not document the permanent TORG06 enforcement gate")
    quality = root / ".devin" / "quality-gate.sh"
    if quality.is_file() and "check-torg06-test-organization.py" not in quality.read_text(encoding="utf-8"):
        errors.append(".devin/quality-gate.sh does not run the permanent TORG06 enforcement gate")
    verifier = root / ".devin" / "verify-task.sh"
    if verifier.is_file() and "check-torg06-test-organization.py" not in verifier.read_text(encoding="utf-8"):
        errors.append(".devin/verify-task.sh does not wire the TORG06 enforcement gate")
    return errors


def check_workspace_test_log(path: Path) -> list[str]:
    if not path.is_file():
        return [f"workspace test log is missing: {path}"]
    passed = failed = ignored = measured = filtered = sections = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        match = TEST_RESULT_RE.match(line)
        if match:
            sections += 1
            passed += int(match.group(1))
            failed += int(match.group(2))
            ignored += int(match.group(3))
            measured += int(match.group(4))
            filtered += int(match.group(5))
    got = {
        "sections": sections,
        "passed": passed,
        "failed": failed,
        "ignored": ignored,
        "measured": measured,
        "filtered": filtered,
    }
    if sections == 0:
        return [f"no cargo test-result lines parsed in {path}"]
    if got != WORKSPACE_TEST_BASELINE:
        return [
            "workspace test aggregate differs from the recorded pre-series baseline: "
            f"expected {WORKSPACE_TEST_BASELINE!r}, got {got!r}"
        ]
    return []


def check_static(root: Path = ROOT) -> list[str]:
    errors, referenced = scan_source_tree(root)
    errors.extend(check_unit_tree(root, referenced))
    errors.extend(check_integration_layout(root))
    errors.extend(check_documentation(root))
    return errors


def write_valid_fixture(root: Path) -> None:
    source = root / "crates" / "snm-ipc" / "src"
    source.mkdir(parents=True, exist_ok=True)
    (source / "lib.rs").write_text(
        "pub fn production() -> bool { true }\n\n"
        "#[cfg(test)]\n"
        '#[path = "../../../tests/unit/snm-ipc/lib.rs"]\n'
        "mod tests;\n",
        encoding="utf-8",
    )
    unit = root / "tests" / "unit" / "snm-ipc"
    unit.mkdir(parents=True, exist_ok=True)
    (unit / "lib.rs").write_text(
        "use super::*;\n\n#[test]\nfn production_works() { assert!(production()); }\n",
        encoding="utf-8",
    )
    (root / "crates" / "snm-ipc" / "Cargo.toml").write_text("[package]\nname = 'snm-ipc'\n", encoding="utf-8")


def fixture_errors(root: Path) -> list[str]:
    errors, referenced = scan_source_tree(root)
    errors.extend(check_unit_tree(root, referenced))
    errors.extend(check_integration_layout(root))
    return errors


def self_test() -> list[str]:
    errors: list[str] = []
    with tempfile.TemporaryDirectory(prefix="snm-torg06-selftest-") as temp:
        fixture = Path(temp)
        write_valid_fixture(fixture)
        if fixture_errors(fixture):
            errors.append(f"valid minimal fixture unexpectedly fails: {fixture_errors(fixture)!r}")

        source = fixture / "crates" / "snm-ipc" / "src" / "lib.rs"
        good = source.read_text(encoding="utf-8")

        cases: list[tuple[str, str, str]] = [
            (
                "inline test logic",
                good + "\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn bad() {}\n}\n",
                "inline mod tests",
            ),
            (
                "uninventoried cfg(test) helper",
                good + "\n#[cfg(test)]\nfn bad_helper() {}\n",
                "cfg(test) exception inventory differs",
            ),
            (
                "uninventoried conditional production item",
                good + '\n#[cfg(any(target_os = "macos", test))]\nfn bad_helper() {}\n',
                "conditional-production inventory differs",
            ),
            (
                "multiline cfg(test) helper",
                good + "\n#[cfg(\ntest\n)]\nfn bad_helper() {}\n",
                "unsupported malformed or multiline cfg/cfg_attr involving test",
            ),
        ]
        cfg_attr_source = source.read_text(encoding="utf-8")
        source.write_text(
            cfg_attr_source + '\n#[cfg_attr(test, path = "hidden.rs")]\nmod hidden;\n',
            encoding="utf-8",
        )
        got = fixture_errors(fixture)
        if not any("unsupported malformed or multiline cfg/cfg_attr involving test" in error for error in got):
            errors.append(f"self-test cfg_attr(test) case did not fail: {got!r}")
        source.write_text(cfg_attr_source, encoding="utf-8")

        for name, mutated, needle in cases:
            source.write_text(mutated, encoding="utf-8")
            got = fixture_errors(fixture)
            if not any(needle in error for error in got):
                errors.append(f"self-test case {name!r} did not detect {needle!r}: {got!r}")
            source.write_text(good, encoding="utf-8")

        (fixture / "tests" / "unit" / "snm-ipc" / "lib.rs").write_text(
            "mod tests {\n    #[test]\n    fn bad() {}\n}\n",
            encoding="utf-8",
        )
        got = fixture_errors(fixture)
        if not any("wraps itself in mod tests" in error for error in got):
            errors.append(f"self-test wrapper case did not fail: {got!r}")

        write_valid_fixture(fixture)
        conventional = fixture / "crates" / "snm-ipc" / "tests"
        conventional.mkdir()
        (conventional / "integration.rs").write_text("#[test]\nfn bad() {}\n", encoding="utf-8")
        got = fixture_errors(fixture)
        if not any("conventional integration-test directory" in error for error in got):
            errors.append(f"self-test crates/*/tests case did not fail: {got!r}")
        shutil.rmtree(conventional)

        integration_dir = fixture / "tests" / "crates" / "snm-ipc"
        integration_dir.mkdir(parents=True)
        (integration_dir / "integration.rs").write_text("#[test]\nfn integration() {}\n", encoding="utf-8")
        got = fixture_errors(fixture)
        if not any("lacks an explicit [[test]] manifest target" in error for error in got):
            errors.append(f"self-test missing integration manifest case did not fail: {got!r}")
        manifest = fixture / "crates" / "snm-ipc" / "Cargo.toml"
        manifest.write_text(
            manifest.read_text(encoding="utf-8")
            + '\n[[test]]\nname = "integration"\npath = "../../tests/crates/snm-ipc/integration.rs"\n',
            encoding="utf-8",
        )
        got = fixture_errors(fixture)
        if got:
            errors.append(f"valid integration-manifest fixture unexpectedly fails: {got!r}")

        orphan = fixture / "tests" / "unit" / "snm-ipc" / "orphan.rs"
        orphan.write_text("#[test]\nfn orphan() {}\n", encoding="utf-8")
        got = fixture_errors(fixture)
        if not any("not referenced" in error for error in got):
            errors.append(f"self-test orphan case did not fail: {got!r}")
    return errors


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--static", action="store_true", help="enforce the permanent static test-organization contract")
    parser.add_argument("--self-test", action="store_true", help="prove the detector catches representative regression shapes")
    parser.add_argument("--workspace-test-log", type=Path, help="compare a captured complete workspace-test log with the recorded baseline")
    args = parser.parse_args(argv)

    selected = int(args.static) + int(args.self_test) + int(args.workspace_test_log is not None)
    if selected != 1:
        print("check-torg06-test-organization: choose exactly one mode", file=sys.stderr)
        return 64

    if args.static:
        errors = check_static()
        success_message = "TORG06 permanent test-organization enforcement checks passed"
    elif args.self_test:
        errors = self_test()
        success_message = "TORG06 enforcement-gate self-test passed"
    else:
        errors = check_workspace_test_log(args.workspace_test_log)
        success_message = "TORG06 workspace-test aggregate matches the recorded pre-series baseline"

    if errors:
        for error in errors:
            print(f"check-torg06-test-organization: error: {error}", file=sys.stderr)
        return 1
    print(success_message)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
