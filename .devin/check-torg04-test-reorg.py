#!/usr/bin/env python3
"""TORG04 snm-app library test-reorganization static checks."""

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

# The counts and hashes are the exact pre-migration source-order unit-test
# inventories. rustfmt/mechanical helper-path adjustments do not change the
# names or ordering covered by these digests. Keys are production source paths
# relative to crates/snm-app/src.
UNIT_EXPECTATIONS = {
    "app_metadata.rs": (16, "14277a2577bd7d2324c90961c3e75326bf6987f7db4b25ff63439b345b61aa1b"),
    "assistant/adjust.rs": (16, "a7aaf298b7213f5c5c1ae008f20e98cdb80f587d5e2c3d0e98ec753d24a12c91"),
    "assistant/app_health.rs": (10, "f378b8440afaa97d5e11037d41ed8188313ae989bf7778b17c81c8b002e39a08"),
    "assistant/app_health_detectors.rs": (15, "5472ce2c9083e00f5b94d4346b83f0b94337c51453c5e76bba9dfca0c5d21ffc"),
    "assistant/baseline.rs": (10, "8dbe02b7430eb433fee00d6af9e0ef0d48ccacc84b721869e0596019e60e9113"),
    "assistant/baseline_purpose.rs": (11, "e82f738ac5eab0ee8f929c7212fa03a4429a7aadb7aad9c6cc0675df4d19aa04"),
    "assistant/catalog.rs": (11, "c06a08011e666302416f3fedc6d18e61e9d78418d81b8860f8de9bac8ef62eca"),
    "assistant/cleanup.rs": (4, "0dab9183888e725c31ad33f1935d09e4051731cb71c0d165f42a121c2f90221a"),
    "assistant/daily_counters.rs": (13, "f8d697597d07a40da4d25da5e8d76f44c9e3efd2dd1cd8589cefb59609898cc9"),
    "assistant/dns_detectors.rs": (15, "08ff071a37fe86bba3d2db5bf5e567be804971860bdbac81e18bfa47765bdfdf"),
    "assistant/evidence.rs": (8, "43f4ad25b884d538424ab013ee81c0af1d6e73d4c22a64c5c00f744852de34a8"),
    "assistant/facts.rs": (20, "51cc756a325ad1e53a7ce7be66539d50bb967d1d59a43012389acc7436585533"),
    "assistant/findings.rs": (4, "cae6efd5cfcbd391b7e97fa9c1a64198263975abbfbde5cedb9090b64163a180"),
    "assistant/glossary.rs": (4, "b8976f035ea81542ad10f7390237f2e83a6128d4799cdbc3d7072d2e2eea3fe1"),
    "assistant/host_match.rs": (1, "69b9e351bf4226213acab38871384f0799cac12a0ff2255e3ad5ae10d5ce1879"),
    "assistant/mute.rs": (4, "e4b20c95d04b633b5218601be6dbbbf96c5d41724763123f01fde75804da7e36"),
    "assistant/network_device_detectors.rs": (23, "88c0c743ee08dc2e842daea6f6b314fce4851b0451612f0dd72daebe53fb4179"),
    "assistant/network_history.rs": (19, "64baae4ea6316aa38236ab9ece468848e2c8c8b78f8c7bee556c267c4decb482"),
    "assistant/playbooks/mod.rs": (30, "30df8875ef5387d391d3b90b5fcd53b4a6eb2abbde213a97ad234141ae9ba0d2"),
    "assistant/program_files.rs": (4, "c20be58f0f428caf5e6d3def23ba8e7f44824143cc64992bfc40a44fd105f7d3"),
    "assistant/protection_checklist.rs": (10, "1f5d714c9bb39d20e2e13a53c594718b484f264ae23c7c3c5b4405636f36b2c4"),
    "assistant/review.rs": (11, "fd5b3429c3f35f6be2fae8c3d7bf70b50d917cef72aed963be45a6095bd36c55"),
    "assistant/rolling_windows.rs": (9, "5b7c8d7165eb0a61901af2158b1cf19b8d4a90c83696db7a2ddc1ad27dae469a"),
    "assistant/rules_policy.rs": (26, "ff3b703e2b7d775c1957bb2f8f48e6d20fa65eef829ab66906f307b7043262eb"),
    "assistant/settings.rs": (10, "6a2f28605ec648fb52b3b337b07e25e6a2a1d733723c43372cbef842ef7669e3"),
    "assistant/status_history.rs": (16, "dc2f6ef1a9faff72565a89ca8fb65d3ac874bb8810b3f5f718368b8e6f24f505"),
    "assistant/store.rs": (11, "e6704409b800c3c6aaf7d028052098b702030c2a7cc59b34b16ba60367fdca7f"),
    "assistant/suggest.rs": (18, "7602f7e0c7ab2e77bb8358c78d488f27231d6ed9f435ae4ac74a76682eec6773"),
    "assistant/threats_dns_network_tls.rs": (70, "e7341972db26b39a4651c7aabc0f668c541aa61934f5725f905a351dcff79bee"),
    "assistant/thresholds.rs": (6, "3f90aace69ab4dafca116e826183a9e64736b7fa60f78683ed84b4d3901dd2ef"),
    "assistant/ui_glue.rs": (47, "6ccf22024bf6436e448c5f1f8ba176d2c01d419738c5ceaa9f37dc7a18192835"),
    "attention.rs": (1, "3d3ebaccffcc9c3d82e48388ebe988a3fed2ca78f64907ba0b18d3da47a813d3"),
    "capture.rs": (43, "616f7ac658211d949f94bda6fcc4c16437e00d4fc013c38ad9e30e4d2e118dd0"),
    "catalog.rs": (51, "43455fc5581871d66557f1251d34fb1d9f8f8a0949e5f727106b71261eec3117"),
    "catalog_install.rs": (5, "ce72ddbc44ea97e5686e91726f033e538847ee49dd10cb974fc6939b8ffd72cd"),
    "catalog_report.rs": (9, "e4a651425bb49d698d58e6d796ca7f17c382e3dab22c6f265e58242703932767"),
    "chart.rs": (3, "6c42638d372d66b2c46f4e0cc44f1b8182673de85d2320e68e7093f0e31aa65c"),
    "collector.rs": (18, "6cfa402f8c636ea0b251ed8a5ae11b604f74034a7dd98d7477d04ba146f0d74d"),
    "control.rs": (5, "42c2a23b7aaa69d81ad8f4fc0c7c5bbbb5690669dd7e9daedf90bfa796a3f07a"),
    "db.rs": (10, "d30b11e976747aa06d7dd1f073717ea06a98440352a8b3326f1afb1cd7fe1ea2"),
    "firewall_editor.rs": (2, "b322cc0bc2001ddd9d6505fff496d37527daf9dfc2ac942da404936e51f571ad"),
    "flow.rs": (4, "d0c1ca67dd024d0321d90672964765d13e99db6f71aeeb1b59fd3132a55699f9"),
    "geo.rs": (3, "0a64779a6f75a67ae74a7a82796e59087b4d7536b23bada8eddac0b8472bcf15"),
    "iconpack.rs": (3, "53240d1815e9fedfbf34587c333c9e38f61f01af1e04780858d720004c6373ef"),
    "icons.rs": (31, "c6f36d2b90fffcc23b906bc1c7afa0074645ff55f43e87172a2a9690f340bfb0"),
    "identify.rs": (15, "32eb701cd2892d09e0ee1b4027a95da4b7cb2623f05ceab4865eaf01af16e56b"),
    "macos_identity.rs": (8, "005ba9e7d6fa055144971b1b844cc366dc1c02154bca7d7a0219e959da3445dc"),
    "mdns.rs": (3, "56d1396e64871f0aa43ad2cb70f7aaaa86e2cd69d0834e70210b7a8421c618de"),
    "network/classify.rs": (4, "e1f76d3ce197cce4160d4431511e74c37ab1e83314effd849b25a8a6d65c417e"),
    "network/device_sections.rs": (7, "6738d29f381a773003b37ea27edcaf3a923f0a7132f09604f820386404da1a68"),
    "network/discovery.rs": (15, "3e0891df6cf6a8c784040670e1fac69c26ef1fc493918d58d861b1c0eeb30cf5"),
    "network/graph.rs": (13, "6fbdbdb9aa7f0da6015f6493e3e763993c56a15c3fb37e897844942a06079ee3"),
    "network/graph_expand.rs": (5, "1af48817d299bced412ea679a4d12be23edffef978e0e80a69303f511d6aae4b"),
    "network/graph_filter.rs": (6, "366e311c3ce6d290322b57b4eeddc515cb205092b6a3cc3b1b4510971c3be635"),
    "network/graph_info.rs": (9, "111a5894bbab35641debde12610ca30073fbb9a2d323e9432ca5271553a28471"),
    "network/linux.rs": (5, "9c8221427782a32d6cd3e6adfce1478331f5e9133a8225a9aedfea38c6b9fa3c"),
    "network/macos.rs": (4, "4d1ce9862a57615c528b8c8c9f319402d7c2c702ec7053097d068a4fbba3e776"),
    "network/model.rs": (13, "43276c0c85b10237ce94c795092a3b4f631f4059351f7592f2ec4b06c9274e2d"),
    "network/notifications.rs": (9, "b753aaee96a0eb2750b33364f0d80fe9259660145f40ae65273b6d148be2232b"),
    "network/windows_shape.rs": (3, "91e5abb2319e6fad9d5146e2963bd956a92c3755ed43f98000ae56dd60093698"),
    "notifier.rs": (6, "ae57804546efa02a394a7e0f67c9036780950e38044c9ebcc4982e7b84834003"),
    "oui.rs": (5, "b41b63d2777f41bc4c889d492b8b28c3b4b6daed085882a91721ed3cd83cf394"),
    "profile.rs": (3, "07b3dcdd6ca3413eae4700400ba23425112d5a6e7a006fb35b72ffc570d1abac"),
    "scorecard/assistant_links.rs": (3, "39b0f9549492cfcc965b8f3c1bd389b0661bf4e7361a04a5c82e77f3372265d8"),
    "scorecard/baseline.rs": (2, "ad87e63467ea5c65f90a3c8f2fd73a41829e5999ae059a63fb14ee4ef08676e4"),
    "scorecard/context.rs": (2, "a6c158297565d7999044721d9f9b549433128680d01ecd3f308b907a74910b09"),
    "scorecard/context_lines.rs": (12, "82304c4b97c1d2eee9559b7ed7d6661eadd509c0183a1d47bf8242b8eb52a4dd"),
    "scorecard/export.rs": (7, "689799f86e437fa09918c77fc6061306031fe5e51c806d798a92a937fea9e0d5"),
    "scorecard/factors.rs": (21, "3be89d90c3fcc9fae3c68bf3763e6e065362f4184b4f565ad92b70b025be4c00"),
    "scorecard/history.rs": (7, "e0fef0711489266656dd5ddb5c22fe7de044afb950c05ab3c8753afd133e8b49"),
    "scorecard/model.rs": (12, "0279e784a132a06ac6faa26d7a63ea1a4e582e1515a8fb82cd6201e6962cd901"),
    "scorecard/publication.rs": (4, "2fc372bb0948a39c18121b8d11ad6614107cc892b238e41e70665a06dfe0c809"),
    "scorecard/rollup.rs": (3, "ae403d89a0870c5df95abf30cf7977b29c65c07f4f9910ba18d4621167479d47"),
    "scorecard/score.rs": (8, "1715b97777204bfdb2f47fb916fb60b0c3be14050f18262bc9a09ac1748b9e90"),
    "scorecard/score_changes.rs": (8, "f7d7e69fb7b61721246eb0c7f4344484f88773417a1ae5d19d75233abd2aef30"),
    "scorecard/store.rs": (41, "8155147c714d8a1efc1735b4eb98ceee6a82d6df91a0b702acb2e9b783d29bb1"),
    "scorecard/ui_glue.rs": (43, "594b59f8cce31428520124d9ccbc04e21d89d99fbf988914db6b462425afe7fa"),
    "security.rs": (8, "958d26cf70e8a073266338ebc6322d6de32f12e760d869337cd08a9b7bd55be9"),
    "service_install.rs": (11, "27961bc3e611778a31936847d1086dbaece63ffafacf0e452b1564849e999dab"),
    "userdb.rs": (7, "7eb32fdf88f6591490947803d419560da51b0b558c47012ef74b2e5892b88b44"),
}

# Integration files are whole-file SHA-256 pinned because TORG04 moved them
# byte-identically. TORG06 final quality-gate verification later required
# semantic-preserving clippy cleanup in cov04_assistant_history.rs,
# cov04_storage_behavior.rs, and cov06_behaviour.rs; their pins below are
# therefore the exact post-cleanup content while the unchanged test-name
# inventory still proves that no test was added, removed, renamed, or reordered.
# The test-name inventory hash uses source order.
INTEGRATION_EXPECTATIONS = {
    "capture_netns.rs": (
        1,
        "5b1207e7a95f07e7acfaa56df23113344a27f8a992880a64d1c6863735a9e1a5",
        "c422570e06795c5fd88c9ccaea6607588a13f7126001e3c888b26064b2da2222",
    ),
    "cov04_assistant_history.rs": (
        2,
        "d3e18b76571bb3ad753cb75a45460386222c53a1816f98f4b7e5ccfc56797423",
        "901ebc3c0fc0f7154d2136b530632e537007c7da6a0b848bf7c5ead91ffad848",
    ),
    "cov04_assistant_review.rs": (
        2,
        "819846710af7b79841015de53d340a9ba9b772f642016a1bb4cae3f9b2d5d77d",
        "1b16bd7740cf8f64e713cb3d6285af50974cb4957a88c20cf0683772a228dc1c",
    ),
    "cov04_runtime_behavior.rs": (
        4,
        "5d1c086900c7821ad6fde8f9c9801469f387c9c5f800927d1c568983259106da",
        "d47c7bd03e74126a0b142a85e2b658c0699e2d4d309677ea0d49901cbf880921",
    ),
    "cov04_scorecard_projection.rs": (
        3,
        "169b83fec17847e7c055c87b0cbe0a31903ccf6036ddcedf6da3122e9d76a3c9",
        "9f6621c42afe186abb8c5f42ad796e1b2266554dbad2a83ac363024c9a55b928",
    ),
    "cov04_storage_behavior.rs": (
        3,
        "af654e92dfcd7a666669139fbaf9815a71a908dac3bbb4a924a212b46511e28c",
        "f22bc674597308106df8811e8029c43377c612000aec26e8986a6cde7d821765",
    ),
    "cov04_ui_logic_behavior.rs": (
        3,
        "c6fd979f6470f07cf0c54a927fa2603426b241fccbc0d32d1a4f6e42af5733b7",
        "2fbc392c8a1d71e0273e0ceae6d946931c09303a7a35af156335df3135f566e3",
    ),
    "cov06_behaviour.rs": (
        16,
        "683cfcffdeb62e41b4b19833deeebd8445630848792b3e6befe812f7aaf6fdd5",
        "63af3a149669d14561f9de1a76dff87eda5b84eb15d0c4c4e468623b165bde64",
    ),
    "lan_discovery_netns.rs": (
        1,
        "54a19aadb0f2258f4e52b212dc248bf1da0ed784ade6dad7d9eebe505b88b981",
        "a358b746b45ed15252d44bc226315da62d586f6bf1060873e30272cde81994bd",
    ),
}

# These are the exact binary/utility-target test locations outside TORG04
# library scope. They are not library scope; every other non-residue source file
# must remain free of test logic after TORG04.
BINARY_TEST_FILES_OUTSIDE_TORG04_SCOPE = {
    "main.rs",
    "cov05_tests.rs",
    "render_backend.rs",
    "firewall_ui.rs",
    "tray.rs",
    "tray_x11.rs",
    "bin/catalog-builder.rs",
}

# TORG05 later uses the same tests/unit/snm-app root for private binary-module
# and utility-binary tests. TORG04 remains responsible only for library-scope
# files; TORG05 has its own exact checker for these paths.
TORG05_UNIT_FILES = {
    "main.rs",
    "cov05_tests.rs",
    "render_backend.rs",
    "firewall_ui.rs",
    "tray.rs",
    "tray/platform.rs",
    "tray_x11.rs",
    "bin/catalog-builder.rs",
}

INCLUDE_TARGET_DIGEST = "177c10a9c7eb49a0107cf26a486ff45cf26df3fc162a9f64bf75b36a25a99a96"

TEST_NAME_RE = re.compile(
    r"#\[(?:tokio::)?test(?:\([^]]*\))?\]\s*(?:#\[[^]]+\]\s*)*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z0-9_]+)",
    flags=re.DOTALL,
)
CFG_TEST_LINE_RE = re.compile(r"^\s*#\[(?:cfg\(test\)|cfg\(all\(test[^\]]*\))\]\s*$")
INLINE_TEST_MOD_RE = re.compile(r"^\s*mod\s+tests\s*\{", flags=re.MULTILINE)
TEST_ATTRIBUTE_RE = re.compile(r"#\[(?:tokio::)?test\b")


def test_inventory(text: str) -> tuple[int, str]:
    names = TEST_NAME_RE.findall(text)
    digest = hashlib.sha256(("\n".join(names) + "\n").encode("utf-8")).hexdigest()
    return len(names), digest


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def logical_unit_rel(source_rel: str) -> str:
    if source_rel.endswith("/mod.rs"):
        return source_rel[: -len("/mod.rs")] + ".rs"
    return source_rel


def test_residue(source_rel: str) -> str:
    unit_rel = logical_unit_rel(source_rel)
    # src is three directories below the repository root; each additional
    # production-module directory needs one more relative parent segment.
    ups = "../" * (3 + source_rel.count("/"))
    declaration = "pub(crate) mod tests;" if source_rel == "assistant/network_history.rs" else "mod tests;"
    return (
        "#[cfg(test)]\n"
        f'#[path = "{ups}tests/unit/{CRATE}/{unit_rel}"]\n'
        f"{declaration}\n"
    )


def support_residue(module: str) -> str:
    return (
        "#[cfg(test)]\n"
        f'#[path = "../../../../tests/unit/{CRATE}/assistant/{module}/test_support.rs"]\n'
        "pub(crate) mod test_support;\n"
    )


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
    expected_unit_files: set[str] = set()
    for source_rel, expected in UNIT_EXPECTATIONS.items():
        total += expected[0]
        unit_rel = logical_unit_rel(source_rel)
        expected_unit_files.add(unit_rel)
        source = SRC_ROOT / source_rel
        unit = ROOT / "tests" / "unit" / CRATE / unit_rel
        if not source.is_file():
            errors.append(f"missing source file {source.relative_to(ROOT)}")
            continue
        source_text = source.read_text(encoding="utf-8")
        residues = [test_residue(source_rel)]
        if source_rel == "assistant/status_history.rs":
            residues.append(support_residue("status_history"))
        elif source_rel == "assistant/glossary.rs":
            residues.append(support_residue("glossary"))
        remaining = strip_exact_residues(source_text, residues, f"{CRATE}/{source_rel}", errors)
        if INLINE_TEST_MOD_RE.search(remaining):
            errors.append(f"{CRATE}/{source_rel} still contains an inline tests module")

        cfg_lines = [line.strip() for line in remaining.splitlines() if CFG_TEST_LINE_RE.match(line)]
        if source_rel == "service_install.rs":
            if cfg_lines != ["#[cfg(test)]"]:
                errors.append(f"{CRATE}/{source_rel} cfg(test) exception inventory changed: {cfg_lines!r}")
            if "pub(crate) fn keys() -> impl Iterator<Item = &'static str>" not in remaining:
                errors.append(f"{CRATE}/{source_rel} lacks the documented nested text::keys test-only exception")
        elif cfg_lines:
            errors.append(f"{CRATE}/{source_rel} contains cfg(test) logic beyond path residues: {cfg_lines!r}")

        if not unit.is_file():
            errors.append(f"missing relocated unit test file {unit.relative_to(ROOT)}")
            continue
        unit_text = unit.read_text(encoding="utf-8")
        if INLINE_TEST_MOD_RE.search(unit_text):
            errors.append(f"{unit.relative_to(ROOT)} must not wrap itself in mod tests")
        got = test_inventory(unit_text)
        if got != expected:
            errors.append(f"{CRATE}/{source_rel} unit test inventory {got!r} != expected {expected!r}")

    if total != 992:
        errors.append(f"internal unit expectation total {total} != 992")

    unit_root = ROOT / "tests" / "unit" / CRATE
    if not unit_root.is_dir():
        errors.append(f"missing relocated unit-test root {unit_root.relative_to(ROOT)}")
    else:
        actual_files = {
            path.relative_to(unit_root).as_posix()
            for path in unit_root.rglob("*.rs")
            if path.is_file()
        } - TORG05_UNIT_FILES
        allowed_files = expected_unit_files | {
            "assistant/status_history/test_support.rs",
            "assistant/glossary/test_support.rs",
        }
        for extra in sorted(actual_files - allowed_files):
            errors.append(f"unexpected file under tests/unit/{CRATE}: {extra}")
        for missing in sorted(allowed_files - actual_files):
            errors.append(f"missing file under tests/unit/{CRATE}: {missing}")

    support_expectations = {
        "status_history": {
            "reset_status_history_memory",
            "status_history_snapshot_for_test",
            "pending_status_history_rows",
        },
        "glossary": {"strip_glossary_markup"},
    }
    for module, expected_functions in support_expectations.items():
        support = ROOT / "tests" / "unit" / CRATE / "assistant" / module / "test_support.rs"
        if not support.is_file():
            errors.append(f"missing relocated shared test-support file {support.relative_to(ROOT)}")
            continue
        text = support.read_text(encoding="utf-8")
        functions = set(re.findall(r"^pub\(crate\) fn\s+([A-Za-z0-9_]+)", text, flags=re.MULTILINE))
        if functions != expected_functions:
            errors.append(f"{support.relative_to(ROOT)} support functions {sorted(functions)!r} != expected {sorted(expected_functions)!r}")
        if test_inventory(text)[0] != 0:
            errors.append(f"{support.relative_to(ROOT)} unexpectedly contains test functions")

    helper_expectations = {
        "db.rs": ("impl Db", "pub(crate) fn open_at_path_for_test"),
        "userdb.rs": ("impl UserDb", "pub fn open_in_memory"),
        "catalog.rs": ("impl Catalog", "pub(crate) fn empty_for_test"),
        "security.rs": ("impl BlacklistMatcher", "pub fn compile"),
        "assistant/rolling_windows.rs": (
            "impl AssistantRollingWindows",
            "pub(crate) fn clear_active_connections_for_hot_path_test",
        ),
        "chart.rs": ("fn make_tray_icon(",),
        "icons.rs": ("fn cache_key(",),
        "assistant/network_history.rs": ("fn country_key(",),
    }
    for unit_rel, required_items in helper_expectations.items():
        unit = ROOT / "tests" / "unit" / CRATE / unit_rel
        if not unit.is_file():
            continue
        text = unit.read_text(encoding="utf-8")
        for required in required_items:
            if required not in text:
                errors.append(f"{unit.relative_to(ROOT)} lacks relocated test helper {required}")

    cross_references = {
        "assistant/facts.rs": "status_history::test_support::status_history_snapshot_for_test",
        "assistant/app_health.rs": "status_history::test_support::status_history_snapshot_for_test",
        "assistant/rules_policy.rs": "status_history::test_support::status_history_snapshot_for_test",
        "assistant/threats_dns_network_tls.rs": "status_history::test_support::status_history_snapshot_for_test",
        "assistant/ui_glue.rs": "glossary::test_support::strip_glossary_markup",
        "assistant/playbooks.rs": "glossary::test_support::strip_glossary_markup",
        "assistant/daily_counters.rs": "network_history::tests::",
    }
    for unit_rel, required in cross_references.items():
        unit = ROOT / "tests" / "unit" / CRATE / unit_rel
        if not unit.is_file():
            continue
        if required not in unit.read_text(encoding="utf-8"):
            errors.append(f"{unit.relative_to(ROOT)} lacks mechanical cross-module helper reference {required}")
    return errors


def check_include_paths() -> list[str]:
    errors: list[str] = []
    include_re = re.compile(r'include_(?:str|bytes)!\(\s*"([^"\\]+)"')
    unit_root = ROOT / "tests" / "unit" / CRATE
    total = 0
    if not unit_root.is_dir():
        return [f"missing relocated unit-test root {unit_root.relative_to(ROOT)}"]
    for unit in sorted(unit_root.rglob("*.rs")):
        if unit.relative_to(unit_root).as_posix() in TORG05_UNIT_FILES:
            continue
        for include in include_re.findall(unit.read_text(encoding="utf-8")):
            total += 1
            target = unit.parent / include
            if not target.exists():
                errors.append(f"{unit.relative_to(ROOT)} include target does not exist: {include}")
                continue
            try:
                target.resolve().relative_to(unit_root.resolve())
            except ValueError:
                continue
            errors.append(f"{unit.relative_to(ROOT)} include target still resolves inside the relocated unit-test tree: {include}")
    if total != 74:
        errors.append(f"literal include path inventory {total} != 74")
    pairs: list[tuple[str, str]] = []
    for unit in sorted(unit_root.rglob("*.rs")):
        if unit.relative_to(unit_root).as_posix() in TORG05_UNIT_FILES:
            continue
        for include in include_re.findall(unit.read_text(encoding="utf-8")):
            target = (unit.parent / include).resolve()
            if target.exists() and target.is_relative_to(ROOT):
                pairs.append((unit.relative_to(unit_root).as_posix(), target.relative_to(ROOT).as_posix()))
    digest = hashlib.sha256((
        "\n".join(f"{unit}\0{target}" for unit, target in pairs) + "\n"
    ).encode("utf-8")).hexdigest()
    if digest != INCLUDE_TARGET_DIGEST:
        errors.append(f"literal include target digest {digest} != expected {INCLUDE_TARGET_DIGEST}")
    return errors


def check_integrations() -> list[str]:
    errors: list[str] = []
    total = 0
    manifest = ROOT / "crates" / CRATE / "Cargo.toml"
    manifest_text = manifest.read_text(encoding="utf-8") if manifest.is_file() else ""
    integration_root = ROOT / "tests" / "crates" / CRATE
    for filename, (expected_count, expected_names, expected_file) in INTEGRATION_EXPECTATIONS.items():
        total += expected_count
        integration = integration_root / filename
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
            errors.append(f"{CRATE}/{filename} integration file sha256 {got_file} != pinned post-migration expectation {expected_file}")
        target = f'[[test]]\nname = "{target_name}"\npath = "../../tests/crates/{CRATE}/{filename}"\n'
        if target not in manifest_text:
            errors.append(f"{CRATE} Cargo.toml lacks explicit relocated target {target_name}")
    if total != 35:
        errors.append(f"internal integration expectation total {total} != 35")
    if integration_root.is_dir():
        actual = {path.name for path in integration_root.glob("*.rs") if path.is_file()}
        expected = set(INTEGRATION_EXPECTATIONS)
        for extra in sorted(actual - expected):
            errors.append(f"unexpected integration-test file under tests/crates/{CRATE}: {extra}")
    conventional = ROOT / "crates" / CRATE / "tests"
    if conventional.exists() and any(conventional.glob("*.rs")):
        errors.append(f"migrated crate still has conventional Rust tests under {conventional.relative_to(ROOT)}")
    return errors


def check_library_scope_boundary() -> list[str]:
    errors: list[str] = []
    for source in sorted(SRC_ROOT.rglob("*.rs")):
        source_rel = source.relative_to(SRC_ROOT).as_posix()
        if source_rel in UNIT_EXPECTATIONS or source_rel in BINARY_TEST_FILES_OUTSIDE_TORG04_SCOPE:
            continue
        text = source.read_text(encoding="utf-8")
        hits: list[str] = []
        if TEST_ATTRIBUTE_RE.search(text):
            hits.append("test attribute")
        if INLINE_TEST_MOD_RE.search(text):
            hits.append("inline tests module")
        if any(CFG_TEST_LINE_RE.match(line) for line in text.splitlines()):
            hits.append("cfg(test) item")
        if hits:
            errors.append(f"unmigrated/non-library source {source.relative_to(ROOT)} contains test logic: {', '.join(hits)}")
    return errors


def check_documentation() -> list[str]:
    errors: list[str] = []
    if not DOC.is_file():
        return ["missing docs/test-organization.md"]
    text = DOC.read_text(encoding="utf-8")
    for required in (
        "TORG04 migration state",
        "992 direct file-level unit tests",
        "35 crate integration tests",
        "Slint-independent `snm-app` library target",
        "assistant::status_history::test_support",
        "assistant::glossary::test_support",
        "service_install::text::keys",
        "Db::open_at_path_for_test",
        "TORG05",
        "Seventy-four literal `include_str!` paths",
    ):
        if required not in text:
            errors.append(f"docs/test-organization.md lacks required TORG04 text: {required}")
    return errors


def check_static() -> list[str]:
    return check_units() + check_include_paths() + check_integrations() + check_library_scope_boundary() + check_documentation()


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--static", action="store_true", help="check mechanical migration layout, inventory, wiring, and documentation")
    args = parser.parse_args(argv)
    if not args.static:
        print("check-torg04-test-reorg: use --static", file=sys.stderr)
        return 64
    errors = check_static()
    if errors:
        for error in errors:
            print(f"check-torg04-test-reorg: error: {error}", file=sys.stderr)
        return 1
    print("TORG04 test-reorganization static checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
