#!/usr/bin/env python3
"""Read-only MAC03b static gate for macOS firewall-editor availability copy."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
SERVICE_STRINGS = ROOT / "crates" / "snm-app" / "src" / "service_install.rs"
FIREWALL_EDITOR = ROOT / "crates" / "snm-app" / "src" / "firewall_editor.rs"
FIREWALL_UI = ROOT / "crates" / "snm-app" / "src" / "firewall_ui.rs"
FIREWALL_TAB = ROOT / "crates" / "snm-app" / "src" / "firewall_tab.slint"
CONTROLS = ROOT / "crates" / "snm-app" / "src" / "controls.slint"
ROOT_UI = ROOT / "crates" / "snm-app" / "src" / "ui.rs"
CATALOG = ROOT / "crates" / "snm-app" / "src" / "firewall_catalog.rs"
HELP = ROOT / "crates" / "snm-app" / "src" / "help_format.rs"
CARGO_TOML = ROOT / "Cargo.toml"
README = ROOT / "README.md"
REQUIREMENTS = ROOT / "REQUIREMENTS.md"
VALIDATION = ROOT / "docs" / "platform-validation.md"
VERIFY = ROOT / ".devin" / "verify-task.sh"

failures = []


def require(condition: bool, message: str) -> None:
    if not condition:
        failures.append(message)


service_strings = SERVICE_STRINGS.read_text(encoding="utf-8")
firewall_editor = FIREWALL_EDITOR.read_text(encoding="utf-8")
firewall_ui = FIREWALL_UI.read_text(encoding="utf-8")
firewall_tab = FIREWALL_TAB.read_text(encoding="utf-8")
controls = CONTROLS.read_text(encoding="utf-8")
root_ui = ROOT_UI.read_text(encoding="utf-8")
catalog = CATALOG.read_text(encoding="utf-8")
help_format = HELP.read_text(encoding="utf-8")
cargo_toml = CARGO_TOML.read_text(encoding="utf-8")
readme = README.read_text(encoding="utf-8")
requirements = REQUIREMENTS.read_text(encoding="utf-8")
validation = VALIDATION.read_text(encoding="utf-8")
verify = VERIFY.read_text(encoding="utf-8")

expected = {
    "fw.macos.program_unavailable": "Not available on macOS: rules cannot match a single program.",
    "fw.macos.prompt_unavailable": "Not available on macOS: the firewall cannot pause a connection to ask you.",
    "fw.macos.until_exit_unavailable": "Not available on macOS: the firewall cannot tell when a program closes.",
    "fw.macos.pin_unavailable": "Not available on macOS: rules cannot check the contents of a program file.",
}
constant_names = {
    "fw.macos.program_unavailable": "FW_MACOS_PROGRAM_UNAVAILABLE_KEY",
    "fw.macos.prompt_unavailable": "FW_MACOS_PROMPT_UNAVAILABLE_KEY",
    "fw.macos.until_exit_unavailable": "FW_MACOS_UNTIL_EXIT_UNAVAILABLE_KEY",
    "fw.macos.pin_unavailable": "FW_MACOS_PIN_UNAVAILABLE_KEY",
}
for key, text in expected.items():
    constant = constant_names[key]
    require(
        f'{constant}: &str = "{key}"' in service_strings,
        f"keyed string constant for {key} missing or changed",
    )
    require(text in service_strings, f"exact approved text for {key} missing from keyed store")
    require(text in firewall_editor, f"exact approved text for {key} missing from editor-state tests")
    require(text in validation, f"exact approved text for {key} missing from macOS validation oracle")

for needle, message in [
    ("pub enum FirewallRuleEditorPlatform", "platform input enum missing from the Slint-independent library"),
    ("pub struct FirewallRuleEditorControlState", "editor control state struct missing from the Slint-independent library"),
    ("pub fn firewall_rule_editor_control_state", "platform-independent editor state function missing"),
    ("pub fn current_firewall_rule_editor_platform", "current-platform adapter missing"),
    ("pub fn render_firewall_rule_editor_control_state", "rendered editor-state test function missing"),
    ("fn macos_firewall_rule_editor_state_disables_exact_owner_approved_controls", "macOS rendered-state test missing"),
    ("fn linux_and_windows_firewall_rule_editor_state_stays_enabled_without_reasons", "Linux/Windows no-change test missing"),
]:
    require(needle in firewall_editor, message)

for needle, message in [
    ("pub fn apply_firewall_rule_editor_control_state", "UI application helper missing"),
    ("app.set_firewall_rule_editor_availability(FirewallRuleEditorAvailability {", "UI helper does not set the compact editor availability struct"),
    ("program_unavailable: state.program_unavailable_reason.into(),", "program reason is not wired into the UI availability struct"),
    ("prompt_action_unavailable: state.prompt_action_unavailable_reason.into(),", "prompt reason is not wired into the UI availability struct"),
    ("until_exit_unavailable: state.until_exit_unavailable_reason.into(),", "until-exit reason is not wired into the UI availability struct"),
    ("pin_unavailable: state.pin_unavailable_reason.into(),", "pin reason is not wired into the UI availability struct"),
    ("if !state.pin_enabled && app.get_firewall_rule_edit_id().is_empty()", "disabled pin does not become unchecked for a fresh editor"),
    ("apply_firewall_rule_editor_control_state(\n        app,\n        &firewall_rule_editor_control_state(current_firewall_rule_editor_platform()),", "wire() does not apply the current-platform editor state"),
]:
    require(needle in firewall_ui, message)
require(
    ".pin_unavailable" in firewall_ui and "app.set_firewall_rule_program_pinned(" in firewall_ui,
    "clearing the editor does not derive the pin default from platform availability",
)

for needle, message in [
    ("export struct FirewallRuleEditorAvailability", "compact editor availability struct missing"),
    ("in-out property <FirewallRuleEditorAvailability> rule_editor_availability;", "editor availability property missing"),
    ("property <bool> rule_program_controls_enabled: root.rule_editor_availability.program_unavailable.is-empty;", "program-control enabled state is not derived from its reason"),
    ("property <bool> rule_prompt_action_enabled: root.rule_editor_availability.prompt_action_unavailable.is-empty;", "prompt enabled state is not derived from its reason"),
    ("property <bool> rule_until_exit_enabled: root.rule_editor_availability.until_exit_unavailable.is-empty;", "until-exit enabled state is not derived from its reason"),
    ("property <bool> rule_pin_enabled: root.rule_editor_availability.pin_unavailable.is-empty;", "pin enabled state is not derived from its reason"),
    ("disabled-index: root.rule_prompt_action_enabled ? -1 : 3;", "Prompt dropdown entry is not disabled through the platform state"),
    ("disabled-index: root.rule_until_exit_enabled ? -1 : 5;", "Until-app-exits dropdown entry is not disabled through the platform state"),
    ('enabled: root.rule_program_controls_enabled; placeholder-text: "application executable path optional"', "program path field is not disabled through the platform state"),
    ('text: "Browse"; enabled: root.rule_program_controls_enabled;', "program Browse button is not disabled through the platform state"),
    ('enabled: root.rule_pin_enabled; text: "Pin SHA-256";', "SHA-256 pin checkbox is not disabled through the platform state"),
    ("text: root.rule_editor_availability.program_unavailable;", "program reason is not rendered"),
    ("text: root.rule_editor_availability.prompt_action_unavailable;", "prompt reason is not rendered"),
    ("text: root.rule_editor_availability.until_exit_unavailable;", "until-exit reason is not rendered"),
    ("text: root.rule_editor_availability.pin_unavailable;", "pin reason is not rendered"),
]:
    require(needle in firewall_tab, message)

for needle, message in [
    ("in property <int> disabled-index: -1;", "AppComboBox disabled-index support missing"),
    ("if !root.enabled || index == root.disabled-index {", "disabled combo items are not blocked in selection"),
    ("opacity: index == root.disabled-index ? 0.58 : 1;", "disabled combo items are not visually dimmed"),
]:
    require(needle in controls, message)

require(
    "FirewallRuleEditorAvailability" in root_ui
    and "firewall_rule_editor_availability" in root_ui
    and "rule_editor_availability: root.firewall_rule_editor_availability;" in root_ui,
    "root ui.rs does not forward the compact firewall editor availability struct",
)
require(
    ".get_firewall_rule_editor_availability()" in catalog
    and ".program_unavailable" in catalog
    and "app.set_firewall_rule_program_pinned(program_editor_enabled && !conn.exe.is_empty());" in catalog,
    "connection-derived editor prefill does not stay destination-scoped when the program picker is disabled",
)
require(
    "On macOS the program picker, Prompt action, Until-app-exits lifetime and SHA-256 pin are disabled" in help_format,
    "firewall help does not document the macOS disabled editor controls",
)
require(
    "In the macOS firewall rule editor the program picker, Prompt action, Until-app-exits lifetime, and SHA-256 pin control are disabled" in readme,
    "README does not document the macOS firewall-editor boundary",
)
require(
    "Linux and Windows editor controls remain unchanged" in requirements,
    "REQUIREMENTS does not record the Linux/Windows no-change boundary",
)
for needle, message in [
    ("[profile.test.package.snm-app]\nincremental = false\ncodegen-units = 256", "snm-app test incremental/codegen-unit memory guards missing"),
    ("[profile.dev.package.snm-app-ui]\ndebug = 0\nincremental = false\ndebug-assertions = false\noverflow-checks = false\ncodegen-units = 256", "snm-app-ui dev compile memory guards missing"),
    ("[profile.test.package.snm-app-ui]\ndebug = 0\nincremental = false\ndebug-assertions = false\noverflow-checks = false\ncodegen-units = 256", "snm-app-ui test compile memory guards missing"),
]:
    require(needle in cargo_toml, message)
require(
    'if [ "$ID" = "MAC03b" ]; then' in verify
    and "check-mac03b-firewall-editor.py" in verify
    and "firewall_editor::tests::macos_firewall_rule_editor_state_disables_exact_owner_approved_controls" in verify
    and "firewall_editor::tests::linux_and_windows_firewall_rule_editor_state_stays_enabled_without_reasons" in verify,
    "verify-task.sh lacks the MAC03b verification block or uses the wrong focused test target",
)

if failures:
    for failure in failures:
        print(f"MAC03b gate failure: {failure}", file=sys.stderr)
    sys.exit(1)

print("MAC03b firewall-editor static gate passed")
