use crate::service_install::text;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FirewallRuleEditorPlatform {
    Linux,
    Macos,
    Windows,
    Other,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FirewallRuleEditorControlState {
    pub program_enabled: bool,
    pub program_unavailable_reason: &'static str,
    pub prompt_action_enabled: bool,
    pub prompt_action_unavailable_reason: &'static str,
    pub until_exit_enabled: bool,
    pub until_exit_unavailable_reason: &'static str,
    pub pin_enabled: bool,
    pub pin_unavailable_reason: &'static str,
}

pub fn firewall_rule_editor_control_state(
    platform: FirewallRuleEditorPlatform,
) -> FirewallRuleEditorControlState {
    if platform == FirewallRuleEditorPlatform::Macos {
        return FirewallRuleEditorControlState {
            program_enabled: false,
            program_unavailable_reason: text::ui_text(text::FW_MACOS_PROGRAM_UNAVAILABLE_KEY),
            prompt_action_enabled: false,
            prompt_action_unavailable_reason: text::ui_text(text::FW_MACOS_PROMPT_UNAVAILABLE_KEY),
            until_exit_enabled: false,
            until_exit_unavailable_reason: text::ui_text(text::FW_MACOS_UNTIL_EXIT_UNAVAILABLE_KEY),
            pin_enabled: false,
            pin_unavailable_reason: text::ui_text(text::FW_MACOS_PIN_UNAVAILABLE_KEY),
        };
    }
    FirewallRuleEditorControlState {
        program_enabled: true,
        program_unavailable_reason: "",
        prompt_action_enabled: true,
        prompt_action_unavailable_reason: "",
        until_exit_enabled: true,
        until_exit_unavailable_reason: "",
        pin_enabled: true,
        pin_unavailable_reason: "",
    }
}

pub fn current_firewall_rule_editor_platform() -> FirewallRuleEditorPlatform {
    if cfg!(target_os = "macos") {
        FirewallRuleEditorPlatform::Macos
    } else if cfg!(target_os = "windows") {
        FirewallRuleEditorPlatform::Windows
    } else if cfg!(target_os = "linux") {
        FirewallRuleEditorPlatform::Linux
    } else {
        FirewallRuleEditorPlatform::Other
    }
}

fn firewall_rule_editor_availability_text(enabled: bool, reason: &str) -> String {
    if enabled {
        "enabled".into()
    } else {
        format!("disabled; reason={reason}")
    }
}

pub fn render_firewall_rule_editor_control_state(platform: FirewallRuleEditorPlatform) -> String {
    let state = firewall_rule_editor_control_state(platform);
    format!(
        "program_picker: {}\nprompt_action: {}\nuntil_app_exits_lifetime: {}\nsha256_pin: {}",
        firewall_rule_editor_availability_text(
            state.program_enabled,
            state.program_unavailable_reason
        ),
        firewall_rule_editor_availability_text(
            state.prompt_action_enabled,
            state.prompt_action_unavailable_reason
        ),
        firewall_rule_editor_availability_text(
            state.until_exit_enabled,
            state.until_exit_unavailable_reason
        ),
        firewall_rule_editor_availability_text(state.pin_enabled, state.pin_unavailable_reason),
    )
}

#[cfg(test)]
#[path = "../../../tests/unit/snm-app/firewall_editor.rs"]
mod tests;
