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
mod tests {
    use super::*;

    #[test]
    fn macos_firewall_rule_editor_state_disables_exact_owner_approved_controls() {
        let state = firewall_rule_editor_control_state(FirewallRuleEditorPlatform::Macos);
        assert!(!state.program_enabled);
        assert!(!state.prompt_action_enabled);
        assert!(!state.until_exit_enabled);
        assert!(!state.pin_enabled);
        assert_eq!(
            render_firewall_rule_editor_control_state(FirewallRuleEditorPlatform::Macos),
            "program_picker: disabled; reason=Not available on macOS: rules cannot match a single program.\nprompt_action: disabled; reason=Not available on macOS: the firewall cannot pause a connection to ask you.\nuntil_app_exits_lifetime: disabled; reason=Not available on macOS: the firewall cannot tell when a program closes.\nsha256_pin: disabled; reason=Not available on macOS: rules cannot check the contents of a program file."
        );
    }

    #[test]
    fn linux_and_windows_firewall_rule_editor_state_stays_enabled_without_reasons() {
        for platform in [
            FirewallRuleEditorPlatform::Linux,
            FirewallRuleEditorPlatform::Windows,
        ] {
            let state = firewall_rule_editor_control_state(platform);
            assert!(state.program_enabled);
            assert!(state.prompt_action_enabled);
            assert!(state.until_exit_enabled);
            assert!(state.pin_enabled);
            assert!(state.program_unavailable_reason.is_empty());
            assert!(state.prompt_action_unavailable_reason.is_empty());
            assert!(state.until_exit_unavailable_reason.is_empty());
            assert!(state.pin_unavailable_reason.is_empty());
            assert_eq!(
                render_firewall_rule_editor_control_state(platform),
                "program_picker: enabled\nprompt_action: enabled\nuntil_app_exits_lifetime: enabled\nsha256_pin: enabled"
            );
        }
    }
}
