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
    #[cfg(target_os = "linux")]
    assert_eq!(
        current_firewall_rule_editor_platform(),
        FirewallRuleEditorPlatform::Linux
    );
    #[cfg(target_os = "macos")]
    assert_eq!(
        current_firewall_rule_editor_platform(),
        FirewallRuleEditorPlatform::Macos
    );
    #[cfg(target_os = "windows")]
    assert_eq!(
        current_firewall_rule_editor_platform(),
        FirewallRuleEditorPlatform::Windows
    );
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    assert_eq!(
        current_firewall_rule_editor_platform(),
        FirewallRuleEditorPlatform::Other
    );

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
