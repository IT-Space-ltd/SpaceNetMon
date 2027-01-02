use super::{
    FIREWALL_MODE_MENU_ID, INPUT_POLICY_MENU_ID, NATIVE_TRAY_MENU_ELEMENTS, NativeTrayMenuElement,
    OPEN_ADBLOCK_MENU_ID, OPEN_FIREWALL_MENU_ID, OPEN_MAIN_MENU_ID, OPEN_QUICK_MENU_ID,
    PAUSE_ADBLOCK_MENU_ID, PROTECTION_MENU_ID, QUIT_MENU_ID, QUIT_STOP_MENU_ID,
    REVIEW_PENDING_MENU_ID, TOGGLE_ADBLOCK_MENU_ID, TOGGLE_ENCRYPTED_DNS_MENU_ID,
    TOGGLE_FIREWALL_MENU_ID, TrayCommand, TrayFirewallCapabilities, TrayProtectionState,
    UPDATE_LISTS_MENU_ID, add_attention_overlay, add_protection_overlay, add_tls_overlay,
    native_tray_menu_command, next_firewall_mode_for_capabilities,
    next_input_policy_for_capabilities, scorecard_review_label, set_tray_scorecard_review_state,
    tray_scorecard_review_state,
};

#[test]
fn native_menu_structure_contains_full_parity_set() {
    let items: Vec<(&str, &str, bool)> = NATIVE_TRAY_MENU_ELEMENTS
        .iter()
        .filter_map(|element| match element {
            NativeTrayMenuElement::Item { id, label, enabled } => Some((*id, *label, *enabled)),
            NativeTrayMenuElement::Separator => None,
        })
        .collect();
    assert_eq!(
        items,
        vec![
            (PROTECTION_MENU_ID, "Space Net Monitor", false),
            (OPEN_QUICK_MENU_ID, "Open quick activity", true),
            (OPEN_MAIN_MENU_ID, "Open Space Net Monitor", true),
            (TOGGLE_ADBLOCK_MENU_ID, "Adblock on/off", true),
            (PAUSE_ADBLOCK_MENU_ID, "Pause/resume Adblock", true),
            (UPDATE_LISTS_MENU_ID, "Update lists now", true),
            (TOGGLE_FIREWALL_MENU_ID, "Firewall on/off", true),
            (FIREWALL_MODE_MENU_ID, "Firewall mode", true),
            (INPUT_POLICY_MENU_ID, "Inbound policy", true),
            (REVIEW_PENDING_MENU_ID, "Pending connections", true),
            (TOGGLE_ENCRYPTED_DNS_MENU_ID, "Encrypted DNS on/off", true),
            (OPEN_ADBLOCK_MENU_ID, "Open Adblock tab", true),
            (OPEN_FIREWALL_MENU_ID, "Open Firewall tab", true),
            (QUIT_MENU_ID, "Quit (protection keeps running)", true),
            (QUIT_STOP_MENU_ID, "Quit and stop protection", true),
        ]
    );
    assert_eq!(
        NATIVE_TRAY_MENU_ELEMENTS
            .iter()
            .filter(|element| matches!(element, NativeTrayMenuElement::Separator))
            .count(),
        4
    );
}

#[test]
fn native_menu_ids_map_to_shared_tray_commands() {
    let expected = [
        (
            OPEN_QUICK_MENU_ID,
            TrayCommand::TogglePanel {
                activation_token: None,
                position: None,
            },
        ),
        (OPEN_MAIN_MENU_ID, TrayCommand::OpenMain),
        (TOGGLE_ADBLOCK_MENU_ID, TrayCommand::ToggleAdblock),
        (PAUSE_ADBLOCK_MENU_ID, TrayCommand::PauseAdblock),
        (UPDATE_LISTS_MENU_ID, TrayCommand::UpdateLists),
        (TOGGLE_FIREWALL_MENU_ID, TrayCommand::ToggleFirewall),
        (FIREWALL_MODE_MENU_ID, TrayCommand::CycleFirewallMode),
        (INPUT_POLICY_MENU_ID, TrayCommand::CycleInputPolicy),
        (REVIEW_PENDING_MENU_ID, TrayCommand::ReviewPending),
        (
            TOGGLE_ENCRYPTED_DNS_MENU_ID,
            TrayCommand::ToggleEncryptedDns,
        ),
        (OPEN_ADBLOCK_MENU_ID, TrayCommand::OpenAdblockTab),
        (OPEN_FIREWALL_MENU_ID, TrayCommand::OpenFirewallTab),
        (QUIT_MENU_ID, TrayCommand::Quit),
        (QUIT_STOP_MENU_ID, TrayCommand::QuitStopProtection),
    ];
    for (id, command) in expected {
        assert_eq!(native_tray_menu_command(id), Some(command), "id {id}");
    }
    assert!(native_tray_menu_command(PROTECTION_MENU_ID).is_none());
    assert!(native_tray_menu_command("unknown").is_none());
}

#[test]
fn scorecard_review_state_is_bounded_to_visibility_and_count() {
    let _ = set_tray_scorecard_review_state(false, 0);
    assert_eq!(tray_scorecard_review_state(), (false, 0));
    assert!(!set_tray_scorecard_review_state(false, 0));
    assert!(set_tray_scorecard_review_state(true, 3));
    assert_eq!(tray_scorecard_review_state(), (true, 3));
    assert!(!set_tray_scorecard_review_state(true, 3));
    assert!(set_tray_scorecard_review_state(true, 4));
    assert_eq!(scorecard_review_label(4), "Review: 4");
    assert!(set_tray_scorecard_review_state(false, 0));
    assert_eq!(tray_scorecard_review_state(), (false, 0));
}

#[test]
fn native_windows_macos_menu_specification_has_no_scorecard_entries() {
    assert!(
        !NATIVE_TRAY_MENU_ELEMENTS
            .iter()
            .any(|element| match element {
                NativeTrayMenuElement::Item { label, .. } => {
                    label.contains("Scorecard") || label.starts_with("Review:")
                }
                NativeTrayMenuElement::Separator => false,
            })
    );
}

#[test]
fn tray_firewall_mode_cycle_matches_backend_capabilities() {
    let linux = TrayFirewallCapabilities {
        ask_mode: true,
        input_reject: true,
    };
    assert_eq!(
        next_firewall_mode_for_capabilities("ask", linux),
        "silent_allow"
    );
    assert_eq!(
        next_firewall_mode_for_capabilities("silent_allow", linux),
        "silent_deny"
    );
    assert_eq!(
        next_firewall_mode_for_capabilities("silent_deny", linux),
        "ask"
    );
    for capabilities in [
        TrayFirewallCapabilities {
            ask_mode: false,
            input_reject: false,
        },
        TrayFirewallCapabilities {
            ask_mode: false,
            input_reject: true,
        },
    ] {
        assert_eq!(
            next_firewall_mode_for_capabilities("silent_allow", capabilities),
            "silent_deny"
        );
        assert_eq!(
            next_firewall_mode_for_capabilities("silent_deny", capabilities),
            "silent_allow"
        );
        assert_eq!(
            next_firewall_mode_for_capabilities("ask", capabilities),
            "silent_allow"
        );
    }
}

#[test]
fn tray_input_policy_cycle_matches_backend_capabilities() {
    let reject_capable = TrayFirewallCapabilities {
        ask_mode: true,
        input_reject: true,
    };
    assert_eq!(
        next_input_policy_for_capabilities("allow_all", reject_capable),
        "drop"
    );
    assert_eq!(
        next_input_policy_for_capabilities("drop", reject_capable),
        "reject"
    );
    assert_eq!(
        next_input_policy_for_capabilities("reject", reject_capable),
        "allow_all"
    );

    let reject_incapable = TrayFirewallCapabilities {
        ask_mode: false,
        input_reject: false,
    };
    assert_eq!(
        next_input_policy_for_capabilities("allow_all", reject_incapable),
        "drop"
    );
    assert_eq!(
        next_input_policy_for_capabilities("drop", reject_incapable),
        "allow_all"
    );
    assert_eq!(
        next_input_policy_for_capabilities("reject", reject_incapable),
        "allow_all"
    );
}

#[test]
fn attention_overlay_marks_top_right() {
    let rgba = add_attention_overlay(vec![0; 32 * 32 * 4], 32, 32);
    let center = ((8 * 32 + 24) * 4) as usize;
    assert_eq!(&rgba[center..center + 4], &[224, 72, 82, 255]);
    assert_eq!(rgba.len(), 32 * 32 * 4);
}

#[test]
fn tls_overlay_marks_top_left() {
    let rgba = add_tls_overlay(vec![0; 32 * 32 * 4], 32, 32);
    // Ring pixel of the magnifier.
    let ring = ((9 * 32 + 5) * 4) as usize;
    assert_eq!(&rgba[ring..ring + 4], &[45, 224, 190, 255]);
    // Pixels far outside the glyph stay untouched.
    let far = ((28 * 32 + 28) * 4) as usize;
    assert_eq!(&rgba[far..far + 4], &[0, 0, 0, 0]);
    // Small or malformed buffers pass through unchanged.
    assert_eq!(add_tls_overlay(vec![7; 8], 2, 2), vec![7; 8]);
}

#[test]
fn protection_overlay_marks_bottom_left_with_distinct_shape() {
    let off = add_protection_overlay(vec![0; 32 * 32 * 4], 32, 32, TrayProtectionState::Off);
    let paused = add_protection_overlay(vec![0; 32 * 32 * 4], 32, 32, TrayProtectionState::Paused);
    let error = add_protection_overlay(vec![0; 32 * 32 * 4], 32, 32, TrayProtectionState::Error);
    assert_ne!(off, paused);
    assert_ne!(paused, error);
    assert!(off.iter().any(|value| *value != 0));
}
