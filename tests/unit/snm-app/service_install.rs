use super::*;

#[test]
fn keyed_service_strings_are_unique_nonempty_and_cover_uninstall_copy() {
    let keys = text::keys().collect::<Vec<_>>();
    assert_eq!(keys.len(), 29);
    assert_eq!(
        keys.iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        keys.len(),
        "service UI string keys must be unique"
    );
    for key in keys {
        let value = text::ui_text(key);
        assert!(!value.trim().is_empty(), "{key} must not be empty");
        assert_ne!(value, "Missing protection-service text");
    }
    let effects = text::ui_text(text::DIALOG_EFFECTS_KEY);
    assert!(effects.contains("stop and remove the operating-system service"));
    assert!(effects.contains("remove service-owned DNS, firewall and TLS state"));
    assert!(effects.contains("remove the copied spacenetmond binary"));
    let retention = text::ui_text(text::DIALOG_RETENTION_KEY);
    assert!(retention.contains("does not remove the Space Net Monitor application"));
    assert!(retention.contains("local database, settings or history"));
    assert!(
        retention.contains("Protection features stop working until the service is installed again")
    );
    assert_eq!(
        text::ui_text(text::DAEMON_INSTALL_PATH_INSECURE_KEY),
        "The firewall service is installed in a folder that other users can change."
    );
    assert_eq!(
        text::ui_text(text::DAEMON_ENFORCEMENT_ACTIVE_KEY),
        "Firewall rules are active."
    );
    assert_eq!(
        text::ui_text(text::DAEMON_ENFORCEMENT_ANCHOR_MISSING_KEY),
        "The firewall rules are not active. macOS removed the link to them, and the app is restoring it."
    );
    assert_eq!(
        text::ui_text(text::DAEMON_ENFORCEMENT_ANCHOR_MISSING_GAVE_UP_KEY),
        "The firewall rules are not active. The app could not restore the link to them."
    );
    assert_eq!(
        text::ui_text(text::DAEMON_ENFORCEMENT_PF_DISABLED_KEY),
        "The firewall rules are not active. The macOS packet filter is switched off."
    );
    assert_eq!(
        text::ui_text(text::DAEMON_ENFORCEMENT_ANCHOR_EMPTY_KEY),
        "The firewall rules are not active. The rule set loaded into macOS is empty."
    );
    assert_eq!(
        text::ui_text(text::DAEMON_ENFORCEMENT_UNKNOWN_KEY),
        "The app could not check whether the firewall rules are active."
    );
    assert_eq!(
        text::ui_text(text::FW_MACOS_PROGRAM_UNAVAILABLE_KEY),
        "Not available on macOS: rules cannot match a single program."
    );
    assert_eq!(
        text::ui_text(text::FW_MACOS_PROMPT_UNAVAILABLE_KEY),
        "Not available on macOS: the firewall cannot pause a connection to ask you."
    );
    assert_eq!(
        text::ui_text(text::FW_MACOS_UNTIL_EXIT_UNAVAILABLE_KEY),
        "Not available on macOS: the firewall cannot tell when a program closes."
    );
    assert_eq!(
        text::ui_text(text::FW_MACOS_PIN_UNAVAILABLE_KEY),
        "Not available on macOS: rules cannot check the contents of a program file."
    );
    assert_eq!(
        text::ui_text(text::ASSISTANT_MACOS_NO_PROGRAM_RULES_KEY),
        "On this computer, rules cannot target a single program, so blocking applies to the destination instead."
    );
}

#[test]
fn enforcement_text_maps_every_state_to_exact_owner_approved_strings() {
    use snm_core::{PfEnforcementState, PfEnforcementStatus, PfNotEnforcingReason};

    let cases = [
        (
            PfEnforcementState::Enforcing,
            false,
            "Firewall rules are active.",
        ),
        (
            PfEnforcementState::NotEnforcing(PfNotEnforcingReason::AnchorReferenceMissing),
            false,
            "The firewall rules are not active. macOS removed the link to them, and the app is restoring it.",
        ),
        (
            PfEnforcementState::NotEnforcing(PfNotEnforcingReason::AnchorReferenceMissing),
            true,
            "The firewall rules are not active. The app could not restore the link to them.",
        ),
        (
            PfEnforcementState::NotEnforcing(PfNotEnforcingReason::PfDisabled),
            false,
            "The firewall rules are not active. The macOS packet filter is switched off.",
        ),
        (
            PfEnforcementState::NotEnforcing(PfNotEnforcingReason::AnchorEmpty),
            false,
            "The firewall rules are not active. The rule set loaded into macOS is empty.",
        ),
        (
            PfEnforcementState::Unknown,
            false,
            "The app could not check whether the firewall rules are active.",
        ),
    ];
    for (state, repair_exhausted, expected) in cases {
        assert_eq!(
            text::enforcement_text(PfEnforcementStatus {
                state,
                repair_exhausted,
            }),
            expected
        );
    }
}

#[test]
fn uninstall_result_message_reprobes_state_instead_of_trusting_exit_status() {
    assert_eq!(
        uninstall_result_message(&Ok(String::new()), false),
        "Protection service uninstalled"
    );
    assert_eq!(
        uninstall_result_message(&Ok("removed spacenetmond".into()), false),
        "Protection service uninstalled: removed spacenetmond"
    );
    assert!(
        uninstall_result_message(&Ok(String::new()), true)
            .contains("service installation is still detected")
    );
    let recovered = uninstall_result_message(
        &Err("DNS recovery failed during uninstall: denied".into()),
        false,
    );
    assert!(recovered.contains("no longer detected"));
    assert!(recovered.contains("DNS recovery failed during uninstall: denied"));
    assert!(!recovered.contains("Could not uninstall protection service"));
    assert_eq!(
        uninstall_result_message(&Err("cancelled".into()), true),
        "Could not uninstall protection service: cancelled"
    );
}

#[test]
fn settings_ui_and_callback_source_wire_uninstall_without_daemon_ipc_changes() {
    let ui_source = include_str!("../../../crates/snm-app/src/ui.rs");
    let main_source = include_str!("../../../crates/snm-app/src/main.rs");
    let feed_config_source = include_str!("../../../crates/snm-app/src/feed_config.rs");
    for required in [
        "daemon_service_install_state_known",
        "daemon_service_installed",
        "adblock_uninstall_open",
        "adblock_uninstalling",
        "protection_service_text.dialog_effects",
        "protection_service_text.dialog_retention",
        "protection_service_state_hint_text",
        "root.adblock_uninstall_confirmed()",
        "destructive: true",
    ] {
        assert!(ui_source.contains(required), "ui.rs missing {required}");
    }
    assert!(ui_source.contains(
        "enabled: root.daemon_service_install_state_known && root.daemon_service_installed"
    ));
    assert_eq!(
        ui_source
            .matches("if root.adblock_install_open || root.adblock_uninstall_open: Rectangle")
            .count(),
        1
    );
    assert!(!ui_source.contains("if root.adblock_uninstall_open: Rectangle"));
    for required in [
        "app.on_adblock_uninstall_confirmed",
        "uninstall_daemon_service()",
        "daemon_service_installed()",
        "uninstall_result_message(&result, installed)",
        "AdblockUiMessage::ServiceInstallState(installed)",
        "set_adblock_uninstalling(false)",
    ] {
        assert!(main_source.contains(required), "main.rs missing {required}");
    }
    assert!(feed_config_source.contains("pub(crate) fn run_daemon_uninstaller"));
    assert!(feed_config_source.contains("DaemonServiceOperation::Uninstall"));
    assert!(!main_source.contains("IpcCommand::Uninstall"));
}

#[test]
fn service_operation_cli_arguments_are_exact_and_distinct() {
    assert_eq!(DaemonServiceOperation::Install.cli_arg(), "install");
    assert_eq!(DaemonServiceOperation::Uninstall.cli_arg(), "uninstall");
    assert_ne!(
        DaemonServiceOperation::Install.cli_arg(),
        DaemonServiceOperation::Uninstall.cli_arg()
    );
    assert_eq!(
        service_command_failure(DaemonServiceOperation::Install, ""),
        "service installation was not completed; the elevated command returned no detail"
    );
    assert_eq!(
        service_command_failure(DaemonServiceOperation::Uninstall, "  denied  "),
        "service uninstallation was not completed: denied"
    );
}

#[test]
fn service_install_probe_is_startup_and_transition_only() {
    assert!(should_probe_service_install_state(None, None, false));
    assert!(!should_probe_service_install_state(
        Some(false),
        Some(false),
        false
    ));
    assert!(should_probe_service_install_state(
        Some(false),
        Some(false),
        true
    ));
    assert!(should_probe_service_install_state(
        Some(true),
        Some(true),
        false
    ));
    assert!(!should_probe_service_install_state(
        Some(true),
        Some(true),
        true
    ));
}

#[test]
fn macos_shell_and_applescript_quoting_escape_control_characters() {
    assert_eq!(shell_single_quote("/tmp/a'b"), "'/tmp/a'\\''b'");
    assert_eq!(applescript_escape("a\\b\"c"), "a\\\\b\\\"c");
}

#[test]
fn base64_encoding_matches_standard_vectors() {
    assert_eq!(base64_encode(b""), "");
    assert_eq!(base64_encode(b"f"), "Zg==");
    assert_eq!(base64_encode(b"fo"), "Zm8=");
    assert_eq!(base64_encode(b"foo"), "Zm9v");
    assert_eq!(powershell_encoded_command("A"), "QQA=");
}

#[test]
fn windows_elevated_command_uses_requested_operation_and_capture_path() {
    let command = windows_elevated_inner_command(
        Path::new(r"C:\Program Files\SpaceNetMon\spacenetmond.exe"),
        Path::new(r"C:\Users\me\AppData\Local\Temp\uninstall log.txt"),
        DaemonServiceOperation::Uninstall,
    );
    assert!(command.contains("spacenetmond.exe' uninstall"));
    assert!(!command.contains(" install "));
    assert!(command.contains("*> 'C:\\Users\\me\\AppData\\Local\\Temp\\uninstall log.txt'"));
    assert!(command.contains("if ($null -eq $LASTEXITCODE) { exit 1 }"));
    assert!(command.ends_with("exit $LASTEXITCODE\r\n"));
    let encoded = powershell_encoded_command(&command);
    let launch = windows_elevated_launch_script(&encoded);
    assert!(launch.contains("Start-Process"));
    assert!(launch.contains("-Verb RunAs"));
    assert!(launch.contains("-EncodedCommand"));
    assert!(launch.contains(&encoded));
    assert!(launch.contains("if ($null -eq $process)"));
}

#[test]
fn windows_capture_decoder_accepts_utf16le_and_utf8() {
    let utf16 = [0xff, 0xfe, b'o', 0, b'k', 0];
    assert_eq!(decode_windows_capture(&utf16), "ok");
    assert_eq!(decode_windows_capture(b"ok"), "ok");
}

#[test]
fn windows_capture_reader_is_memory_bounded() {
    let path = std::env::temp_dir().join(format!("snm-fw08-capture-test-{}", std::process::id()));
    std::fs::write(&path, vec![b'x'; 80 * 1024]).unwrap();
    let captured = read_windows_capture(&path);
    let _ = std::fs::remove_file(&path);
    assert_eq!(captured.len(), 64 * 1024);
}
