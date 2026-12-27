use std::path::Path;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::path::PathBuf;

/// Stable keys for the new protection-service UI copy. The application does
/// not yet have a general translation run time, but keeping these strings in
/// one keyed table avoids adding another scattered hard-coded Settings copy
/// block and gives later localization stable identifiers.
pub mod text {
    pub const STATE_HINT_CHECKING_KEY: &str = "settings.protection_service.state_hint.checking";
    pub const STATE_HINT_INSTALLED_KEY: &str = "settings.protection_service.state_hint.installed";
    pub const STATE_HINT_NOT_INSTALLED_KEY: &str =
        "settings.protection_service.state_hint.not_installed";
    pub const ACTION_UNINSTALL_KEY: &str = "settings.protection_service.action.uninstall";
    pub const ACTION_UNINSTALLING_KEY: &str = "settings.protection_service.action.uninstalling";
    pub const DIALOG_TITLE_KEY: &str = "settings.protection_service.dialog.title";
    pub const DIALOG_SUMMARY_KEY: &str = "settings.protection_service.dialog.summary";
    pub const DIALOG_EFFECTS_KEY: &str = "settings.protection_service.dialog.effects";
    pub const DIALOG_RETENTION_KEY: &str = "settings.protection_service.dialog.retention";
    pub const DIALOG_CANCEL_KEY: &str = "settings.protection_service.dialog.cancel";
    pub const NOTICE_PENDING_KEY: &str = "settings.protection_service.notice.pending";
    pub const RESULT_UNINSTALLED_KEY: &str = "service.uninstall.result.uninstalled";
    pub const RESULT_UNINSTALLED_DETAIL_KEY: &str = "service.uninstall.result.uninstalled_detail";
    pub const RESULT_STILL_DETECTED_KEY: &str = "service.uninstall.result.still_detected";
    pub const RESULT_STILL_DETECTED_DETAIL_KEY: &str =
        "service.uninstall.result.still_detected_detail";
    pub const RESULT_REMOVED_WITH_WARNINGS_KEY: &str =
        "service.uninstall.result.removed_with_warnings";
    pub const RESULT_FAILED_KEY: &str = "service.uninstall.result.failed";
    pub const DAEMON_INSTALL_PATH_INSECURE_KEY: &str = "daemon.install_path_insecure";
    pub const DAEMON_ENFORCEMENT_ACTIVE_KEY: &str = "daemon.enforcement.active";
    pub const DAEMON_ENFORCEMENT_ANCHOR_MISSING_KEY: &str = "daemon.enforcement.anchor_missing";
    pub const DAEMON_ENFORCEMENT_ANCHOR_MISSING_GAVE_UP_KEY: &str =
        "daemon.enforcement.anchor_missing_gave_up";
    pub const DAEMON_ENFORCEMENT_PF_DISABLED_KEY: &str = "daemon.enforcement.pf_disabled";
    pub const DAEMON_ENFORCEMENT_ANCHOR_EMPTY_KEY: &str = "daemon.enforcement.anchor_empty";
    pub const DAEMON_ENFORCEMENT_UNKNOWN_KEY: &str = "daemon.enforcement.unknown";
    pub const FW_MACOS_PROGRAM_UNAVAILABLE_KEY: &str = "fw.macos.program_unavailable";
    pub const FW_MACOS_PROMPT_UNAVAILABLE_KEY: &str = "fw.macos.prompt_unavailable";
    pub const FW_MACOS_UNTIL_EXIT_UNAVAILABLE_KEY: &str = "fw.macos.until_exit_unavailable";
    pub const FW_MACOS_PIN_UNAVAILABLE_KEY: &str = "fw.macos.pin_unavailable";
    pub const ASSISTANT_MACOS_NO_PROGRAM_RULES_KEY: &str = "assistant.macos.no_program_rules";

    static SERVICE_UI_STRINGS: &[(&str, &str)] = &[
        (
            STATE_HINT_CHECKING_KEY,
            "Checking whether the protection service is installed; uninstall remains disabled until the local service state is known.",
        ),
        (
            STATE_HINT_INSTALLED_KEY,
            "Uninstall stops protection. The application, local database, settings and history stay.",
        ),
        (
            STATE_HINT_NOT_INSTALLED_KEY,
            "The protection service is not installed; uninstall is disabled. Install the service first if protection is required.",
        ),
        (ACTION_UNINSTALL_KEY, "Uninstall service"),
        (ACTION_UNINSTALLING_KEY, "Uninstalling…"),
        (DIALOG_TITLE_KEY, "Uninstall the protection service?"),
        (
            DIALOG_SUMMARY_KEY,
            "Firewall enforcement, DNS adblock, encrypted DNS and TLS inspection are applied by the privileged spacenetmond service. Uninstalling stops and removes that operating-system service.",
        ),
        (
            DIALOG_EFFECTS_KEY,
            "Uninstalling will:\n• stop and remove the operating-system service\n• remove service-owned DNS, firewall and TLS state\n• remove the copied spacenetmond binary",
        ),
        (
            DIALOG_RETENTION_KEY,
            "Uninstalling does not remove the Space Net Monitor application, its local database, settings or history. Protection features stop working until the service is installed again.",
        ),
        (DIALOG_CANCEL_KEY, "Cancel"),
        (
            NOTICE_PENDING_KEY,
            "Uninstalling the privileged protection service; approve the system prompt…",
        ),
        (RESULT_UNINSTALLED_KEY, "Protection service uninstalled"),
        (
            RESULT_UNINSTALLED_DETAIL_KEY,
            "Protection service uninstalled: {detail}",
        ),
        (
            RESULT_STILL_DETECTED_KEY,
            "Uninstall command finished, but an operating-system service installation is still detected",
        ),
        (
            RESULT_STILL_DETECTED_DETAIL_KEY,
            "Uninstall command finished, but an operating-system service installation is still detected: {detail}",
        ),
        (
            RESULT_REMOVED_WITH_WARNINGS_KEY,
            "The operating-system service is no longer detected, but the uninstall command reported problems: {detail}",
        ),
        (
            RESULT_FAILED_KEY,
            "Could not uninstall protection service: {detail}",
        ),
        (
            DAEMON_INSTALL_PATH_INSECURE_KEY,
            "The firewall service is installed in a folder that other users can change.",
        ),
        (DAEMON_ENFORCEMENT_ACTIVE_KEY, "Firewall rules are active."),
        (
            DAEMON_ENFORCEMENT_ANCHOR_MISSING_KEY,
            "The firewall rules are not active. macOS removed the link to them, and the app is restoring it.",
        ),
        (
            DAEMON_ENFORCEMENT_ANCHOR_MISSING_GAVE_UP_KEY,
            "The firewall rules are not active. The app could not restore the link to them.",
        ),
        (
            DAEMON_ENFORCEMENT_PF_DISABLED_KEY,
            "The firewall rules are not active. The macOS packet filter is switched off.",
        ),
        (
            DAEMON_ENFORCEMENT_ANCHOR_EMPTY_KEY,
            "The firewall rules are not active. The rule set loaded into macOS is empty.",
        ),
        (
            DAEMON_ENFORCEMENT_UNKNOWN_KEY,
            "The app could not check whether the firewall rules are active.",
        ),
        (
            FW_MACOS_PROGRAM_UNAVAILABLE_KEY,
            "Not available on macOS: rules cannot match a single program.",
        ),
        (
            FW_MACOS_PROMPT_UNAVAILABLE_KEY,
            "Not available on macOS: the firewall cannot pause a connection to ask you.",
        ),
        (
            FW_MACOS_UNTIL_EXIT_UNAVAILABLE_KEY,
            "Not available on macOS: the firewall cannot tell when a program closes.",
        ),
        (
            FW_MACOS_PIN_UNAVAILABLE_KEY,
            "Not available on macOS: rules cannot check the contents of a program file.",
        ),
        (
            ASSISTANT_MACOS_NO_PROGRAM_RULES_KEY,
            "On this computer, rules cannot target a single program, so blocking applies to the destination instead.",
        ),
    ];

    pub fn ui_text(key: &str) -> &'static str {
        SERVICE_UI_STRINGS
            .iter()
            .find_map(|(candidate, value)| (*candidate == key).then_some(*value))
            .unwrap_or("Missing protection-service text")
    }

    /// Map daemon-reported pf evidence to the exact owner-approved keyed
    /// enforcement sentence. The retry-exhaustion flag only changes the
    /// missing-anchor sentence; it is meaningless for the other states.
    pub fn enforcement_text(enforcement: snm_core::PfEnforcementStatus) -> &'static str {
        match enforcement.state {
            snm_core::PfEnforcementState::Enforcing => ui_text(DAEMON_ENFORCEMENT_ACTIVE_KEY),
            snm_core::PfEnforcementState::NotEnforcing(
                snm_core::PfNotEnforcingReason::AnchorReferenceMissing,
            ) => {
                if enforcement.repair_exhausted {
                    ui_text(DAEMON_ENFORCEMENT_ANCHOR_MISSING_GAVE_UP_KEY)
                } else {
                    ui_text(DAEMON_ENFORCEMENT_ANCHOR_MISSING_KEY)
                }
            }
            snm_core::PfEnforcementState::NotEnforcing(
                snm_core::PfNotEnforcingReason::PfDisabled,
            ) => ui_text(DAEMON_ENFORCEMENT_PF_DISABLED_KEY),
            snm_core::PfEnforcementState::NotEnforcing(
                snm_core::PfNotEnforcingReason::AnchorEmpty,
            ) => ui_text(DAEMON_ENFORCEMENT_ANCHOR_EMPTY_KEY),
            snm_core::PfEnforcementState::Unknown => ui_text(DAEMON_ENFORCEMENT_UNKNOWN_KEY),
        }
    }

    fn render(key: &str, detail: &str) -> String {
        ui_text(key).replace("{detail}", detail.trim())
    }

    pub fn uninstall_success(installed_after: bool, output: &str) -> String {
        if output.trim().is_empty() {
            ui_text(if installed_after {
                RESULT_STILL_DETECTED_KEY
            } else {
                RESULT_UNINSTALLED_KEY
            })
            .into()
        } else {
            render(
                if installed_after {
                    RESULT_STILL_DETECTED_DETAIL_KEY
                } else {
                    RESULT_UNINSTALLED_DETAIL_KEY
                },
                output,
            )
        }
    }

    pub fn uninstall_failure(installed_after: bool, error: &str) -> String {
        render(
            if installed_after {
                RESULT_FAILED_KEY
            } else {
                RESULT_REMOVED_WITH_WARNINGS_KEY
            },
            error,
        )
    }

    #[cfg(test)]
    pub(crate) fn keys() -> impl Iterator<Item = &'static str> {
        SERVICE_UI_STRINGS.iter().map(|(key, _)| *key)
    }
}

/// Operating-system service mutations supported by the privileged daemon CLI.
/// The UI intentionally invokes the existing CLI rather than adding a daemon
/// IPC mutation that unprivileged clients could request directly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaemonServiceOperation {
    Install,
    Uninstall,
}

impl DaemonServiceOperation {
    pub fn cli_arg(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Uninstall => "uninstall",
        }
    }

    fn noun(self) -> &'static str {
        match self {
            Self::Install => "installation",
            Self::Uninstall => "uninstallation",
        }
    }

    #[cfg(windows)]
    fn finished_message(self) -> &'static str {
        match self {
            Self::Install => "service installation finished",
            Self::Uninstall => "service uninstallation finished",
        }
    }
}

fn service_command_failure(operation: DaemonServiceOperation, detail: &str) -> String {
    let detail = detail.trim();
    if detail.is_empty() {
        format!(
            "service {} was not completed; the elevated command returned no detail",
            operation.noun()
        )
    } else {
        format!("service {} was not completed: {detail}", operation.noun())
    }
}

/// Build the user-facing uninstall result only after re-probing the service
/// registration. The daemon CLI deliberately returns recovery warnings as an
/// error string even when the service marker itself was removed, so exit
/// status alone is not a truthful installed/uninstalled state.
pub fn uninstall_result_message(result: &Result<String, String>, installed_after: bool) -> String {
    match (result, installed_after) {
        (Ok(output), installed) => text::uninstall_success(installed, output),
        (Err(error), installed) => text::uninstall_failure(installed, error),
    }
}

/// Probe the operating-system service installation marker only when needed by
/// the existing adblock status worker: at startup and after a daemon
/// availability transition. This adds no independent polling cadence.
pub fn should_probe_service_install_state(
    published_state: Option<bool>,
    last_daemon_available: Option<bool>,
    daemon_available: bool,
) -> bool {
    published_state.is_none() || last_daemon_available.is_some_and(|last| last != daemon_available)
}

#[cfg(target_os = "linux")]
pub fn daemon_service_install_marker_path() -> PathBuf {
    // The explicitly named test override lets the isolated Xvfb harness prove
    // visibility/reprobe behavior without exposing or mutating a host service.
    std::env::var_os("SPACENETMON_TEST_LINUX_SERVICE_UNIT_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/systemd/system/spacenetmond.service"))
}

#[cfg(target_os = "macos")]
pub fn daemon_service_install_marker_path() -> PathBuf {
    // The explicitly named test override keeps manual/macOS test fixtures from
    // touching the real launchd plist path.
    std::env::var_os("SPACENETMON_TEST_MACOS_SERVICE_PLIST_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/Library/LaunchDaemons/com.spacenetmon.daemon.plist"))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn daemon_service_installed() -> bool {
    // The service registration marker is enough even when the copied binary is
    // missing: that partial installation still needs the uninstall recovery path.
    daemon_service_install_marker_path().is_file()
}

#[cfg(windows)]
pub fn daemon_service_installed() -> bool {
    std::process::Command::new("sc.exe")
        .args(["query", "SpaceNetMonDaemon"])
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn daemon_service_installed() -> bool {
    false
}

#[cfg(target_os = "linux")]
pub fn run_elevated_daemon_service_operation(
    daemon: &Path,
    operation: DaemonServiceOperation,
) -> Result<String, String> {
    let output = std::process::Command::new("pkexec")
        .arg(daemon)
        .arg(operation.cli_arg())
        .output()
        .map_err(|e| format!("cannot start the system authorization prompt (pkexec): {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let detail = if detail.is_empty() {
            format!(
                "elevated service command exited with status {}",
                output.status
            )
        } else {
            detail
        };
        Err(service_command_failure(operation, &detail))
    }
}

#[cfg(any(target_os = "macos", test))]
fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[cfg(any(target_os = "macos", test))]
fn applescript_escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(target_os = "macos")]
pub fn run_elevated_daemon_service_operation(
    daemon: &Path,
    operation: DaemonServiceOperation,
) -> Result<String, String> {
    let command = format!(
        "{} {}",
        shell_single_quote(&daemon.to_string_lossy()),
        operation.cli_arg()
    );
    let script = format!(
        "do shell script \"{}\" with administrator privileges",
        applescript_escape(&command)
    );
    let output = std::process::Command::new("osascript")
        .arg("-e")
        .arg(script)
        .output()
        .map_err(|e| format!("cannot start the macOS administrator prompt: {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let detail = if detail.is_empty() {
            format!(
                "elevated service command exited with status {}",
                output.status
            )
        } else {
            detail
        };
        Err(service_command_failure(operation, &detail))
    }
}

#[cfg(any(windows, test))]
fn powershell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

#[cfg(any(windows, test))]
fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = u32::from(chunk[0]);
        let second = chunk.get(1).copied().map_or(0, u32::from);
        let third = chunk.get(2).copied().map_or(0, u32::from);
        let value = (first << 16) | (second << 8) | third;
        encoded.push(ALPHABET[((value >> 18) & 0x3f) as usize] as char);
        encoded.push(ALPHABET[((value >> 12) & 0x3f) as usize] as char);
        encoded.push(if chunk.len() > 1 {
            ALPHABET[((value >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        encoded.push(if chunk.len() > 2 {
            ALPHABET[(value & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    encoded
}

#[cfg(any(windows, test))]
fn powershell_encoded_command(command: &str) -> String {
    let utf16le = command
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    base64_encode(&utf16le)
}

#[cfg(any(windows, test))]
fn windows_elevated_inner_command(
    daemon: &Path,
    output_path: &Path,
    operation: DaemonServiceOperation,
) -> String {
    format!(
        "& {} {} *> {}\r\nif ($null -eq $LASTEXITCODE) {{ exit 1 }}\r\nexit $LASTEXITCODE\r\n",
        powershell_single_quote(&daemon.to_string_lossy()),
        operation.cli_arg(),
        powershell_single_quote(&output_path.to_string_lossy())
    )
}

#[cfg(any(windows, test))]
fn windows_elevated_launch_script(encoded_command: &str) -> String {
    format!(
        "try {{ $process = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile -NonInteractive -EncodedCommand {encoded_command}' -Verb RunAs -Wait -PassThru -ErrorAction Stop; if ($null -eq $process) {{ Write-Error 'elevated PowerShell process was not started'; exit 1 }}; exit $process.ExitCode }} catch {{ Write-Error $_; exit 1 }}"
    )
}

#[cfg(any(windows, test))]
fn read_windows_capture(path: &Path) -> String {
    // Service output is diagnostic text. Keep the memory cost bounded even if
    // an unusual service error produces very large output; the temporary file
    // itself is removed immediately after this read.
    const MAX_CAPTURE_BYTES: u64 = 64 * 1024;
    let Ok(file) = std::fs::File::open(path) else {
        return String::new();
    };
    let mut bytes = Vec::new();
    use std::io::Read as _;
    if file
        .take(MAX_CAPTURE_BYTES)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return String::new();
    }
    decode_windows_capture(&bytes)
}

#[cfg(any(windows, test))]
fn decode_windows_capture(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xff && bytes[1] == 0xfe {
        let units = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect::<Vec<_>>();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

#[cfg(windows)]
pub fn run_elevated_daemon_service_operation(
    daemon: &Path,
    operation: DaemonServiceOperation,
) -> Result<String, String> {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let output_path = std::env::temp_dir().join(format!(
        "spacenetmon-{}-{}-{nonce}.log",
        operation.cli_arg(),
        std::process::id()
    ));
    let inner_command = windows_elevated_inner_command(daemon, &output_path, operation);
    let launch_script = windows_elevated_launch_script(&powershell_encoded_command(&inner_command));
    let output = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &launch_script])
        .output();
    let captured = read_windows_capture(&output_path);
    let _ = std::fs::remove_file(&output_path);
    let output = output.map_err(|e| format!("cannot start the Windows UAC prompt: {e}"))?;
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if output.status.success() {
        let captured = captured.trim();
        if captured.is_empty() {
            Ok(operation.finished_message().into())
        } else {
            Ok(captured.to_string())
        }
    } else {
        let mut detail = captured.trim().to_string();
        if !stderr.is_empty() {
            if !detail.is_empty() {
                detail.push_str("; ");
            }
            detail.push_str(&stderr);
        }
        if detail.is_empty() {
            detail = format!(
                "elevated service command exited with status {}",
                output.status
            );
        }
        Err(service_command_failure(operation, &detail))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn run_elevated_daemon_service_operation(
    _daemon: &Path,
    operation: DaemonServiceOperation,
) -> Result<String, String> {
    Err(format!(
        "service {} is not supported on this platform",
        operation.noun()
    ))
}

#[cfg(test)]
mod tests {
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
            retention
                .contains("Protection features stop working until the service is installed again")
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
        let ui_source = include_str!("ui.rs");
        let main_source = include_str!("main.rs");
        let feed_config_source = include_str!("feed_config.rs");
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
        let path =
            std::env::temp_dir().join(format!("snm-fw08-capture-test-{}", std::process::id()));
        std::fs::write(&path, vec![b'x'; 80 * 1024]).unwrap();
        let captured = read_windows_capture(&path);
        let _ = std::fs::remove_file(&path);
        assert_eq!(captured.len(), 64 * 1024);
    }
}
