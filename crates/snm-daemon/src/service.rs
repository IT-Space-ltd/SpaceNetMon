#[cfg(windows)]
use crate::state::{current_user_sid, write_config};
#[cfg(unix)]
use crate::state::{installer_user_ids, write_config};
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(target_os = "linux")]
const SERVICE_NAME: &str = "spacenetmond.service";
#[cfg(target_os = "linux")]
const INSTALL_BIN: &str = "/usr/local/sbin/spacenetmond";
#[cfg(target_os = "linux")]
const UNIT_PATH: &str = "/etc/systemd/system/spacenetmond.service";
#[cfg(target_os = "linux")]
const LINUX_UNIT: &str = r#"[Unit]
Description=Space Net Monitor privileged daemon
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/sbin/spacenetmond run
Restart=on-failure
RestartSec=2
ExecStopPost=/usr/local/sbin/spacenetmond disable-all
StateDirectory=spacenetmon
StateDirectoryMode=0700
NoNewPrivileges=false
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
"#;

#[cfg(target_os = "macos")]
const INSTALL_BIN: &str = "/usr/local/libexec/spacenetmond";
#[cfg(target_os = "macos")]
const PLIST_PATH: &str = "/Library/LaunchDaemons/com.spacenetmon.daemon.plist";
#[cfg(target_os = "macos")]
const MACOS_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.spacenetmon.daemon</string>
<key>ProgramArguments</key><array><string>/usr/local/libexec/spacenetmond</string><string>run</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>StandardErrorPath</key><string>/var/log/spacenetmond.err.log</string>
<key>StandardOutPath</key><string>/var/log/spacenetmond.out.log</string>
</dict></plist>
"#;

#[cfg(windows)]
const SERVICE_NAME: &str = "SpaceNetMonDaemon";

pub fn install() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    return install_linux();
    #[cfg(target_os = "macos")]
    return install_macos();
    #[cfg(windows)]
    return install_windows();
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    return Err("service installation is not supported on this platform".into());
}

pub fn uninstall() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    return uninstall_linux();
    #[cfg(target_os = "macos")]
    return uninstall_macos();
    #[cfg(windows)]
    return uninstall_windows();
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    return Err("service uninstallation is not supported on this platform".into());
}

fn current_exe() -> Result<PathBuf, String> {
    env::current_exe().map_err(|e| format!("cannot locate current executable: {e}"))
}

fn copy_daemon_binary(dest: &str) -> Result<(), String> {
    let src = current_exe()?;
    let dest_path = Path::new(dest);
    if src == dest_path {
        return Ok(());
    }
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    fs::copy(&src, dest_path)
        .map_err(|e| format!("cannot copy {} to {dest}: {e}", src.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dest_path, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("cannot set daemon binary permissions: {e}"))?;
    }
    Ok(())
}

fn command_status(program: &str, args: &[&str], required: bool) -> Result<(), String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("cannot execute {program}: {e}"))?;
    if output.status.success() || !required {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    Err(format!(
        "{program} {} failed: {}",
        args.join(" "),
        stderr.trim()
    ))
}

#[cfg(target_os = "linux")]
fn install_linux() -> Result<(), String> {
    copy_daemon_binary(INSTALL_BIN)?;
    let unit = LINUX_UNIT;
    fs::write(UNIT_PATH, unit).map_err(|e| {
        format!("cannot write {UNIT_PATH}: {e}; run install with administrator privileges")
    })?;

    let mut config = crate::state::read_config().unwrap_or_default();
    for uid in installer_user_ids() {
        if !config.authorized_unix_uids.contains(&uid) {
            config.authorized_unix_uids.push(uid);
        }
    }
    write_config(&config).map_err(|e| format!("cannot write daemon state: {e}"))?;

    command_status("systemctl", &["daemon-reload"], true)?;
    command_status("systemctl", &["enable", "--now", SERVICE_NAME], true)?;
    println!("installed and started {SERVICE_NAME}");
    Ok(())
}

fn recovery_warnings() -> Vec<String> {
    let mut warnings = Vec::new();
    if let Err(e) = snm_dns::remove_owned_dns_configuration() {
        warnings.push(format!("DNS recovery failed during uninstall: {e}"));
    }
    if let Err(e) = crate::tls_redirect::clear_redirect() {
        warnings.push(format!(
            "TLS redirection recovery failed during uninstall: {e}"
        ));
    }
    if let Err(e) = snm_fw::remove_owned_kernel_objects() {
        warnings.push(format!("firewall recovery failed during uninstall: {e}"));
    }
    warnings
}

#[cfg(unix)]
fn remove_runtime_ipc_objects(warnings: &mut Vec<String>) {
    let socket = snm_ipc::endpoint_path();
    match fs::remove_file(&socket) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => warnings.push(format!("cannot remove {}: {e}", socket.display())),
    }
    if let Some(parent) = socket.parent() {
        match fs::remove_dir(parent) {
            Ok(()) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::DirectoryNotEmpty
                ) => {}
            Err(e) => warnings.push(format!("cannot remove {}: {e}", parent.display())),
        }
    }
}

#[cfg(windows)]
fn remove_runtime_ipc_objects(_warnings: &mut Vec<String>) {
    // Named pipes are kernel objects and disappear when the service process stops.
}

#[cfg(target_os = "linux")]
fn uninstall_linux() -> Result<(), String> {
    let mut warnings = recovery_warnings();
    for args in [
        &["disable", "--now", SERVICE_NAME][..],
        &["daemon-reload"][..],
    ] {
        if let Err(e) = command_status("systemctl", args, false) {
            warnings.push(e);
        }
    }
    for path in [UNIT_PATH, INSTALL_BIN] {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => warnings.push(format!("cannot remove {path}: {e}")),
        }
    }
    let _ = command_status("systemctl", &["daemon-reload"], false);
    remove_runtime_ipc_objects(&mut warnings);
    if warnings.is_empty() {
        println!("removed {SERVICE_NAME}");
        Ok(())
    } else {
        Err(warnings.join("; "))
    }
}

#[cfg(target_os = "macos")]
fn install_macos() -> Result<(), String> {
    copy_daemon_binary(INSTALL_BIN)?;
    let plist = MACOS_PLIST;
    fs::write(PLIST_PATH, plist).map_err(|e| {
        format!("cannot write {PLIST_PATH}: {e}; run install with administrator privileges")
    })?;
    let mut config = crate::state::read_config().unwrap_or_default();
    for uid in installer_user_ids() {
        if !config.authorized_unix_uids.contains(&uid) {
            config.authorized_unix_uids.push(uid);
        }
    }
    write_config(&config).map_err(|e| format!("cannot write daemon state: {e}"))?;
    let _ = command_status(
        "launchctl",
        &["bootout", "system/com.spacenetmon.daemon"],
        false,
    );
    command_status("launchctl", &["bootstrap", "system", PLIST_PATH], true)?;
    println!("installed and started com.spacenetmon.daemon");
    Ok(())
}

#[cfg(target_os = "macos")]
fn uninstall_macos() -> Result<(), String> {
    let mut warnings = recovery_warnings();
    if let Err(e) = command_status(
        "launchctl",
        &["bootout", "system/com.spacenetmon.daemon"],
        false,
    ) {
        warnings.push(e);
    }
    for path in [PLIST_PATH, INSTALL_BIN] {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => warnings.push(format!("cannot remove {path}: {e}")),
        }
    }
    remove_runtime_ipc_objects(&mut warnings);
    if warnings.is_empty() {
        println!("removed com.spacenetmon.daemon");
        Ok(())
    } else {
        Err(warnings.join("; "))
    }
}

#[cfg(windows)]
fn install_windows() -> Result<(), String> {
    let program_dir = env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
        .join("SpaceNetMon");
    fs::create_dir_all(&program_dir)
        .map_err(|e| format!("cannot create {}: {e}", program_dir.display()))?;
    let dest = program_dir.join("spacenetmond.exe");
    copy_daemon_binary(
        dest.to_str()
            .ok_or_else(|| "daemon install path is not valid Unicode".to_string())?,
    )?;

    let mut config = crate::state::read_config().unwrap_or_default();
    if let Some(sid) = current_user_sid() {
        if !config.authorized_windows_sids.contains(&sid) {
            config.authorized_windows_sids.push(sid);
        }
    }
    write_config(&config).map_err(|e| format!("cannot write daemon state: {e}"))?;

    let bin = format!("\"{}\" run", dest.display());
    command_status(
        "sc.exe",
        &["create", SERVICE_NAME, "binPath=", &bin, "start=", "auto"],
        true,
    )?;
    command_status("sc.exe", &["start", SERVICE_NAME], true)?;
    println!("installed and started {SERVICE_NAME}");
    Ok(())
}

#[cfg(windows)]
fn uninstall_windows() -> Result<(), String> {
    let mut warnings = recovery_warnings();
    let _ = command_status("sc.exe", &["stop", SERVICE_NAME], false);
    if let Err(e) = command_status("sc.exe", &["delete", SERVICE_NAME], false) {
        warnings.push(e);
    }
    let program_dir = env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
        .join("SpaceNetMon")
        .join("spacenetmond.exe");
    match fs::remove_file(&program_dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => warnings.push(format!("cannot remove {}: {e}", program_dir.display())),
    }
    remove_runtime_ipc_objects(&mut warnings);
    if warnings.is_empty() {
        println!("removed {SERVICE_NAME}");
        Ok(())
    } else {
        Err(warnings.join("; "))
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn packaged_service_definitions_match_embedded_templates() {
        assert_eq!(
            super::LINUX_UNIT,
            include_str!("../../../packaging/linux/spacenetmond.service")
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn packaged_launchd_definition_matches_embedded_template() {
        assert_eq!(
            super::MACOS_PLIST,
            include_str!("../../../packaging/macos/com.spacenetmon.daemon.plist")
        );
    }
}
