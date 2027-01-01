#[cfg(windows)]
use crate::state::{current_user_sid, write_config};
#[cfg(unix)]
use crate::state::{installer_user_ids, write_config};
use std::env;
#[cfg(any(target_os = "macos", test))]
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(target_os = "linux")]
const SERVICE_NAME: &str = "spacenetmond.service";
#[cfg(target_os = "linux")]
const LINUX_INSTALL_BIN: &str = "/usr/local/sbin/spacenetmond";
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

#[cfg(any(target_os = "macos", test))]
const INSTALL_BIN: &str = "/Library/PrivilegedHelperTools/com.spacenetmon.daemon";
#[cfg(any(target_os = "macos", test))]
const LEGACY_INSTALL_BIN: &str = "/usr/local/libexec/spacenetmond";
#[cfg(target_os = "macos")]
const PLIST_PATH: &str = "/Library/LaunchDaemons/com.spacenetmon.daemon.plist";
#[cfg(any(target_os = "macos", test))]
const MACOS_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.spacenetmon.daemon</string>
<key>ProgramArguments</key><array><string>/Library/PrivilegedHelperTools/com.spacenetmon.daemon</string><string>run</string></array>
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

/// Reason a path cannot be trusted as a root-executed daemon binary location.
/// Every variant carries the exact lexical path component that failed so the
/// installer can refuse with actionable evidence instead of a generic error.
#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PathCheckError {
    NotAbsolute { path: PathBuf },
    Metadata { path: PathBuf, error: String },
    Symlink { path: PathBuf },
    NonRootOwner { path: PathBuf, uid: u32 },
    Writable { path: PathBuf, mode: u32 },
}

#[cfg(any(target_os = "macos", test))]
impl fmt::Display for PathCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAbsolute { path } => {
                write!(f, "path {} is not absolute", path.display())
            }
            Self::Metadata { path, error } => {
                write!(f, "cannot inspect path {}: {error}", path.display())
            }
            Self::Symlink { path } => {
                write!(f, "path {} is a symbolic link", path.display())
            }
            Self::NonRootOwner { path, uid } => write!(
                f,
                "path {} is owned by uid {uid} instead of root",
                path.display()
            ),
            Self::Writable { path, mode } => write!(
                f,
                "path {} has group/other write permission (mode {mode:o})",
                path.display()
            ),
        }
    }
}

#[cfg(any(target_os = "macos", test))]
impl std::error::Error for PathCheckError {}

/// Walk `path` and every lexical ancestor through `/`, requiring root
/// ownership and no group/other write bit. `mode_of` must report the raw Unix
/// mode from `symlink_metadata` (`MetadataExt::mode`), including the file-type
/// bits; both metadata callbacks are injected so the security decision itself
/// is platform-independent and testable without a macOS host.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn check_root_owned_path(
    path: impl AsRef<Path>,
    uid_of: impl Fn(&Path) -> io::Result<u32>,
    mode_of: impl Fn(&Path) -> io::Result<u32>,
) -> Result<(), PathCheckError> {
    const FILE_TYPE_MASK: u32 = 0o170000;
    const SYMLINK_FILE_TYPE: u32 = 0o120000;
    const GROUP_OR_OTHER_WRITE: u32 = 0o022;

    let path = path.as_ref();
    // The checked paths are Unix launchd paths. `has_root` keeps the pure
    // fixture behavior identical even when tests are compiled on Windows,
    // where `is_absolute` additionally requires a drive/prefix component.
    if !path.has_root() {
        return Err(PathCheckError::NotAbsolute {
            path: path.to_path_buf(),
        });
    }

    let mut current = Some(path);
    while let Some(candidate) = current {
        let mode = mode_of(candidate).map_err(|error| PathCheckError::Metadata {
            path: candidate.to_path_buf(),
            error: error.to_string(),
        })?;
        if mode & FILE_TYPE_MASK == SYMLINK_FILE_TYPE {
            return Err(PathCheckError::Symlink {
                path: candidate.to_path_buf(),
            });
        }
        let uid = uid_of(candidate).map_err(|error| PathCheckError::Metadata {
            path: candidate.to_path_buf(),
            error: error.to_string(),
        })?;
        if uid != 0 {
            return Err(PathCheckError::NonRootOwner {
                path: candidate.to_path_buf(),
                uid,
            });
        }
        if mode & GROUP_OR_OTHER_WRITE != 0 {
            return Err(PathCheckError::Writable {
                path: candidate.to_path_buf(),
                mode,
            });
        }
        current = candidate.parent();
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn check_root_owned_path_on_disk(path: &Path) -> Result<(), PathCheckError> {
    use std::os::unix::fs::MetadataExt;

    check_root_owned_path(
        path,
        |candidate| fs::symlink_metadata(candidate).map(|metadata| metadata.uid()),
        |candidate| fs::symlink_metadata(candidate).map(|metadata| metadata.mode()),
    )
}

/// Check the executable path used for this daemon start. This is deliberately
/// advisory at runtime: macOS keeps the daemon running so a host is not left
/// unprotected, while the status flag explains the insecure install location.
#[cfg(target_os = "macos")]
pub(crate) fn check_own_install_path() -> Result<(), String> {
    let exe = current_exe()?;
    check_root_owned_path_on_disk(&exe).map_err(|error| error.to_string())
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
    copy_daemon_binary(LINUX_INSTALL_BIN)?;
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
    for path in [UNIT_PATH, LINUX_INSTALL_BIN] {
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
fn chown_root_wheel(path: &Path) -> Result<(), String> {
    std::os::unix::fs::chown(path, Some(0), Some(0))
        .map_err(|e| format!("cannot set root:wheel ownership on {}: {e}", path.display()))
}

#[cfg(target_os = "macos")]
fn set_mode_0755(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("cannot set mode 0755 on {}: {e}", path.display()))
}

#[cfg(target_os = "macos")]
fn path_is_present(path: &Path) -> bool {
    // `exists` follows symlinks and therefore misses broken symlinks. The
    // migration/uninstall boundary must remove the link itself in either case.
    fs::symlink_metadata(path).is_ok()
}

#[cfg(target_os = "macos")]
fn install_macos() -> Result<(), String> {
    let dest_path = Path::new(INSTALL_BIN);
    let install_dir = dest_path
        .parent()
        .ok_or_else(|| format!("daemon install path has no parent: {INSTALL_BIN}"))?;
    fs::create_dir_all(install_dir)
        .map_err(|e| format!("cannot create {}: {e}", install_dir.display()))?;
    chown_root_wheel(install_dir)?;
    set_mode_0755(install_dir)?;

    // Remove a previous destination link/file before copying. Once the parent
    // is root-owned this is not a race hardening boundary, but it prevents a
    // pre-existing symlink or hard link in a previously writable folder from
    // redirecting or propagating the privileged copy before the final check.
    let source = current_exe()?;
    if source != dest_path {
        match fs::remove_file(dest_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "cannot replace existing daemon binary {}: {e}",
                    dest_path.display()
                ));
            }
        }
    }
    copy_daemon_binary(INSTALL_BIN)?;
    chown_root_wheel(dest_path)?;
    set_mode_0755(dest_path)?;
    if let Err(error) = check_root_owned_path_on_disk(dest_path) {
        return Err(format!(
            "refusing to install the daemon at an insecure path: {error}"
        ));
    }

    // Quarantine is inherited only when the elevated installer binary itself
    // came from a quarantined bundle on some macOS versions. Removal is best
    // effort because the attribute is often absent. Marked "verify in WM02":
    // real macOS behavior is required rather than treating this Linux compile
    // path as runtime evidence.
    let _ = Command::new("xattr")
        .args(["-d", "com.apple.quarantine", INSTALL_BIN])
        .output();

    let legacy_present = path_is_present(Path::new(LEGACY_INSTALL_BIN));
    if legacy_present {
        let _ = command_status(
            "launchctl",
            &["bootout", "system/com.spacenetmon.daemon"],
            false,
        );
        if let Err(e) = fs::remove_file(LEGACY_INSTALL_BIN)
            && e.kind() != io::ErrorKind::NotFound
        {
            eprintln!(
                "spacenetmond install warning: cannot remove legacy daemon binary {LEGACY_INSTALL_BIN}: {e}"
            );
        }
    }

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
    if !legacy_present {
        let _ = command_status(
            "launchctl",
            &["bootout", "system/com.spacenetmon.daemon"],
            false,
        );
    }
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
    for path in [PLIST_PATH, INSTALL_BIN, LEGACY_INSTALL_BIN] {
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
    use super::{PathCheckError, check_root_owned_path};
    use std::collections::BTreeMap;
    use std::io;
    use std::path::{Path, PathBuf};

    #[cfg(target_os = "linux")]
    #[test]
    fn packaged_service_definitions_match_embedded_templates() {
        assert_eq!(
            super::LINUX_UNIT,
            include_str!("../../../packaging/linux/spacenetmond.service")
        );
    }

    #[test]
    fn packaged_launchd_definition_matches_embedded_template() {
        assert_eq!(
            super::MACOS_PLIST,
            include_str!("../../../packaging/macos/com.spacenetmon.daemon.plist")
        );
    }

    #[test]
    fn macos_install_path_uses_privileged_helper_tools_and_retains_legacy_migration_path() {
        assert_eq!(
            super::INSTALL_BIN,
            "/Library/PrivilegedHelperTools/com.spacenetmon.daemon"
        );
        assert_eq!(super::LEGACY_INSTALL_BIN, "/usr/local/libexec/spacenetmond");
        assert!(super::MACOS_PLIST.contains(
            "<string>/Library/PrivilegedHelperTools/com.spacenetmon.daemon</string><string>run</string>"
        ));
        assert!(!super::MACOS_PLIST.contains("/usr/local/libexec/spacenetmond"));
    }

    const SECURE_BINARY: &str = "/Library/PrivilegedHelperTools/com.spacenetmon.daemon";
    const REGULAR_FILE_0755: u32 = 0o100755;
    const DIRECTORY_0755: u32 = 0o040755;

    fn secure_path_modes() -> BTreeMap<PathBuf, (u32, u32)> {
        [
            (PathBuf::from("/"), (0, DIRECTORY_0755)),
            (PathBuf::from("/Library"), (0, DIRECTORY_0755)),
            (
                PathBuf::from("/Library/PrivilegedHelperTools"),
                (0, DIRECTORY_0755),
            ),
            (PathBuf::from(SECURE_BINARY), (0, REGULAR_FILE_0755)),
        ]
        .into_iter()
        .collect()
    }

    fn check_with_fixture(
        path: &str,
        fixture: &BTreeMap<PathBuf, (u32, u32)>,
    ) -> Result<(), PathCheckError> {
        check_root_owned_path(
            Path::new(path),
            |candidate| {
                fixture
                    .get(candidate)
                    .map(|entry| entry.0)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing fake path"))
            },
            |candidate| {
                fixture
                    .get(candidate)
                    .map(|entry| entry.1)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing fake path"))
            },
        )
    }

    #[test]
    fn root_owned_path_accepts_root_owned_nonwritable_binary_and_ancestors() {
        assert_eq!(
            check_with_fixture(SECURE_BINARY, &secure_path_modes()),
            Ok(())
        );
    }

    #[test]
    fn root_owned_path_rejects_group_writable_file() {
        let mut fixture = secure_path_modes();
        fixture.insert(PathBuf::from(SECURE_BINARY), (0, 0o100775));
        assert_eq!(
            check_with_fixture(SECURE_BINARY, &fixture),
            Err(PathCheckError::Writable {
                path: PathBuf::from(SECURE_BINARY),
                mode: 0o100775,
            })
        );
    }

    #[test]
    fn root_owned_path_rejects_other_writable_parent() {
        let mut fixture = secure_path_modes();
        fixture.insert(
            PathBuf::from("/Library/PrivilegedHelperTools"),
            (0, 0o040777),
        );
        assert_eq!(
            check_with_fixture(SECURE_BINARY, &fixture),
            Err(PathCheckError::Writable {
                path: PathBuf::from("/Library/PrivilegedHelperTools"),
                mode: 0o040777,
            })
        );
    }

    #[test]
    fn root_owned_path_rejects_nonroot_owned_homebrew_style_ancestor() {
        let mut fixture = secure_path_modes();
        fixture.insert(PathBuf::from("/Library"), (501, DIRECTORY_0755));
        assert_eq!(
            check_with_fixture(SECURE_BINARY, &fixture),
            Err(PathCheckError::NonRootOwner {
                path: PathBuf::from("/Library"),
                uid: 501,
            })
        );
    }

    #[test]
    fn root_owned_path_rejects_a_symlink_anywhere_in_the_path() {
        for symlinked in [SECURE_BINARY, "/Library/PrivilegedHelperTools", "/Library"] {
            let mut fixture = secure_path_modes();
            fixture.insert(PathBuf::from(symlinked), (0, 0o120777));
            assert_eq!(
                check_with_fixture(SECURE_BINARY, &fixture),
                Err(PathCheckError::Symlink {
                    path: PathBuf::from(symlinked),
                }),
                "symlink component {symlinked} must be rejected"
            );
        }
    }

    #[test]
    fn root_owned_path_rejects_relative_paths_and_error_display_names_failing_path() {
        let fixture = secure_path_modes();
        assert!(matches!(
            check_with_fixture(
                "Library/PrivilegedHelperTools/com.spacenetmon.daemon",
                &fixture
            ),
            Err(PathCheckError::NotAbsolute { .. })
        ));

        let mut insecure = secure_path_modes();
        insecure.insert(PathBuf::from("/Library"), (501, DIRECTORY_0755));
        let error = check_with_fixture(SECURE_BINARY, &insecure).unwrap_err();
        let rendered = error.to_string();
        assert!(rendered.contains("/Library"));
        assert!(rendered.contains("uid 501"));
    }

    #[test]
    fn current_exe_copy_and_command_status_report_real_results() {
        let exe = super::current_exe().unwrap();
        assert!(
            exe.exists(),
            "current test executable must exist: {}",
            exe.display()
        );

        let dir = std::env::temp_dir().join(format!(
            "snm-service-copy-{}-{}",
            std::process::id(),
            crate::state::now_unix_ms()
        ));
        let dest = dir.join("nested").join("spacenetmond-copy");
        super::copy_daemon_binary(dest.to_str().unwrap()).unwrap();
        assert_eq!(
            std::fs::metadata(&dest).unwrap().len(),
            std::fs::metadata(&exe).unwrap().len()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
                0o755
            );
        }
        let _ = std::fs::remove_dir_all(&dir);

        super::command_status("true", &[], true).unwrap();
        super::command_status("false", &[], false).unwrap();
        assert!(
            super::command_status("false", &[], true)
                .unwrap_err()
                .contains("failed")
        );
        assert!(
            super::command_status("spacenetmon-definitely-missing-command", &[], true)
                .unwrap_err()
                .contains("cannot execute")
        );
    }

    #[cfg(unix)]
    #[test]
    fn runtime_ipc_cleanup_removes_only_the_configured_socket_and_parent() {
        let unique = format!(
            "snm-service-ipc-{}-{}",
            std::process::id(),
            crate::state::now_unix_ms()
        );
        let dir = std::env::temp_dir().join(&unique);
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join(format!("{unique}.sock"));
        std::fs::write(&socket, b"fixture").unwrap();
        let (_guard, _state_dir) = crate::state::isolated_state_dir("service-ipc-env");
        let old_namespace = std::env::var_os("SNM_IPC_NAMESPACE");
        let old_dir = std::env::var_os("SNM_IPC_DIR");
        unsafe {
            std::env::set_var("SNM_IPC_NAMESPACE", &unique);
            std::env::set_var("SNM_IPC_DIR", &dir);
        }
        let mut warnings = Vec::new();
        super::remove_runtime_ipc_objects(&mut warnings);
        if let Some(value) = old_namespace {
            unsafe { std::env::set_var("SNM_IPC_NAMESPACE", value) };
        } else {
            unsafe { std::env::remove_var("SNM_IPC_NAMESPACE") };
        }
        if let Some(value) = old_dir {
            unsafe { std::env::set_var("SNM_IPC_DIR", value) };
        } else {
            unsafe { std::env::remove_var("SNM_IPC_DIR") };
        }
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(!socket.exists());
        assert!(!dir.exists());
    }
    #[test]
    fn copy_daemon_binary_reports_destination_creation_and_copy_failures() {
        let unique = format!(
            "snm-service-copy-errors-{}-{}",
            std::process::id(),
            crate::state::now_unix_ms()
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).unwrap();
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"file").unwrap();
        let error = super::copy_daemon_binary(blocker.join("child").to_str().unwrap()).unwrap_err();
        assert!(error.contains("cannot create"), "{error}");

        let directory_destination = dir.join("destination-directory");
        std::fs::create_dir_all(&directory_destination).unwrap();
        let error = super::copy_daemon_binary(directory_destination.to_str().unwrap()).unwrap_err();
        assert!(error.contains("cannot copy"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
