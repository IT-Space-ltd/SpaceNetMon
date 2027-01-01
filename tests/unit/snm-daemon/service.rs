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
    let (_guard, _state_dir) = crate::state::test_support::isolated_state_dir("service-ipc-env");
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
