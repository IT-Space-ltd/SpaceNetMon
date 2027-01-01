use super::test_support::isolated_state_dir;
use super::*;

#[test]
fn default_config_serializes_as_domain_data() {
    let cfg = DaemonConfig::default();
    let text = serde_json::to_string(&cfg).unwrap();
    let decoded: DaemonConfig = serde_json::from_str(&text).unwrap();
    assert_eq!(decoded.schema_version, cfg.schema_version);
    assert!(!decoded.protection_enabled);
}

#[test]
fn missing_policy_database_reads_are_empty_defaults() {
    let (_guard, dir) = isolated_state_dir("missing-defaults");
    assert_eq!(state_dir(), dir);
    assert_eq!(
        read_config().unwrap().schema_version,
        DaemonConfig::default().schema_version
    );
    assert!(!read_config().unwrap().protection_enabled);
    assert_eq!(read_setting("missing").unwrap(), None);
    assert!(adblock_lists().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(state_dir());
}

#[test]
fn config_settings_and_audit_entries_roundtrip_through_redb() {
    let (_guard, dir) = isolated_state_dir("config-roundtrip");
    let mut config = DaemonConfig {
        protection_enabled: true,
        ..Default::default()
    };
    config.authorized_unix_uids = vec![1000, 1001];
    config.authorized_windows_sids = vec!["S-1-5-21-test".into()];
    write_config(&config).unwrap();
    write_setting("custom-key", "custom-value").unwrap();
    assert_eq!(
        read_setting("custom-key").unwrap().as_deref(),
        Some("custom-value")
    );
    let decoded = read_config().unwrap();
    assert!(decoded.protection_enabled);
    assert_eq!(decoded.authorized_unix_uids, vec![1000, 1001]);
    assert_eq!(decoded.authorized_windows_sids, vec!["S-1-5-21-test"]);

    write_config_with_audit(&config, local_cli_actor(), "test_action", "first detail").unwrap();
    append_audit(local_cli_actor(), "test_append", "second detail").unwrap();
    let db = Database::open(config_path()).unwrap();
    let read = db.begin_read().unwrap();
    let audit = read.open_table(AUDIT).unwrap();
    let entries: Vec<String> = audit
        .iter()
        .unwrap()
        .flatten()
        .map(|(_, value)| value.value().to_string())
        .collect();
    assert!(
        entries
            .iter()
            .any(|entry| entry.contains("test_action") && entry.contains("first detail"))
    );
    assert!(
        entries
            .iter()
            .any(|entry| entry.contains("test_append") && entry.contains("second detail"))
    );
    assert!(entries.iter().all(|entry| entry.contains("time_unix_ms")));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn adblock_list_crud_preserves_content_and_metadata_order() {
    let (_guard, dir) = isolated_state_dir("adblock-crud");
    replace_adblock_list(7, r#"{"name":"Seven"}"#, "seven.example\n").unwrap();
    replace_adblock_list(3, r#"{"name":"Three"}"#, "three.example\n").unwrap();
    update_adblock_list_metadata(7, r#"{"name":"Seven updated","enabled":false}"#).unwrap();
    let rows = adblock_lists().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].0, 3);
    assert_eq!(rows[0].2, "three.example\n");
    assert_eq!(rows[1].0, 7);
    assert_eq!(rows[1].1, r#"{"name":"Seven updated","enabled":false}"#);
    assert_eq!(rows[1].2, "seven.example\n");
    remove_adblock_list(3).unwrap();
    let rows = adblock_lists().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, 7);
    remove_adblock_list(7).unwrap();
    assert!(adblock_lists().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn invalid_policy_database_path_surfaces_an_explicit_error() {
    let (_guard, dir) = isolated_state_dir("invalid-db");
    std::fs::create_dir_all(config_path()).unwrap();
    let error = write_setting("key", "value").unwrap_err();
    assert!(
        error
            .to_string()
            .contains("cannot open daemon policy database"),
        "{error}"
    );
    let error = read_config().unwrap_err();
    assert!(
        error
            .to_string()
            .contains("cannot open daemon policy database"),
        "{error}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn error_context_helpers_preserve_exact_failure_text() {
    let error = Err::<(), &str>("backend failed")
        .err_context("operation context")
        .unwrap_err();
    assert_eq!(error, "operation context: backend failed");
    let error = Err::<(), &str>("backend failed")
        .err_to_string()
        .unwrap_err();
    assert_eq!(error, "backend failed");
    let error = Err::<(), &str>("backend failed")
        .err_message("fixed failure")
        .unwrap_err();
    assert_eq!(error, "fixed failure");
    let error = Err::<(), &str>("database failed")
        .io_db_context("database context")
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(error.to_string(), "database context: database failed");
    let error = Err::<(), &str>("poisoned").db_lock_error().unwrap_err();
    assert_eq!(error.to_string(), "daemon policy database lock is poisoned");
}

#[cfg(unix)]
#[test]
fn unix_identity_helpers_report_real_user_and_filter_installer_uids() {
    let (_guard, dir) = isolated_state_dir("unix-identity");
    let previous_sudo = std::env::var_os("SUDO_UID");
    let previous_pkexec = std::env::var_os("PKEXEC_UID");
    unsafe {
        std::env::set_var("SUDO_UID", "0");
        std::env::set_var("PKEXEC_UID", "0");
    }
    assert_eq!(installer_user_ids(), Vec::<u32>::new());
    unsafe {
        std::env::set_var("SUDO_UID", "1001");
        std::env::set_var("PKEXEC_UID", "1002");
    }
    assert_eq!(installer_user_ids(), vec![1001, 1002]);
    assert_eq!(current_uid(), Some(unsafe { libc::geteuid() }));
    assert_eq!(is_root(), unsafe { libc::geteuid() } == 0);
    if let Some(value) = previous_sudo {
        unsafe { std::env::set_var("SUDO_UID", value) };
    } else {
        unsafe { std::env::remove_var("SUDO_UID") };
    }
    if let Some(value) = previous_pkexec {
        unsafe { std::env::set_var("PKEXEC_UID", value) };
    } else {
        unsafe { std::env::remove_var("PKEXEC_UID") };
    }
    let _ = std::fs::remove_dir_all(dir);
}
