use super::*;

#[test]
fn resolved_links_are_parsed() {
    let output = "Global\n  Protocols: -DNSSEC\nLink 2 (enp0s3)\n  Current DNS Server: 192.168.1.1\nLink 12 (wg0)\n";
    assert_eq!(parse_resolved_links(output), vec!["enp0s3", "wg0"]);
}

#[test]
fn default_route_interfaces_are_parsed() {
    assert_eq!(
        parse_default_route_interfaces(
            "default via 192.168.1.1 dev wlp0s20f3 proto dhcp metric 600\ndefault dev virbr0 proto static\n"
        ),
        vec!["wlp0s20f3", "virbr0"]
    );
}

#[test]
fn nm_connection_rows_are_parsed_from_the_rightmost_separator() {
    assert_eq!(
        parse_nm_active_connections("Home\\: Fiber:802-3-ethernet\nWiFi:wifi\nVPN:wireguard\n"),
        vec![
            ("Home: Fiber".to_string(), "802-3-ethernet".to_string()),
            ("WiFi".to_string(), "wifi".to_string()),
            ("VPN".to_string(), "wireguard".to_string())
        ]
    );
}

#[test]
fn resolv_conf_rewrite_preserves_non_nameserver_options() {
    let input = b"search home.arpa\nnameserver 192.168.1.1\noptions edns0\n# comment\n";
    let output = loopback_resolv_conf(input);
    let text = String::from_utf8(output).unwrap();
    assert!(text.starts_with("nameserver 127.0.0.1\nnameserver ::1\n"));
    assert!(text.contains("search home.arpa"));
    assert!(text.contains("options edns0"));
    assert!(!text.contains("192.168.1.1"));
}

#[test]
fn resolvectl_network_dns_servers_are_parsed_without_duplicates() {
    let output = "Global\nLink 2 (wlp0s20f3)\n  Current DNS Server: 192.168.1.1\n  DNS Servers: 192.168.1.1 1.1.1.1 fe80::1%wlp0s20f3\nLink 3 (wg0)\n  DNS Servers: 10.2.0.1\n";
    assert_eq!(
        parse_resolvectl_dns_servers(output),
        vec!["192.168.1.1", "1.1.1.1", "fe80::1", "10.2.0.1"]
    );
}

#[test]
fn resolv_conf_network_dns_servers_skip_loopback() {
    let servers = parse_resolv_conf_dns_servers(
        b"nameserver 127.0.0.53\nnameserver 192.168.1.1 # router\nnameserver fe80::1\n",
    );
    assert_eq!(servers, vec!["192.168.1.1", "fe80::1"]);
    let addrs = network_servers_socket_addrs(&servers);
    assert_eq!(addrs[0].port(), 53);
}

#[test]
fn networksetup_services_skip_header_and_disabled_rows() {
    let output = "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Ethernet\nThunderbolt Bridge\n";
    assert_eq!(
        parse_networksetup_services(output),
        vec!["Wi-Fi", "Thunderbolt Bridge"]
    );
}

#[test]
fn tiny_base64_decoder_handles_windows_names() {
    assert_eq!(base64_decode("V2ktRmk="), Some(b"Wi-Fi".to_vec()));
}

#[test]
fn missing_backup_recovery_is_idempotent() {
    let dir = std::env::temp_dir().join(format!("snm-dns-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let first = restore_owned_dns_configuration_in_state_dir(&dir).unwrap();
    let second = restore_owned_dns_configuration_in_state_dir(&dir).unwrap();
    assert!(!first.changed);
    assert!(!second.changed);
    let _ = fs::remove_dir_all(&dir);
}

fn unique_test_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "snm-dns-system-{name}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ))
}

#[test]
fn empty_backup_carries_version_backend_and_timestamp() {
    let backup = SystemDnsBackup::empty(SystemDnsBackend::LinuxSystemdResolved);
    assert_eq!(backup.version, BACKUP_VERSION);
    assert_eq!(backup.backend, SystemDnsBackend::LinuxSystemdResolved);
    assert!(backup.created_unix_ms > 0);
    assert!(now_unix_ms() >= backup.created_unix_ms);
    assert!(backup.network_dns_servers.is_empty());
}

#[test]
fn atomic_write_and_backup_roundtrip_preserve_the_complete_snapshot() {
    let dir = unique_test_dir("roundtrip");
    let _ = fs::remove_dir_all(&dir);
    let path = dir.join("nested").join("backup.json");
    atomic_write(&path, b"payload").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"payload");

    let mut backup = SystemDnsBackup::empty(SystemDnsBackend::LinuxResolvConf);
    backup.network_dns_servers = vec!["192.0.2.1".into()];
    backup.resolv_conf = Some(b"nameserver 192.0.2.1\n".to_vec());
    write_backup(&path, &backup).unwrap();
    let loaded = read_backup(&path).unwrap().unwrap();
    assert_eq!(loaded.backend, SystemDnsBackend::LinuxResolvConf);
    assert_eq!(loaded.network_dns_servers, vec!["192.0.2.1"]);
    assert_eq!(
        loaded.resolv_conf.as_deref(),
        Some(b"nameserver 192.0.2.1\n".as_slice())
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn malformed_backup_json_is_reported_as_a_parse_error() {
    let dir = unique_test_dir("malformed");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(BACKUP_FILE);
    fs::write(&path, b"not json").unwrap();
    let error = read_backup(&path).unwrap_err();
    assert!(error.contains("cannot parse DNS backup"), "{error}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn backup_write_failure_identifies_the_target_path() {
    let blocked = if cfg!(windows) {
        Path::new("C:\\Windows\\System32\\drivers\\snm-cov02\\backup.json").to_path_buf()
    } else {
        Path::new("/proc/snm-cov02/backup.json").to_path_buf()
    };
    let backup = SystemDnsBackup::empty(SystemDnsBackend::LinuxSystemdResolved);
    let error = write_backup(&blocked, &backup).unwrap_err();
    assert!(error.contains("cannot write DNS backup"), "{error}");
}

#[test]
fn process_runner_captures_success_failure_and_missing_program_errors() {
    let _serialization = COMMAND_PATH_ENV_LOCK.lock().unwrap();
    let (program, success_args, failure_args): (&str, Vec<&str>, Vec<&str>) = if cfg!(windows) {
        ("cmd", vec!["/C", "exit 0"], vec!["/C", "exit 7"])
    } else {
        (
            "sh",
            vec!["-c", "exit 0"],
            vec!["-c", "echo failure-detail >&2; exit 7"],
        )
    };
    assert_eq!(run(program, &success_args).unwrap(), "");
    let failure = run(program, &failure_args).unwrap_err();
    assert!(failure.contains("failed"), "{failure}");
    let missing = run("snm-cov02-missing-test-binary\0", &[]).unwrap_err();
    assert!(missing.contains("cannot execute"), "{missing}");
}

#[test]
fn collect_results_aggregates_errors_without_dropping_warnings() {
    let mut warnings = Vec::new();
    let error = collect_results(
        vec![
            Ok(()),
            Err("first failure".to_string()),
            Err("second failure".to_string()),
        ],
        &mut warnings,
    )
    .unwrap_err();
    assert!(error.contains("first failure"));
    assert!(error.contains("second failure"));
    assert_eq!(warnings, vec![error]);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_dns_capture_probes_are_read_only_and_report_host_state() {
    let _serialization = COMMAND_PATH_ENV_LOCK.lock().unwrap();
    let _backend = detect_linux_backend();
    let _routes = default_route_interfaces();
    let _systemd = capture_systemd_backup();
    let _network_manager = capture_nm_backup();
    let resolv = capture_resolv_conf_backup().unwrap();
    assert_eq!(resolv.backend, SystemDnsBackend::LinuxResolvConf);
    assert!(resolv.resolv_conf.is_some());
    let _captured = capture_backup();
    let _points_to_loopback = system_dns_points_to_loopback();
    let _missing_connection = nm_connection_settings("snm-cov02-missing-connection");
}

#[test]
fn empty_linux_apply_and_restore_operation_sets_are_explicit_noops() {
    apply_systemd_links(&[]).unwrap();
    restore_systemd_links(&[]).unwrap();
    apply_nm_connections(&[]).unwrap();
    restore_nm_connections(&[]).unwrap();
    let backup = SystemDnsBackup::empty(SystemDnsBackend::LinuxSystemdResolved);
    apply_backup(&backup).unwrap();
    restore_backup(&backup).unwrap();
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
#[test]
fn foreign_platform_backups_are_never_applied_on_linux() {
    let mut windows = SystemDnsBackup::empty(SystemDnsBackend::WindowsPowerShell);
    windows.windows_interfaces.push(WindowsInterfaceBackup {
        name: "Ethernet".into(),
        servers: vec!["192.0.2.1".into()],
        dhcp: false,
    });
    let error = apply_backup(&windows).unwrap_err();
    assert!(error.contains("Windows backend"), "{error}");
    let error = restore_backup(&windows).unwrap_err();
    assert!(error.contains("Windows backend"), "{error}");

    let mac = SystemDnsBackup::empty(SystemDnsBackend::MacNetworkSetup);
    let error = apply_backup(&mac).unwrap_err();
    assert!(error.contains("macOS backend"), "{error}");
    let error = restore_backup(&mac).unwrap_err();
    assert!(error.contains("macOS backend"), "{error}");
}

#[cfg(target_os = "linux")]
#[test]
fn foreign_backup_apply_failure_reports_rollback_failure_without_touching_dns() {
    let dir = unique_test_dir("foreign-apply");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let backup = SystemDnsBackup::empty(SystemDnsBackend::WindowsPowerShell);
    write_backup(&backup_path_in(&dir), &backup).unwrap();
    let error = apply_loopback_dns_in_state_dir(&dir).unwrap_err();
    assert!(error.contains("could not apply loopback DNS"), "{error}");
    assert!(error.contains("rollback also failed"), "{error}");
    assert!(backup_path_in(&dir).exists());
    let _ = fs::remove_dir_all(&dir);
}

static DNS_STATE_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct DnsStateEnvGuard {
    original: Option<std::ffi::OsString>,
}

impl DnsStateEnvGuard {
    fn replace(dir: &Path) -> Self {
        let original = std::env::var_os("SNM_DAEMON_STATE_DIR");
        unsafe { std::env::set_var("SNM_DAEMON_STATE_DIR", dir) };
        Self { original }
    }
}

impl Drop for DnsStateEnvGuard {
    fn drop(&mut self) {
        if let Some(original) = self.original.take() {
            unsafe { std::env::set_var("SNM_DAEMON_STATE_DIR", original) };
        } else {
            unsafe { std::env::remove_var("SNM_DAEMON_STATE_DIR") };
        }
    }
}

#[test]
fn default_state_empty_recovery_and_discovery_are_idempotent_and_bounded() {
    let _command_serialization = COMMAND_PATH_ENV_LOCK.lock().unwrap();
    let _serialization = DNS_STATE_ENV_LOCK.lock().unwrap();
    let dir = unique_test_dir("default-state");
    let _ = fs::remove_dir_all(&dir);
    let _guard = DnsStateEnvGuard::replace(&dir);
    assert_eq!(default_dns_state_dir(), dir);

    let report = ensure_loopback_dns().unwrap();
    assert!(!report.changed);
    assert_eq!(report.backend, "none");
    assert!(saved_network_dns_servers().is_empty());
    assert!(!restore_owned_dns_configuration().unwrap().changed);
    assert!(
        remove_owned_dns_configuration_detailed()
            .unwrap()
            .is_empty()
    );
    assert!(crate::remove_owned_dns_configuration().unwrap().is_empty());
    let discovered = discover_network_dns_servers();
    assert!(discovered.len() <= 4);

    unsafe { std::env::remove_var("SNM_DAEMON_STATE_DIR") };
    let default_dir = default_dns_state_dir();
    assert!(!default_dir.as_os_str().is_empty());
    assert_ne!(default_dir, dir);
    drop(_guard);
    let _ = fs::remove_dir_all(&dir);
}

static COMMAND_PATH_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(target_os = "linux")]
struct LinuxCommandPathGuard {
    original_path: Option<std::ffi::OsString>,
    dir: PathBuf,
}

#[cfg(target_os = "linux")]
impl LinuxCommandPathGuard {
    fn install(test_name: &str, commands: &[(&str, &str)]) -> Self {
        let dir = unique_test_dir(test_name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for (name, script) in commands {
            let path = dir.join(name);
            fs::write(&path, script).unwrap();
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let original_path = std::env::var_os("PATH");
        let mut paths = vec![dir.clone()];
        if let Some(original) = original_path.as_ref() {
            paths.extend(std::env::split_paths(original));
        }
        let joined = std::env::join_paths(paths).unwrap();
        unsafe { std::env::set_var("PATH", joined) };
        Self { original_path, dir }
    }
}

#[cfg(target_os = "linux")]
impl Drop for LinuxCommandPathGuard {
    fn drop(&mut self) {
        if let Some(original) = self.original_path.take() {
            unsafe { std::env::set_var("PATH", original) };
        } else {
            unsafe { std::env::remove_var("PATH") };
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[cfg(target_os = "linux")]
fn shell_quoted_path(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', "'\\''"))
}

#[cfg(target_os = "linux")]
#[test]
fn linux_backend_detection_uses_networkmanager_when_resolved_is_unavailable() {
    let _serialization = COMMAND_PATH_ENV_LOCK.lock().unwrap();
    let _path = LinuxCommandPathGuard::install(
        "detect-nm",
        &[
            ("resolvectl", "#!/bin/sh\nexit 1\n"),
            (
                "nmcli",
                "#!/bin/sh\nif [ \"$*\" = \"-t -f RUNNING general status\" ]; then\n  echo running\n  exit 0\nfi\nexit 1\n",
            ),
        ],
    );
    assert_eq!(
        detect_linux_backend().unwrap(),
        SystemDnsBackend::LinuxNetworkManager
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_backend_detection_falls_back_to_resolv_conf_only_after_manager_probes_fail() {
    let _serialization = COMMAND_PATH_ENV_LOCK.lock().unwrap();
    let probe_dir = unique_test_dir("detect-order-log");
    let _ = fs::remove_dir_all(&probe_dir);
    fs::create_dir_all(&probe_dir).unwrap();
    let log = probe_dir.join("detect-order.log");
    let resolvectl = format!(
        "#!/bin/sh\nprintf 'resolvectl\\n' >> {}\nexit 1\n",
        shell_quoted_path(&log)
    );
    let nmcli = format!(
        "#!/bin/sh\nprintf 'nmcli\\n' >> {}\nexit 1\n",
        shell_quoted_path(&log)
    );
    let _path = LinuxCommandPathGuard::install(
        "detect-resolv-conf",
        &[("resolvectl", &resolvectl), ("nmcli", &nmcli)],
    );
    let result = detect_linux_backend();
    assert_eq!(fs::read_to_string(&log).unwrap(), "resolvectl\nnmcli\n");
    let _ = fs::remove_dir_all(&probe_dir);
    match fs::symlink_metadata("/etc/resolv.conf") {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            let error = result.unwrap_err();
            assert!(error.contains("is a symlink"), "{error}");
        }
        Ok(_) => {
            assert_eq!(result.unwrap(), SystemDnsBackend::LinuxResolvConf);
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let error = result.unwrap_err();
            assert!(error.contains("no supported Linux DNS"), "{error}");
        }
        Err(error) => panic!("cannot inspect /etc/resolv.conf: {error}"),
    }
}

#[cfg(target_os = "linux")]
#[test]
fn systemd_link_apply_and_restore_emit_only_the_owned_resolvectl_changes() {
    let _serialization = COMMAND_PATH_ENV_LOCK.lock().unwrap();
    let probe_dir = unique_test_dir("systemd-fake-log");
    let _ = fs::remove_dir_all(&probe_dir);
    fs::create_dir_all(&probe_dir).unwrap();
    let log = probe_dir.join("resolvectl.log");
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\n",
        shell_quoted_path(&log)
    );
    let _path = LinuxCommandPathGuard::install("systemd-commands", &[("resolvectl", &script)]);
    let links = vec!["wan0".to_string()];
    apply_systemd_links(&links).unwrap();
    restore_systemd_links(&links).unwrap();
    let log_text = fs::read_to_string(&log).unwrap();
    assert_eq!(
        log_text,
        "dns wan0 127.0.0.1 ::1\ndomain wan0 ~.\nrevert wan0\n"
    );
    let _ = fs::remove_dir_all(&probe_dir);
}

#[cfg(target_os = "linux")]
#[test]
fn networkmanager_apply_restore_and_sparse_settings_use_exact_connection_operations() {
    let _serialization = COMMAND_PATH_ENV_LOCK.lock().unwrap();
    let probe_dir = unique_test_dir("nm-fake-log");
    let _ = fs::remove_dir_all(&probe_dir);
    fs::create_dir_all(&probe_dir).unwrap();
    let log = probe_dir.join("nmcli.log");
    let script = format!(
        r#"#!/bin/sh
printf '%s\n' "$*" >> {log}
case "$*" in
  "-g ipv4.dns,ipv4.ignore-auto-dns,ipv6.dns,ipv6.ignore-auto-dns connection show wired")
    printf '127.0.0.1\nno\n2001:db8::1\nno\n'
    ;;
  "-g ipv4.dns,ipv4.ignore-auto-dns,ipv6.dns,ipv6.ignore-auto-dns connection show sparse")
    exit 0
    ;;
  "connection modify "*)
    exit 0
    ;;
  "connection up "*)
    exit 0
    ;;
  *)
    echo "unexpected nmcli invocation: $*" >&2
    exit 1
    ;;
esac
"#,
        log = shell_quoted_path(&log)
    );
    let _path = LinuxCommandPathGuard::install("nm-commands", &[("nmcli", &script)]);
    let connection = NetworkManagerConnectionBackup {
        name: "wired".into(),
        ipv4_dns: "192.0.2.53".into(),
        ipv4_ignore_auto_dns: "no".into(),
        ipv6_dns: "2001:db8::53".into(),
        ipv6_ignore_auto_dns: "yes".into(),
    };
    apply_nm_connections(std::slice::from_ref(&connection)).unwrap();
    restore_nm_connections(std::slice::from_ref(&connection)).unwrap();
    let sparse = nm_connection_settings("sparse").unwrap();
    assert_eq!(sparse.ipv4_dns, "");
    assert_eq!(sparse.ipv4_ignore_auto_dns, "no");
    assert_eq!(sparse.ipv6_dns, "");
    assert_eq!(sparse.ipv6_ignore_auto_dns, "no");

    let log_text = fs::read_to_string(&log).unwrap();
    assert_eq!(
        log_text,
        concat!(
            "-g ipv4.dns,ipv4.ignore-auto-dns,ipv6.dns,ipv6.ignore-auto-dns connection show wired\n",
            "connection modify wired ipv4.dns 127.0.0.1 ipv4.ignore-auto-dns yes ipv6.dns ::1 ipv6.ignore-auto-dns yes\n",
            "connection up wired\n",
            "connection modify wired ipv4.dns 192.0.2.53 ipv4.ignore-auto-dns no ipv6.dns 2001:db8::53 ipv6.ignore-auto-dns yes\n",
            "connection up wired\n",
            "-g ipv4.dns,ipv4.ignore-auto-dns,ipv6.dns,ipv6.ignore-auto-dns connection show sparse\n"
        )
    );
    let _ = fs::remove_dir_all(&probe_dir);
}

struct EnvVarGuard {
    key: &'static str,
    original: Option<std::ffi::OsString>,
}

impl EnvVarGuard {
    fn remove(key: &'static str) -> Self {
        let original = std::env::var_os(key);
        unsafe { std::env::remove_var(key) };
        Self { key, original }
    }

    fn replace(key: &'static str, value: &std::ffi::OsStr) -> Self {
        let original = std::env::var_os(key);
        unsafe { std::env::set_var(key, value) };
        Self { key, original }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        if let Some(original) = self.original.take() {
            unsafe { std::env::set_var(self.key, original) };
        } else {
            unsafe { std::env::remove_var(self.key) };
        }
    }
}

#[cfg(all(target_os = "linux", not(target_env = "musl")))]
#[test]
fn default_state_dir_uses_home_local_state_when_xdg_state_is_absent() {
    let _serialization = DNS_STATE_ENV_LOCK.lock().unwrap();
    let _state = EnvVarGuard::remove("SNM_DAEMON_STATE_DIR");
    let _xdg = EnvVarGuard::remove("XDG_STATE_HOME");
    let home = unique_test_dir("home-state");
    let _ = fs::remove_dir_all(&home);
    fs::create_dir_all(&home).unwrap();
    let _home = EnvVarGuard::replace("HOME", home.as_os_str());
    if unsafe { libc::geteuid() } == 0 {
        assert_eq!(default_dns_state_dir(), Path::new("/var/lib/spacenetmon"));
    } else {
        assert_eq!(
            default_dns_state_dir(),
            home.join(".local/state/spacenetmon")
        );
    }
    let _ = fs::remove_dir_all(&home);
}

#[cfg(all(target_os = "linux", not(target_env = "musl")))]
#[test]
fn default_state_dir_uses_relative_fallback_when_home_state_is_absent() {
    let _serialization = DNS_STATE_ENV_LOCK.lock().unwrap();
    let _state = EnvVarGuard::remove("SNM_DAEMON_STATE_DIR");
    let _xdg = EnvVarGuard::remove("XDG_STATE_HOME");
    let _home = EnvVarGuard::remove("HOME");
    if unsafe { libc::geteuid() } == 0 {
        assert_eq!(default_dns_state_dir(), Path::new("/var/lib/spacenetmon"));
    } else {
        assert_eq!(default_dns_state_dir(), Path::new("./spacenetmon"));
    }
}

#[test]
fn saved_network_dns_servers_are_read_from_the_original_backup_snapshot() {
    let _serialization = DNS_STATE_ENV_LOCK.lock().unwrap();
    let dir = unique_test_dir("saved-network-servers");
    let _ = fs::remove_dir_all(&dir);
    let _state = DnsStateEnvGuard::replace(&dir);
    let mut backup = SystemDnsBackup::empty(SystemDnsBackend::LinuxResolvConf);
    backup.network_dns_servers = vec!["192.0.2.1".into(), "2001:db8::1".into()];
    write_backup(&backup_path_in(&dir), &backup).unwrap();

    let saved = saved_network_dns_servers();
    assert_eq!(saved.len(), 2);
    assert_eq!(
        saved[0],
        SocketAddr::from((IpAddr::from([192, 0, 2, 1]), 53))
    );
    assert_eq!(saved[1].port(), 53);
    assert!(saved[1].is_ipv6());
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
#[test]
fn default_state_apply_wrapper_rolls_back_foreign_backups_without_touching_system_dns() {
    let _serialization = DNS_STATE_ENV_LOCK.lock().unwrap();
    let dir = unique_test_dir("default-foreign-apply");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let backup = SystemDnsBackup::empty(SystemDnsBackend::WindowsPowerShell);
    write_backup(&backup_path_in(&dir), &backup).unwrap();
    let _state = DnsStateEnvGuard::replace(&dir);

    let error = apply_loopback_dns().unwrap_err();
    assert!(error.contains("could not apply loopback DNS"), "{error}");
    assert!(error.contains("rollback also failed"), "{error}");
    assert!(backup_path_in(&dir).exists());
    let _ = fs::remove_dir_all(&dir);
}
