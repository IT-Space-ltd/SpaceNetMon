use super::{interface_is_selected, normalize_process_fields};

#[test]
fn wildcard_match_preserves_anchor_and_order_semantics() {
    assert!(super::wildcard_match("*", "anything"));
    assert!(super::wildcard_match("browser", "Browser"));
    assert!(!super::wildcard_match("browser", "web-browser"));
    assert!(!super::wildcard_match("browser", "browser-helper"));
    assert!(super::wildcard_match("foo*bar", "fooxbar"));
    assert!(!super::wildcard_match("foo*bar", "xfooxbar"));
    assert!(!super::wildcard_match("foo*bar", "fooxbarz"));
    assert!(super::wildcard_match("*bar", "xbar"));
    assert!(super::wildcard_match("foo*", "foox"));
    assert!(super::wildcard_match("a*b*c", "axxbyyc"));
    assert!(!super::wildcard_match("a*b*c", "axxcyb"));
}

#[test]
fn interface_selection_supports_all_none_and_multiple() {
    assert!(interface_is_selected("*", "eth0"));
    assert!(interface_is_selected("", "eth0"));
    assert!(!interface_is_selected("<none>", "eth0"));
    assert!(interface_is_selected("eth0\nwlan0", "wlan0"));
    assert!(!interface_is_selected("eth0\nwlan0", "lo"));
}

#[test]
fn system_service_inference_splits_named_services() {
    assert!(super::is_shell_process("BaSh"));
    assert!(!super::is_shell_process("python"));
    assert!(super::is_app_manager("svchost.exe"));
    assert!(!super::is_app_manager("firefox"));
    assert_eq!(
        super::inferred_system_service_name("system", "ssh", true),
        "ssh (system service)"
    );
    assert_eq!(
        super::inferred_system_service_name("firefox", "ssh", true),
        "firefox"
    );
    assert_eq!(
        super::inferred_system_service_name("system", "ssh", false),
        "ssh (system endpoint)"
    );
}

#[test]
fn normalize_buildbot_python_process() {
    let cmd = vec![
        "/tmp/payload/3rdparty/python-runtime/python/bin/python3.12".to_string(),
        "/tmp/payload/buildbot-venv/bin/buildbot-worker".to_string(),
        "start".to_string(),
    ];
    let (name, exe) = normalize_process_fields(
        "python3.12",
        "/tmp/payload/3rdparty/python-runtime/python/bin/python3.12",
        &cmd,
    );
    assert_eq!(name, "buildbot-worker");
    assert_eq!(exe, "/tmp/payload/buildbot-venv/bin/buildbot-worker");
}

#[test]
fn normalize_macos_bundle_process() {
    let (name, _) = normalize_process_fields(
        "firefox",
        "/Applications/Firefox.app/Contents/MacOS/firefox",
        &[],
    );
    assert_eq!(name, "Firefox");
}

#[test]
fn custom_alias_rules_rename_processes() {
    let config = super::ProcessNormalizationConfig {
        aliases: vec![("devin*".into(), "Devin".into())],
        ..Default::default()
    };
    let (name, _) = super::normalize_process_fields_configured(
        "devin-desktop",
        "/opt/devin/devin-desktop",
        &[],
        &config,
    );
    assert_eq!(name, "Devin");
}

#[test]
fn custom_interpreter_uses_script_name() {
    let config = super::ProcessNormalizationConfig {
        runtime_processes: ["worker-runtime".to_string()].into_iter().collect(),
        ..Default::default()
    };
    let cmd = vec![
        "/opt/worker-runtime".to_string(),
        "/opt/jobs/nightly.py".to_string(),
    ];
    let (name, exe) = super::normalize_process_fields_configured(
        "worker-runtime",
        "/opt/worker-runtime",
        &cmd,
        &config,
    );
    assert_eq!(name, "nightly");
    assert_eq!(exe, "/opt/jobs/nightly.py");
}

#[test]
fn collector_profile_row_other_is_a_bounded_residual() {
    let profile = super::CollectorPhaseProfile {
        row_loop_us: 100,
        process_resolution_us: 30,
        dns_host_us: 20,
        service_lookup_us: 10,
        ..Default::default()
    };
    assert_eq!(profile.row_other_us(), 40);

    let overlapping = super::CollectorPhaseProfile {
        row_loop_us: 10,
        process_resolution_us: 8,
        dns_host_us: 8,
        service_lookup_us: 8,
        ..Default::default()
    };
    assert_eq!(overlapping.row_other_us(), 0);
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    target_endian = "little"
))]
#[test]
fn pf09_linux_proc_socket_rows_match_the_netlink_shape() {
    let tcp = super::parse_proc_socket_line(
            b"0: 0100007F:9C46 02000080:01BB 01 00000000:00000000 00:00000000 00000000 1000 0 123456 1 0000000000000000 100 0 0 10 0",
            false,
            true,
        )
        .expect("valid TCP row");
    assert_eq!(tcp.proto, "TCP");
    assert_eq!(tcp.local_ip, "127.0.0.1");
    assert_eq!(tcp.local_port, 40006);
    assert_eq!(tcp.remote_ip, "128.0.0.2");
    assert_eq!(tcp.remote_port, 443);
    assert_eq!(tcp.state, "ESTABLISHED");
    assert_eq!(tcp.inode, 123456);
    assert!(!tcp.listen);

    let tcp6 = super::parse_proc_socket_line(
            b"2: 0000000000000000FFFF00000100007F:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 1923809 1 0000000000000000 100 0 0 10 0",
            true,
            true,
        )
        .expect("valid TCP6 row");
    assert_eq!(tcp6.local_ip, "::ffff:127.0.0.1");
    assert_eq!(tcp6.local_port, 80);
    assert_eq!(tcp6.remote_ip, "");
    assert_eq!(tcp6.remote_port, 0);
    assert_eq!(tcp6.state, "LISTEN");
    assert!(tcp6.listen);

    let udp = super::parse_proc_socket_line(
            b"0: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 4567 1 0000000000000000 100 0 0 10 0",
            false,
            false,
        )
        .expect("valid UDP row");
    assert_eq!(udp.proto, "UDP");
    assert_eq!(udp.remote_ip, "");
    assert_eq!(udp.remote_port, 0);
    assert_eq!(udp.state, "UDP");
    assert!(!udp.listen);

    assert!(
        super::parse_proc_socket_line(b"0: 0100007F:0035", false, true).is_none(),
        "truncated kernel-shaped rows fail closed instead of inventing identity"
    );
}

#[test]
fn pf09_cached_resolution_lookup_still_validates_the_complete_identity() {
    let process = std::sync::Arc::new(super::ProcessIdentityKey {
        pid: 42,
        start_time: 100,
        raw_name: "app".into(),
        exe: "/usr/bin/app".into(),
        cmd: vec!["app".into()],
        config_generation: 3,
    });
    let key = super::ConnectionResolutionKey {
        pid: 42,
        proto: "TCP".into(),
        local_ip: "192.168.1.2".into(),
        local_port: 41000,
        remote_ip: "192.0.2.10".into(),
        remote_port: 443,
        process: Some(process),
    };
    let cached = super::CachedConnectionResolution {
        key: key.clone(),
        identity: super::ResolvedSocketIdentity {
            app: "app".into(),
            exe: "/usr/bin/app".into(),
            service: "https".into(),
            service_category: "web".into(),
        },
    };
    let socket = super::SocketTableRow {
        pid: 42,
        associated_pids: vec![42],
        inode: 100,
        proto: "TCP".into(),
        local_ip: "192.168.1.2".into(),
        local_port: 41000,
        remote_ip: "192.0.2.10".into(),
        remote_port: 443,
        state: "ESTABLISHED".into(),
        listen: false,
    };
    assert!(super::cached_connection_resolution_matches(
        &cached,
        &socket,
        &key.process
    ));
    for changed in [
        super::SocketTableRow {
            local_ip: "192.168.1.3".into(),
            ..socket.clone()
        },
        super::SocketTableRow {
            remote_ip: "192.0.2.11".into(),
            ..socket.clone()
        },
        super::SocketTableRow {
            remote_port: 444,
            ..socket.clone()
        },
        super::SocketTableRow {
            pid: 43,
            ..socket.clone()
        },
    ] {
        assert!(
            !super::cached_connection_resolution_matches(&cached, &changed, &key.process),
            "integer inode lookup is only an index, never a replacement for exact identity validation"
        );
    }
    assert!(
        !super::cached_connection_resolution_matches(&cached, &socket, &None),
        "process identity remains part of the validation"
    );
}

#[test]
fn pf09_socket_ownership_key_is_precise_but_state_independent() {
    fn row(inode: u32, local_ip: &str, remote_port: u16, state: &str) -> super::SocketTableRow {
        super::SocketTableRow {
            pid: 42,
            associated_pids: vec![42],
            inode,
            proto: "TCP".into(),
            local_ip: local_ip.into(),
            local_port: 41000,
            remote_ip: "192.0.2.10".into(),
            remote_port,
            state: state.into(),
            listen: false,
        }
    }

    let established = row(100, "192.168.1.2", 443, "ESTABLISHED");
    let closing = row(100, "192.168.1.2", 443, "CLOSE_WAIT");
    assert_eq!(
        super::socket_ownership_key(&established),
        super::socket_ownership_key(&closing),
        "TCP state transitions remain the same kernel socket"
    );
    assert_ne!(
        super::socket_ownership_key(&established),
        super::socket_ownership_key(&row(101, "192.168.1.2", 443, "ESTABLISHED")),
        "socket inode changes invalidate owner reuse"
    );
    assert_ne!(
        super::socket_ownership_key(&established),
        super::socket_ownership_key(&row(100, "192.168.1.3", 443, "ESTABLISHED")),
        "local bind address is part of precise socket identity"
    );
    assert_ne!(
        super::socket_ownership_key(&established),
        super::socket_ownership_key(&row(100, "192.168.1.2", 444, "ESTABLISHED")),
        "remote tuple changes invalidate owner reuse"
    );
}

#[test]
fn pf09_rows_that_cannot_be_emitted_do_not_request_owner_identity() {
    fn row(remote_ip: &str, state: &str, listen: bool) -> super::SocketTableRow {
        super::SocketTableRow {
            pid: 42,
            associated_pids: vec![42],
            inode: 100,
            proto: "TCP".into(),
            local_ip: "192.168.1.2".into(),
            local_port: 41000,
            remote_ip: remote_ip.into(),
            remote_port: if remote_ip.is_empty() { 0 } else { 443 },
            state: state.into(),
            listen,
        }
    }

    assert!(super::socket_row_can_be_emitted(
        &row("192.0.2.10", "ESTABLISHED", false),
        false
    ));
    assert!(super::socket_row_can_be_emitted(
        &row("", "LISTEN", true),
        true
    ));
    assert!(!super::socket_row_can_be_emitted(
        &row("", "LISTEN", true),
        false
    ));
    assert!(!super::socket_row_can_be_emitted(
        &row("", "UDP", false),
        true
    ));
    assert!(!super::socket_row_can_be_emitted(
        &row("192.0.2.10", "TIME_WAIT", false),
        false
    ));
}

#[test]
fn pf09_owner_scan_needed_only_for_unknown_or_expired_socket_keys() {
    let key = super::SocketOwnershipKey {
        inode: 10,
        proto: "TCP".into(),
        local_ip: "192.168.1.2".into(),
        local_port: 40000,
        remote_ip: "192.0.2.10".into(),
        remote_port: 443,
    };
    let mut cache = super::SocketOwnershipCache::default();
    let now = std::time::Instant::now();
    assert!(cache.scan_needed(std::slice::from_ref(&key), now));
    cache.entries.insert(key.clone(), vec![42]);
    cache.validated_at = Some(now);
    assert!(!cache.scan_needed(std::slice::from_ref(&key), now));

    let unknown = super::SocketOwnershipKey {
        inode: 11,
        ..key.clone()
    };
    assert!(cache.scan_needed(&[key.clone(), unknown], now));

    let ownerless = super::SocketOwnershipKey {
        inode: 0,
        ..key.clone()
    };
    assert!(
        !cache.scan_needed(&[ownerless], now),
        "inode-zero rows are kernel-owned endpoints that /proc fd scans cannot resolve"
    );
    let unvalidated_ownerless = super::SocketOwnershipCache::default();
    assert!(
        !unvalidated_ownerless.scan_needed(
            &[super::SocketOwnershipKey {
                inode: 0,
                ..key.clone()
            }],
            now
        ),
        "a table containing only inode-zero rows never needs an ownership scan"
    );

    assert!(
        cache.scan_needed(&[key], now + super::SOCKET_OWNER_REVALIDATE_INTERVAL),
        "periodic revalidation detects ownership transfer without tuple change"
    );
}

#[test]
fn pf09_process_identity_invalidation_inputs_are_exact() {
    let base = super::ProcessIdentityKey {
        pid: 42,
        start_time: 100,
        raw_name: "app".into(),
        exe: "/usr/bin/app".into(),
        cmd: vec!["app".into()],
        config_generation: 3,
    };
    for changed in [
        super::ProcessIdentityKey {
            pid: 43,
            ..base.clone()
        },
        super::ProcessIdentityKey {
            start_time: 101,
            ..base.clone()
        },
        super::ProcessIdentityKey {
            raw_name: "other".into(),
            ..base.clone()
        },
        super::ProcessIdentityKey {
            exe: "/usr/bin/other".into(),
            ..base.clone()
        },
        super::ProcessIdentityKey {
            cmd: vec!["app".into(), "--other".into()],
            ..base.clone()
        },
        super::ProcessIdentityKey {
            config_generation: 4,
            ..base.clone()
        },
    ] {
        assert_ne!(base, changed);
    }
}

#[test]
fn pf09_connection_resolution_key_includes_exact_tuple_and_process_identity() {
    let process = std::sync::Arc::new(super::ProcessIdentityKey {
        pid: 42,
        start_time: 100,
        raw_name: "app".into(),
        exe: "/usr/bin/app".into(),
        cmd: vec!["app".into()],
        config_generation: 3,
    });
    let base = super::ConnectionResolutionKey {
        pid: 42,
        proto: "TCP".into(),
        local_ip: "192.168.1.2".into(),
        local_port: 41000,
        remote_ip: "192.0.2.10".into(),
        remote_port: 443,
        process: Some(std::sync::Arc::clone(&process)),
    };
    assert_eq!(
        base,
        super::ConnectionResolutionKey {
            process: Some(process),
            ..base.clone()
        },
        "the same exact process identity remains cacheable"
    );
    for changed in [
        super::ConnectionResolutionKey {
            local_ip: "192.168.1.3".into(),
            ..base.clone()
        },
        super::ConnectionResolutionKey {
            local_port: 41001,
            ..base.clone()
        },
        super::ConnectionResolutionKey {
            remote_ip: "192.0.2.11".into(),
            ..base.clone()
        },
        super::ConnectionResolutionKey {
            remote_port: 444,
            ..base.clone()
        },
        super::ConnectionResolutionKey {
            process: None,
            ..base.clone()
        },
    ] {
        assert_ne!(base, changed);
    }
}

#[test]
fn pf09_active_key_retention_removes_only_missing_socket_or_process_entries() {
    let mut entries = std::collections::HashMap::from([(1, "live"), (2, "stale")]);
    let active = std::collections::HashSet::from([1]);
    super::retain_active_keys(&mut entries, &active);
    assert_eq!(entries.get(&1), Some(&"live"));
    assert!(!entries.contains_key(&2));
}

#[test]
fn pf09_connection_row_key_preserves_the_established_five_field_shape() {
    let key = super::connection_row_key(42, "TCP", 41000, "192.0.2.10", 443);
    let fields = key.split('|').collect::<Vec<_>>();
    assert_eq!(fields.len(), 5);
    assert_eq!(fields[0], "42");
    assert_eq!(fields[1], "TCP");
    assert_eq!(fields[2], "41000");
    assert_eq!(fields[3], "192.0.2.10");
    assert_eq!(fields[4], "443");
}

#[test]
fn pf09_collector_hidden_backoff_preserves_visible_and_longer_intervals() {
    assert_eq!(super::collector_interval_ms(2_000, false), 2_000);
    assert_eq!(super::collector_interval_ms(2_000, true), 10_000);
    assert_eq!(super::collector_interval_ms(30_000, true), 30_000);
}

#[test]
fn dns_memory_rules_config_parsers_and_local_reverse_guards_are_explicit() {
    assert!(super::dns_entry_fresh("example.com", 1_000, 1_000 + 60));
    assert!(!super::dns_entry_fresh(
        "example.com",
        1_000,
        1_000 + 24 * 60 * 60
    ));
    assert!(super::dns_entry_fresh("", 1_000, 1_000 + 60));
    assert!(!super::dns_entry_fresh("", 1_000, 1_000 + 10 * 60));
    assert!(super::now_unix() > 0);
    assert!(
        super::reverse_lookup_validated(&std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
            .is_none()
    );
    assert!(
        super::reverse_lookup_validated(&std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
            .is_none()
    );
    assert!(
        super::reverse_lookup_validated(&std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            224, 0, 0, 1
        )))
        .is_none()
    );

    let db = crate::db::Db::open_in_memory().expect("in-memory db");
    db.set_setting(
        "process_alias_rules",
        "devin*=Devin, bad-rule\nother.exe=Other",
    );
    db.set_setting("runtime_processes", "worker-runtime, node.exe");
    db.set_setting("helper_processes", "crash-handler.exe");
    let config = super::ProcessNormalizationConfig::load(&db);
    assert_eq!(
        config.aliases,
        vec![
            ("devin*".to_string(), "Devin".to_string()),
            ("other".to_string(), "Other".to_string())
        ]
    );
    assert!(config.runtime_processes.contains("worker-runtime"));
    assert!(config.runtime_processes.contains("node"));
    assert!(config.helper_processes.contains("crash-handler"));
}

#[test]
fn process_classifier_and_runtime_script_helpers_cover_configured_shapes() {
    assert!(super::is_runtime_process("python3.12"));
    assert!(super::is_runtime_process("node"));
    assert!(!super::is_runtime_process("firefox"));
    assert!(super::is_helper_process("chrome_crashpad"));
    assert!(!super::is_helper_process("firefox"));
    let config = super::ProcessNormalizationConfig {
        runtime_processes: ["custom-runtime".into()].into_iter().collect(),
        helper_processes: ["custom-helper".into()].into_iter().collect(),
        ..Default::default()
    };
    assert!(super::is_helper_process_configured(
        "custom-helper",
        &config
    ));
    assert!(super::is_helper_process_configured(
        "git-remote-https",
        &config
    ));

    let module_cmd = vec![
        "python3".to_string(),
        "-m".to_string(),
        "package.module".to_string(),
    ];
    assert_eq!(
        super::runtime_script_path(&module_cmd).as_deref(),
        Some("module")
    );
    assert_eq!(
        super::runtime_script_name(&module_cmd).as_deref(),
        Some("module")
    );
    let script_cmd = vec![
        "node".to_string(),
        "--eval".to_string(),
        "ignored".to_string(),
        "/opt/job.js".to_string(),
    ];
    assert_eq!(
        super::runtime_script_path(&script_cmd).as_deref(),
        Some("/opt/job.js")
    );
    assert_eq!(
        super::runtime_script_path_configured(
            &["custom-runtime".to_string(), "job".to_string()],
            &config
        )
        .as_deref(),
        Some("job")
    );
    assert!(super::runtime_script_path_configured(&["python3".to_string()], &config).is_none());
    assert_eq!(
        super::macos_bundle_name("/Applications/Firefox.app/Contents/MacOS/firefox").as_deref(),
        Some("Firefox")
    );
    assert_eq!(super::macos_bundle_name("/usr/bin/firefox"), None);
}

#[test]
fn network_formatting_and_private_address_classification_are_stable() {
    assert_eq!(super::format_link_speed(2_500_000_000), "2.5 Gb/s");
    assert_eq!(super::format_link_speed(150_000_000), "150 Mb/s");
    assert_eq!(super::format_link_speed(12_345), "12 kb/s");
    assert_eq!(super::fmt_rate(999.0), "999 B/s");
    assert_eq!(super::fmt_rate(1024.0), "1.0 KB/s");
    assert_eq!(super::fmt_rate(150.0 * 1024.0), "150 KB/s");
    assert_eq!(super::fmt_rate(1024.0_f64.powi(4)), "1.0 TB/s");
    assert!(super::is_private_or_local("192.168.1.5".parse().unwrap()));
    assert!(super::is_private_or_local("169.254.1.5".parse().unwrap()));
    assert!(super::is_private_or_local("fd00::5".parse().unwrap()));
    assert!(!super::is_private_or_local("8.8.8.8".parse().unwrap()));
    assert!(!super::is_private_or_local("2001:db8::5".parse().unwrap()));
}
