use super::test_support::issuer_from_stored;
use super::*;

impl TlsInspectionManager {
    /// Issue a short-lived leaf certificate in memory. The caller must not
    /// persist the returned private key. This function deliberately enforces
    /// both the configured inspection scope and never-intercept list at the
    /// signing boundary; CA name constraints are a second, defense-in-depth
    /// control rather than the only control.
    pub fn issue_leaf_for_host(
        &mut self,
        host: &str,
        port: u16,
    ) -> Result<(String, String), String> {
        let ca = self
            .ca
            .as_ref()
            .ok_or_else(|| "TLS inspection CA does not exist".to_string())?;
        let (cert, leaf_key) =
            issue_leaf_material(&ca.key_pem, &self.config, &self.stats, host, port, None)?;
        Ok((cert.pem(), leaf_key.serialize_pem()))
    }
}

#[cfg(unix)]
#[test]
fn ca_file_is_written_with_private_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let unique = format!("snm-ca-write-test-{}-{}", std::process::id(), now_unix_ms());
    let dir = std::env::temp_dir().join(unique);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("tls-inspection-ca.json");
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, "stale").unwrap();
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644)).unwrap();
    let ca = generate_ca(&[]).unwrap();
    write_ca_file_at(&path, &ca).unwrap();
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn generated_ca_has_expected_identity_and_constraints() {
    let ca = generate_ca(
        &snm_core::builtin_tls_never_intercept_domains()
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert!(ca.cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(ca.key_pem.contains("BEGIN PRIVATE KEY"));
    assert!(ca.expires_unix_ms > ca.created_unix_ms);
    assert!(issuer_from_stored(&ca).is_ok());
}

fn first_certificate_der(pem: &str) -> Vec<u8> {
    use rustls::pki_types::pem::PemObject;
    rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes())
        .next()
        .expect("PEM must contain a certificate")
        .expect("certificate PEM must parse")
        .as_ref()
        .to_vec()
}

#[test]
fn generated_ca_without_exclusions_omits_name_constraints() {
    let ca = generate_ca(&[]).unwrap();
    let der = first_certificate_der(&ca.cert_pem);
    let (_, certificate) = x509_parser::parse_x509_certificate(&der).unwrap();
    assert!(certificate.name_constraints().unwrap().is_none());
}

#[test]
fn generated_ca_exclusions_do_not_encode_empty_permitted_dns_subtree() {
    let ca = generate_ca(&["sensitive.example".to_string()]).unwrap();
    let der = first_certificate_der(&ca.cert_pem);
    let (_, certificate) = x509_parser::parse_x509_certificate(&der).unwrap();
    let constraints = certificate
        .name_constraints()
        .unwrap()
        .expect("excluded never-intercept names must remain encoded");
    assert!(constraints.critical);
    assert!(
        constraints
            .value
            .permitted_subtrees
            .as_ref()
            .is_none_or(Vec::is_empty),
        "an empty DNS permitted subtree is not a portable wildcard"
    );
    let excluded = constraints
        .value
        .excluded_subtrees
        .as_deref()
        .unwrap_or(&[]);
    assert!(excluded.iter().any(|subtree| {
        matches!(
            &subtree.base,
            x509_parser::extensions::GeneralName::DNSName(name)
                if *name == "sensitive.example"
        )
    }));
    assert!(!excluded.iter().any(|subtree| {
        matches!(
            &subtree.base,
            x509_parser::extensions::GeneralName::DNSName(name) if name.is_empty()
        )
    }));
}

#[test]
fn expired_ca_does_not_issue_leaf_certificates() {
    let mut ca = generate_ca(&[]).unwrap();
    ca.expires_unix_ms = 0;
    let manager = TlsInspectionManager {
        config: TlsInspectionConfig::default(),
        ca: Some(ca),
        stats: Arc::new(TlsProxyStats::default()),
        filter_runtime: FilterRuntime::default(),
        proxy: None,
        #[cfg(target_os = "linux")]
        quic_classifier: None,
        quic_broad_fallback: false,
        redirect_active: false,
        forwarded_active: false,
        last_error: String::new(),
    };
    assert!(manager.leaf_issuer().is_none());
}

#[test]
fn stored_empty_ca_is_not_loaded() {
    let ca: Result<StoredTlsCa, _> = serde_json::from_str("");
    assert!(ca.is_err());
}
#[test]
fn status_surfaces_stored_but_unenforced_scope_kinds() {
    let mut config = TlsInspectionConfig {
        enabled: true,
        ..Default::default()
    };
    config.scope.push(snm_core::TlsInspectionScopeEntry {
        id: "app".into(),
        enabled: true,
        kind: snm_core::TlsInspectionScopeKind::Application,
        action: snm_core::TlsInspectionAction::Inspect,
        value: "/usr/bin/example".into(),
        ports: Vec::new(),
        note: String::new(),
        ..Default::default()
    });
    config.forwarded_devices.push("192.0.2.10".into());
    let manager = TlsInspectionManager {
        config,
        ca: None,
        stats: Arc::new(TlsProxyStats::default()),
        filter_runtime: FilterRuntime::default(),
        proxy: None,
        #[cfg(target_os = "linux")]
        quic_classifier: None,
        quic_broad_fallback: false,
        redirect_active: false,
        forwarded_active: false,
        last_error: String::new(),
    };
    let diagnostic = manager.status().last_error;
    if cfg!(target_os = "linux") {
        assert!(diagnostic.contains("Linux local-process executable/script attribution"));
    } else if cfg!(any(target_os = "windows", target_os = "macos")) {
        assert!(diagnostic.contains(
            "local socket-table executable attribution only for explicit CONNECT proxy flows"
        ));
    } else {
        assert!(diagnostic.contains(
            "application-scoped TLS entries are stored but not enforced on this platform"
        ));
    }
    if cfg!(target_os = "linux") {
        assert!(diagnostic.contains(
                "forwarded-device TLS inspection entries require transparent redirection and are inactive"
            ));
    } else if cfg!(target_os = "windows") {
        assert!(diagnostic.contains("kernel-mode WFP callout driver"));
    } else if cfg!(target_os = "macos") {
        assert!(diagnostic.contains("private kernel interface"));
    } else {
        assert!(diagnostic.contains(
            "forwarded-device TLS inspection entries are stored but not enforced on this platform"
        ));
    }
}

#[test]
fn leaf_signing_enforces_scope_and_never_intercept_list() {
    let excluded = snm_core::builtin_tls_never_intercept_domains()
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>();
    let ca = generate_ca(&excluded).unwrap();
    let mut config = TlsInspectionConfig {
        enabled: true,
        ..Default::default()
    };
    config.scope.push(snm_core::TlsInspectionScopeEntry {
        id: "example".into(),
        enabled: true,
        kind: snm_core::TlsInspectionScopeKind::Domain,
        action: snm_core::TlsInspectionAction::Inspect,
        value: "example.com".into(),
        ports: vec![snm_core::PortRange {
            start: 443,
            end: 443,
        }],
        note: String::new(),
        ..Default::default()
    });
    let mut manager = TlsInspectionManager {
        config,
        ca: Some(ca),
        stats: Arc::new(TlsProxyStats::default()),
        filter_runtime: FilterRuntime::default(),
        proxy: None,
        #[cfg(target_os = "linux")]
        quic_classifier: None,
        quic_broad_fallback: false,
        redirect_active: false,
        forwarded_active: false,
        last_error: String::new(),
    };
    let (cert, key) = manager.issue_leaf_for_host("www.example.com", 443).unwrap();
    assert!(cert.contains("BEGIN CERTIFICATE"));
    assert!(key.contains("BEGIN PRIVATE KEY"));
    let issuer = manager.leaf_issuer().unwrap();
    let first = issuer
        .issue_certified_key("www.example.com", 443, None)
        .unwrap();
    let second = issuer
        .issue_certified_key("www.example.com", 443, None)
        .unwrap();
    assert!(Arc::ptr_eq(&first, &second));
    assert!(manager.issue_leaf_for_host("other.example", 443).is_err());
    assert!(
        manager
            .issue_leaf_for_host("login.paypal.com", 443)
            .is_err()
    );
}
#[test]
fn leaf_signing_enforces_application_scope_process_identity() {
    let ca = generate_ca(&[]).unwrap();
    let mut config = TlsInspectionConfig {
        enabled: true,
        ..Default::default()
    };
    config.scope.push(snm_core::TlsInspectionScopeEntry {
        id: "app".into(),
        enabled: true,
        kind: snm_core::TlsInspectionScopeKind::Application,
        action: snm_core::TlsInspectionAction::Inspect,
        value: "/usr/bin/example".into(),
        ports: vec![snm_core::PortRange::single(443)],
        note: String::new(),
        ..Default::default()
    });
    let mut manager = TlsInspectionManager {
        config,
        ca: Some(ca),
        stats: Arc::new(TlsProxyStats::default()),
        filter_runtime: FilterRuntime::default(),
        proxy: None,
        #[cfg(target_os = "linux")]
        quic_classifier: None,
        quic_broad_fallback: false,
        redirect_active: false,
        forwarded_active: false,
        last_error: String::new(),
    };
    let example = snm_core::TlsApplicationIdentity {
        executable_path: "/usr/bin/example".into(),
        ..Default::default()
    };
    let other_exe = snm_core::TlsApplicationIdentity {
        executable_path: "/usr/bin/other".into(),
        ..Default::default()
    };
    let issuer = manager.leaf_issuer().unwrap();
    let first = issuer
        .issue_certified_key("anything.example", 443, Some(&example))
        .unwrap();
    let second = issuer
        .issue_certified_key("anything.example", 443, Some(&example))
        .unwrap();
    assert!(Arc::ptr_eq(&first, &second));
    assert!(
        issuer
            .issue_certified_key("anything.example", 443, Some(&other_exe))
            .is_err()
    );

    manager
        .config
        .scope
        .push(snm_core::TlsInspectionScopeEntry {
            id: "other-app".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Application,
            action: snm_core::TlsInspectionAction::Inspect,
            value: "/usr/bin/other".into(),
            ports: vec![snm_core::PortRange::single(443)],
            note: String::new(),
            ..Default::default()
        });
    let issuer = manager.leaf_issuer().unwrap();
    let first = issuer
        .issue_certified_key("anything.example", 443, Some(&example))
        .unwrap();
    let other = issuer
        .issue_certified_key("anything.example", 443, Some(&other_exe))
        .unwrap();
    assert!(!Arc::ptr_eq(&first, &other));
    assert!(
        issuer
            .issue_certified_key("anything.example", 443, None)
            .is_err()
    );
    assert!(
        issuer
            .issue_certified_key("anything.example", 444, Some(&example))
            .is_err()
    );
}

#[test]
fn leaf_signing_enforces_application_scope_script_identity() {
    let ca = generate_ca(&[]).unwrap();
    let mut config = TlsInspectionConfig {
        enabled: true,
        ..Default::default()
    };
    config.scope.push(snm_core::TlsInspectionScopeEntry {
        id: "script-app".into(),
        enabled: true,
        kind: snm_core::TlsInspectionScopeKind::Application,
        action: snm_core::TlsInspectionAction::Inspect,
        value: "/usr/bin/python3".into(),
        application_script: Some("/opt/app/main.py".into()),
        ports: vec![snm_core::PortRange::single(443)],
        note: String::new(),
        ..Default::default()
    });
    let mut manager = TlsInspectionManager {
        config,
        ca: Some(ca),
        stats: Arc::new(TlsProxyStats::default()),
        filter_runtime: FilterRuntime::default(),
        proxy: None,
        #[cfg(target_os = "linux")]
        quic_classifier: None,
        quic_broad_fallback: false,
        redirect_active: false,
        forwarded_active: false,
        last_error: String::new(),
    };
    let pinned = snm_core::TlsApplicationIdentity {
        executable_path: "/usr/bin/python3".into(),
        script_path: Some("/opt/app/main.py".into()),
        ..Default::default()
    };
    let other_script = snm_core::TlsApplicationIdentity {
        executable_path: "/usr/bin/python3".into(),
        script_path: Some("/opt/app/other.py".into()),
        ..Default::default()
    };
    let interpreter_only = snm_core::TlsApplicationIdentity {
        executable_path: "/usr/bin/python3".into(),
        ..Default::default()
    };
    let issuer = manager.leaf_issuer().unwrap();
    assert!(
        issuer
            .issue_certified_key("anything.example", 443, Some(&pinned))
            .is_ok()
    );
    // A different script on the same interpreter, and a bare interpreter
    // invocation, are outside the script-pinned scope entry.
    assert!(
        issuer
            .issue_certified_key("anything.example", 443, Some(&other_script))
            .is_err()
    );
    assert!(
        issuer
            .issue_certified_key("anything.example", 443, Some(&interpreter_only))
            .is_err()
    );
    // Distinct script identities get distinct leaf cache keys.
    manager.config.scope[0].application_script = Some("/opt/app/other.py".into());
    let issuer = manager.leaf_issuer().unwrap();
    let first = issuer
        .issue_certified_key("anything.example", 443, Some(&other_script))
        .unwrap();
    let second = issuer
        .issue_certified_key("anything.example", 443, Some(&other_script))
        .unwrap();
    assert!(Arc::ptr_eq(&first, &second));
    assert!(
        issuer
            .issue_certified_key("anything.example", 443, Some(&pinned))
            .is_err()
    );
}

fn empty_manager(config: TlsInspectionConfig) -> TlsInspectionManager {
    TlsInspectionManager {
        config,
        ca: None,
        stats: Arc::new(TlsProxyStats::default()),
        filter_runtime: FilterRuntime::default(),
        proxy: None,
        #[cfg(target_os = "linux")]
        quic_classifier: None,
        quic_broad_fallback: false,
        redirect_active: false,
        forwarded_active: false,
        last_error: String::new(),
    }
}

#[test]
fn manager_ca_lifecycle_status_and_persistence_are_explicit_without_proxy() {
    let (_guard, dir) = crate::state::test_support::isolated_state_dir("tls-manager-lifecycle");
    let actor = crate::state::local_cli_actor();
    let mut manager = TlsInspectionManager::load(FilterRuntime::default());
    assert!(!manager.config().enabled);
    assert!(!manager.status().ca_present);
    assert!(
        manager
            .export_ca_pem()
            .unwrap_err()
            .contains("does not exist")
    );
    assert_eq!(
        manager.quic_status_note(),
        "per-domain/custom-port QUIC selection remains outside the current enforcement boundary"
    );

    manager.rotate_ca(actor.clone()).unwrap();
    assert!(ca_path().exists());
    let exported = manager.export_ca_pem().unwrap();
    assert!(exported.contains("BEGIN CERTIFICATE"));
    let status = manager.status();
    assert!(status.ca_present);
    assert_eq!(status.ca_subject, CA_SUBJECT);
    assert!(status.ca_days_remaining > 0);
    let issuer = manager.leaf_issuer().expect("valid CA must issue leaves");
    assert!(format!("{issuer:?}").contains("TlsLeafIssuer"));
    assert!(
        issuer
            .issue_certified_key("outside.example", 443, None)
            .is_err()
    );

    manager.persist_config().unwrap();
    let reloaded = TlsInspectionManager::load(FilterRuntime::default());
    assert!(reloaded.status().ca_present);
    assert_eq!(reloaded.export_ca_pem().unwrap(), exported);

    manager.delete_ca(actor).unwrap();
    assert!(!ca_path().exists());
    assert!(manager.leaf_issuer().is_none());
    assert!(
        manager
            .export_ca_pem()
            .unwrap_err()
            .contains("does not exist")
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn stored_ca_file_roundtrip_rejects_empty_or_wrong_version_material() {
    let (_guard, dir) = crate::state::test_support::isolated_state_dir("tls-ca-storage");
    let ca = generate_ca(&[]).unwrap();
    write_ca_file(&ca).unwrap();
    let decoded = read_ca_file().expect("stored CA");
    assert_eq!(decoded.cert_pem, ca.cert_pem);
    assert_eq!(decoded.key_pem, ca.key_pem);
    delete_ca_file().unwrap();
    assert!(read_ca_file().is_none());
    delete_ca_file().unwrap();

    let mut invalid = ca.clone();
    invalid.key_pem.clear();
    write_ca_file(&invalid).unwrap();
    assert!(read_ca_file().is_none());
    invalid.key_pem = ca.key_pem.clone();
    invalid.version = 99;
    write_ca_file(&invalid).unwrap();
    assert!(read_ca_file().is_none());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn application_scope_paths_and_hashes_are_canonicalized_in_place() {
    let exe = std::env::current_exe()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let canonical = snm_fw::tls_process::canonical_identity_path(std::path::Path::new(&exe))
        .expect("current executable canonicalizes");
    let mut config = TlsInspectionConfig::default();
    config.scope.push(snm_core::TlsInspectionScopeEntry {
        id: "app".into(),
        enabled: true,
        kind: snm_core::TlsInspectionScopeKind::Application,
        action: snm_core::TlsInspectionAction::Inspect,
        value: exe,
        application_script: Some("/definitely/missing/script.py".into()),
        application_sha256: Some("ABCDEF".into()),
        application_script_sha256: Some("FEDCBA".into()),
        ports: vec![snm_core::PortRange::single(443)],
        ..Default::default()
    });
    normalize_application_scope_paths(&mut config);
    assert_eq!(config.scope[0].value, canonical);
    assert_eq!(
        config.scope[0].application_script.as_deref(),
        Some("/definitely/missing/script.py")
    );
    assert_eq!(
        config.scope[0].application_sha256.as_deref(),
        Some("abcdef")
    );
    assert_eq!(
        config.scope[0].application_script_sha256.as_deref(),
        Some("fedcba")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn forwarded_device_notes_read_only_neighbor_tables_and_explain_pin_limits() {
    let config = TlsInspectionConfig {
        forwarded_devices: vec![
            "192.0.2.10".into(),
            "192.0.2.11 | if=snm-missing0".into(),
            "192.0.2.12 | mac=02:11:22:33:44:55".into(),
            "2001:db8::12 | mac=02:11:22:33:44:55".into(),
        ],
        ..Default::default()
    };
    let manager = empty_manager(config);
    let notes = manager.forwarded_device_notes();
    assert!(
        notes
            .iter()
            .any(|note| note.contains("does not currently exist")),
        "{notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|note| note.contains("source address only")),
        "{notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|note| note.contains("no complete ARP neighbor entry")),
        "{notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|note| note.contains("no IPv6 neighbor entry")),
        "{notes:?}"
    );
    let _arp = read_arp_table();
    let _v6 = linux_ipv6_neighbors();
}

#[cfg(target_os = "linux")]
#[test]
fn quic_status_note_distinguishes_disabled_unavailable_and_broad_fallback() {
    let mut manager = empty_manager(TlsInspectionConfig::default());
    manager.config.quic_mode = snm_core::TlsQuicMode::Block;
    assert!(
        manager
            .quic_status_note()
            .contains("no enforcement rules are active")
    );
    manager.quic_broad_fallback = true;
    assert!(
        manager
            .quic_status_note()
            .contains("degraded to broad UDP/443")
    );
}
#[test]
fn ca_temporary_file_open_failure_is_explicit_and_nondestructive() {
    let unique = format!(
        "snm-ca-write-error-{}-{}",
        std::process::id(),
        now_unix_ms()
    );
    let blocker = std::env::temp_dir().join(unique);
    fs::create_dir_all(&blocker).unwrap();
    let target = blocker.join("not-a-directory");
    fs::write(&target, b"file").unwrap();
    let ca = generate_ca(&[]).unwrap();
    let error = write_ca_file_at(&target.join("tls-inspection-ca.json"), &ca).unwrap_err();
    assert!(
        error.contains("cannot open TLS inspection CA temporary file"),
        "{error}"
    );
    let _ = fs::remove_dir_all(&blocker);
}

#[cfg(unix)]
#[test]
fn lan_proxy_runtime_status_is_surfaced_from_a_running_exact_binding() {
    if crate::state::is_root() {
        // start_proxy performs best-effort global nftables cleanup; never mutate a real root firewall in a unit test.
        return;
    }
    let Some((interface, address)) = crate::state::test_support::first_private_ipv4_interface()
    else {
        return;
    };
    let Some(port) = crate::state::test_support::unused_tcp_udp_port() else {
        return;
    };
    if std::net::TcpListener::bind((address, port)).is_err() {
        return;
    }
    let mut config = TlsInspectionConfig {
        enabled: true,
        proxy_port: 0,
        ..Default::default()
    };
    config.lan_proxy = snm_core::TlsLanProxyConfig {
        enabled: true,
        port,
        bindings: vec![snm_core::TlsLanProxyBinding {
            interface: interface.clone(),
            address: address.to_string(),
        }],
        allowed_sources: vec![format!("{address}/32")],
        block_udp443_fallback: false,
        exposure_acknowledged: true,
    };
    let mut manager = empty_manager(config.clone());
    let control = crate::tls_proxy::start_listener(
        config,
        Arc::clone(&manager.stats),
        None,
        manager.filter_runtime.clone(),
    )
    .unwrap_or_else(|error| panic!("loopback/LAN test proxy did not start: {error}"));
    manager.proxy = Some(control);

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let expected = format!("{interface} {address}:{port}");
    loop {
        let status = manager.status();
        assert!(status.proxy_running);
        if status
            .lan_proxy_endpoints
            .iter()
            .any(|endpoint| endpoint == &expected)
        {
            assert!(
                status.lan_proxy_status.contains("active")
                    || status.lan_proxy_status.contains("running")
                    || !status.lan_proxy_status.is_empty(),
                "empty LAN proxy detail"
            );
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "LAN endpoint {expected} did not appear: {:?} / {}",
            status.lan_proxy_endpoints,
            status.lan_proxy_status
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let proxy = manager.proxy.take().expect("running test proxy");
    proxy.stop();
}

#[cfg(target_os = "linux")]
#[test]
fn fail_closed_transparent_startup_reports_ipv6_loopback_unavailability_before_redirect() {
    if crate::state::is_root() {
        // start_proxy performs best-effort global nftables cleanup; never mutate a real root firewall in a unit test.
        return;
    }
    let mut occupied = None;
    for _ in 0..16 {
        let Some(port) = crate::state::test_support::unused_tcp_udp_port() else {
            break;
        };
        if let Ok(listener) = std::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, port)) {
            occupied = Some((listener, port));
            break;
        }
    }
    let Some((_ipv6_blocker, port)) = occupied else {
        return;
    };
    let config = TlsInspectionConfig {
        enabled: true,
        fail_closed: true,
        proxy_port: port,
        transparent_enabled: true,
        ..Default::default()
    };
    let mut manager = empty_manager(config);
    let error = manager.start_proxy().unwrap_err();
    assert!(error.contains("IPv6 loopback proxy listener"), "{error}");
    assert!(manager.proxy.is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn transparent_proxy_port_overlap_is_rejected_before_redirect_installation() {
    if crate::state::is_root() {
        // start_proxy performs best-effort global nftables cleanup; never mutate a real root firewall in a unit test.
        return;
    }
    let Some(port) = crate::state::test_support::unused_tcp_udp_port() else {
        return;
    };
    let mut config = TlsInspectionConfig {
        enabled: true,
        fail_closed: true,
        proxy_port: port,
        transparent_enabled: true,
        ..Default::default()
    };
    config.scope.push(snm_core::TlsInspectionScopeEntry {
        id: "all-ports".into(),
        enabled: true,
        kind: snm_core::TlsInspectionScopeKind::Domain,
        action: snm_core::TlsInspectionAction::Inspect,
        value: "example.com".into(),
        ports: Vec::new(),
        ..Default::default()
    });
    let mut manager = empty_manager(config);
    let error = manager.start_proxy().unwrap_err();
    assert!(
        error.contains("overlaps transparently redirected scope ports"),
        "{error}"
    );
    assert!(manager.proxy.is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn malformed_forwarded_device_input_fails_before_kernel_redirect_mutation() {
    if crate::state::is_root() {
        // start_proxy performs best-effort global nftables cleanup; never mutate a real root firewall in a unit test.
        return;
    }
    let config = TlsInspectionConfig {
        enabled: true,
        fail_closed: false,
        proxy_port: 0,
        transparent_enabled: true,
        forwarded_devices: vec!["not a forwarded device entry".into()],
        ..Default::default()
    };
    let mut manager = empty_manager(config);
    manager
        .start_proxy()
        .unwrap_or_else(|error| panic!("fail-open explicit proxy should continue: {error}"));
    assert!(manager.proxy.is_some());
    assert!(
        manager.last_error.contains("transparent TLS redirection")
            || manager
                .last_error
                .contains("forwarded-device TLS inspection"),
        "{}",
        manager.last_error
    );
    assert!(!manager.redirect_active);
    let proxy = manager.proxy.take().expect("running fail-open proxy");
    proxy.stop();
}
