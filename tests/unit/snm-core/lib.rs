use super::{
    FirewallForwardingConfig, FirewallInputPolicy, ForwardedDeviceMatchBy, ForwardedDeviceRule,
    ForwardedDeviceRuleAction, ForwardedDeviceRuleDirection, ForwardedDeviceRuleExpiry,
    ForwardingPolicy, ForwardingZone, InboundSource, TlsInspectionConfig, TlsInspectionScopeEntry,
    inbound_service_presets, shadowed_forwarded_device_rule_ids, tls_never_intercept_matches,
};

#[test]
fn input_policy_supports_exactly_the_three_documented_forms() {
    assert_eq!(
        FirewallInputPolicy::parse("allow_all").unwrap(),
        FirewallInputPolicy::AllowAll
    );
    assert_eq!(
        FirewallInputPolicy::parse("drop").unwrap(),
        FirewallInputPolicy::Drop
    );
    assert_eq!(
        FirewallInputPolicy::parse("reject").unwrap(),
        FirewallInputPolicy::Reject
    );
    assert!(FirewallInputPolicy::parse("block_most").is_err());
}

#[test]
fn inbound_presets_are_disabled_lan_scoped_and_cover_the_documented_services() {
    let services = inbound_service_presets();
    assert_eq!(services.len(), 7);
    assert!(services.iter().all(|service| !service.enabled));
    assert!(
        services
            .iter()
            .all(|service| matches!(&service.source, InboundSource::Lan))
    );
    let by_id = |id: &str| services.iter().find(|service| service.id == id).unwrap();
    assert_eq!(by_id("ssh").ports[0].start, 22);
    assert_eq!(by_id("http").ports[0].start, 80);
    assert_eq!(by_id("https").ports[0].start, 443);
    assert_eq!(by_id("mdns").ports[0].start, 5353);
    assert_eq!(by_id("smb").ports[0].start, 445);
    let kde = by_id("kde-connect");
    assert_eq!(kde.protocol, "tcp_udp");
    assert_eq!(kde.ports[0].start, 1714);
    assert_eq!(kde.ports[0].end, 1764);
    assert_eq!(by_id("ping").protocol, "icmp");
}

#[test]
fn tls_status_missing_implementation_field_defaults_to_legacy_available() {
    let json = serde_json::json!({
        "enabled": false,
        "proxy_running": false,
        "proxy_endpoint": "",
        "ca_present": false,
        "ca_subject": "",
        "ca_created_unix_ms": 0,
        "ca_expires_unix_ms": 0,
        "ca_days_remaining": 0,
        "active_inspected_connections": 0,
        "inspected_total": 0,
        "passed_through_total": 0,
        "blocked_total": 0,
        "never_intercept_total": 0,
        "last_error": ""
    });
    let status: crate::TlsInspectionStatus = serde_json::from_value(json).unwrap();
    assert!(status.implementation_available);
    assert!(crate::TlsInspectionStatus::default().implementation_available);
}

#[test]
fn tls_lan_proxy_sources_are_private_canonical_and_bounded() {
    assert_eq!(
        crate::canonical_tls_lan_proxy_source("192.168.10.20").unwrap(),
        "192.168.10.20"
    );
    assert_eq!(
        crate::canonical_tls_lan_proxy_source("192.168.10.0/24").unwrap(),
        "192.168.10.0/24"
    );
    assert_eq!(
        crate::canonical_tls_lan_proxy_source("FD00:0:0:0::/64").unwrap(),
        "fd00::/64"
    );
    assert!(crate::canonical_tls_lan_proxy_source("169.254.0.0/16").is_ok());
    assert!(crate::canonical_tls_lan_proxy_source("fe80::/10").is_ok());
    assert!(crate::canonical_tls_lan_proxy_source("fc00::/7").is_ok());

    for bad in [
        "",
        "lan.example",
        "*",
        "0.0.0.0/0",
        "::/0",
        "8.8.8.8",
        "8.8.8.0/24",
        "192.0.2.0/24",
        "10.0.0.0/7",
        "fc00::/6",
        "192.168.10.1/24",
        "127.0.0.1",
        "224.0.0.1",
    ] {
        assert!(
            crate::parse_tls_lan_proxy_source(bad).is_err(),
            "source {bad:?} must be rejected"
        );
    }

    let valid = crate::TlsLanProxyConfig {
        enabled: true,
        exposure_acknowledged: true,
        bindings: vec![crate::TlsLanProxyBinding {
            interface: "lan0".into(),
            address: "192.168.10.1".into(),
        }],
        allowed_sources: vec!["192.168.10.0/24".into(), "fd00::/64".into()],
        ..Default::default()
    };
    assert!(valid.validate().is_ok());

    let mut duplicate = valid.clone();
    duplicate.allowed_sources.push("192.168.10.2".into());
    duplicate.allowed_sources.push("192.168.10.2/32".into());
    assert!(duplicate.validate().is_err());

    let mut too_many_sources = valid.clone();
    too_many_sources.allowed_sources = (0..=crate::MAX_TLS_LAN_PROXY_SOURCES)
        .map(|index| format!("10.99.{}.0/24", index % 250))
        .collect();
    assert!(too_many_sources.validate().is_err());

    let mut too_many_bindings = valid.clone();
    too_many_bindings.bindings = (0..=crate::MAX_TLS_LAN_PROXY_BINDINGS)
        .map(|index| crate::TlsLanProxyBinding {
            interface: format!("lan{index}"),
            address: format!("10.80.{}.1", index + 1),
        })
        .collect();
    assert!(too_many_bindings.validate().is_err());
}

#[test]
fn tls_lan_proxy_enablement_requires_exact_private_bindings_sources_and_acknowledgement() {
    let mut config = crate::TlsLanProxyConfig {
        enabled: true,
        exposure_acknowledged: true,
        bindings: vec![crate::TlsLanProxyBinding {
            interface: "lan0".into(),
            address: "192.168.20.1".into(),
        }],
        allowed_sources: vec!["192.168.20.0/24".into()],
        ..Default::default()
    };
    assert!(config.validate().is_ok());

    config.exposure_acknowledged = false;
    assert!(config.validate().is_err());
    config.exposure_acknowledged = true;
    config.bindings.clear();
    assert!(config.validate().is_err());
    config.bindings = vec![crate::TlsLanProxyBinding {
        interface: "lan0".into(),
        address: "192.168.20.1".into(),
    }];
    config.allowed_sources.clear();
    assert!(config.validate().is_err());
    config.allowed_sources = vec!["192.168.20.0/24".into()];

    for bad_address in [
        "0.0.0.0",
        "::",
        "127.0.0.1",
        "::1",
        "8.8.8.8",
        "192.0.2.1",
        "224.0.0.1",
    ] {
        config.bindings[0].address = bad_address.into();
        assert!(
            config.validate().is_err(),
            "binding address {bad_address} must be rejected"
        );
    }
    config.bindings[0].address = "192.168.20.1".into();
    config.bindings.push(config.bindings[0].clone());
    assert!(config.validate().is_err());
    config.bindings.pop();

    assert_eq!(
        crate::parse_tls_lan_proxy_binding_text("lan0=192.168.20.1")
            .unwrap()
            .address,
        "192.168.20.1"
    );
    assert!(crate::parse_tls_lan_proxy_binding_text("lan0").is_err());
    assert!(crate::parse_tls_lan_proxy_binding_text("any=192.168.20.1").is_err());

    config.port = 0;
    assert!(config.validate().is_err());
    config.port = 1023;
    assert!(config.validate().is_err());
}

#[test]
fn tls_lan_proxy_config_defaults_for_old_peers_and_rejects_transparent_port_overlap() {
    let config: TlsInspectionConfig = serde_json::from_str("{}").unwrap();
    assert!(!config.lan_proxy.enabled);
    assert_eq!(config.lan_proxy.port, crate::default_tls_lan_proxy_port());
    assert!(config.lan_proxy.bindings.is_empty());
    assert!(config.lan_proxy.allowed_sources.is_empty());
    assert!(!config.lan_proxy.block_udp443_fallback);
    assert!(!config.lan_proxy.exposure_acknowledged);
    assert!(config.validate().is_ok());

    let mut config = TlsInspectionConfig {
        transparent_enabled: true,
        ..Default::default()
    };
    config.scope.push(TlsInspectionScopeEntry {
        id: "example".into(),
        enabled: true,
        value: "example.com".into(),
        ports: vec![crate::PortRange::single(443)],
        ..Default::default()
    });
    config.lan_proxy = crate::TlsLanProxyConfig {
        enabled: true,
        port: 443,
        exposure_acknowledged: true,
        bindings: vec![crate::TlsLanProxyBinding {
            interface: "lan0".into(),
            address: "192.168.30.1".into(),
        }],
        allowed_sources: vec!["192.168.30.0/24".into()],
        ..Default::default()
    };
    assert!(config.validate().is_err());
    config.lan_proxy.port = 18081;
    assert!(config.validate().is_ok());
}

fn zone(id: &str, interfaces: &[&str], enabled: bool) -> ForwardingZone {
    ForwardingZone {
        id: id.into(),
        name: format!("Zone {id}"),
        enabled,
        interfaces: interfaces
            .iter()
            .map(|interface| interface.to_string())
            .collect(),
        note: String::new(),
    }
}

#[test]
fn forwarding_zone_validation_rejects_empty_enabled_zone_and_duplicate_interfaces() {
    assert!(zone("lan", &[], true).validate().is_err());
    assert!(zone("lan", &["eth0"], true).validate().is_ok());

    let config = FirewallForwardingConfig {
        enabled: true,
        policy: ForwardingPolicy::Accept,
        zones: vec![zone("lan", &["eth0"], true), zone("guest", &["eth0"], true)],
        device_rules: Vec::new(),
    };
    assert!(config.validate().is_err());

    let config = FirewallForwardingConfig {
        enabled: true,
        policy: ForwardingPolicy::Accept,
        zones: vec![
            zone("lan", &["eth0"], true),
            zone("guest", &["eth0"], false),
        ],
        device_rules: Vec::new(),
    };
    assert!(config.validate().is_ok());
}

#[test]
fn forwarding_zone_validation_rejects_bad_names_and_duplicate_names() {
    assert!(zone("bad", &["bad interface"], true).validate().is_err());
    let mut first = zone("one", &["eth0"], true);
    let mut second = zone("two", &["eth1"], true);
    first.name = "LAN".into();
    second.name = "LAN".into();
    let config = FirewallForwardingConfig {
        enabled: true,
        policy: ForwardingPolicy::Drop,
        zones: vec![first, second],
        device_rules: Vec::new(),
    };
    assert!(config.validate().is_err());
}

fn device_rule(id: &str) -> ForwardedDeviceRule {
    ForwardedDeviceRule {
        id: id.into(),
        device_ref: format!("device-{id}"),
        label: format!("Device {id}"),
        device_mac: Some("3c:22:fb:11:22:33".into()),
        device_ips: vec!["192.0.2.10".into(), "2001:db8:1::10".into()],
        match_by: ForwardedDeviceMatchBy::Ip,
        direction: ForwardedDeviceRuleDirection::From,
        action: ForwardedDeviceRuleAction::Drop,
        destination: None,
        protocol: None,
        remote_ports: Vec::new(),
        interface: Some("lan0".into()),
        zone_id: None,
        group: "Devices".into(),
        expiry: ForwardedDeviceRuleExpiry::Never,
        enabled: true,
        created_by: "tester".into(),
        created_unix_ms: 1,
        note: String::new(),
        hit_count: 0,
        last_hit_unix_ms: 0,
    }
}

#[test]
fn forwarded_device_rule_validation_is_explicit_about_identity_and_scope() {
    let mut rule = device_rule("valid");
    assert!(rule.validate().is_ok());

    rule.match_by = ForwardedDeviceMatchBy::Mac;
    assert!(rule.validate().is_ok());
    rule.device_mac = Some("02:11:22:33:44:55".into());
    let error = rule.validate().unwrap_err();
    assert!(error.contains("locally administered"), "{error}");
    rule.device_mac = Some("ff:11:22:33:44:55".into());
    assert!(rule.validate().is_err());
    rule.device_mac = Some("3c:22:fb:11:22:33".into());
    assert!(rule.validate().is_ok());

    rule.match_by = ForwardedDeviceMatchBy::Ip;
    rule.device_ips.clear();
    assert!(rule.validate().is_err());
    rule.device_ips = vec!["0.0.0.0".into()];
    assert!(rule.validate().is_err());
    rule.device_ips = vec!["192.0.2.10".into(), "192.0.2.10".into()];
    assert!(rule.validate().is_err());
    rule.device_ips = vec!["192.0.2.10".into()];
    rule.device_ips = (0..=crate::MAX_FORWARDED_DEVICE_IPS)
        .map(|index| format!("192.0.2.{}", index + 1))
        .collect();
    assert!(rule.validate().is_err());
    rule.device_ips = vec!["192.0.2.10".into()];

    rule.destination = Some("192.0.2.1/24".into());
    assert!(rule.validate().is_err());
    rule.destination = Some("192.0.2.0/24".into());
    assert!(rule.validate().is_ok());
    rule.protocol = Some("icmp".into());
    rule.remote_ports = vec![crate::PortRange::single(53)];
    assert!(rule.validate().is_err());
    rule.protocol = Some("tcp".into());
    assert!(rule.validate().is_ok());
    rule.zone_id = Some("lan".into());
    assert!(rule.validate().is_err());
}

#[test]
fn forwarded_device_rule_normalize_preserves_snapshot_and_defaults_devices_group() {
    let mut rule = device_rule("norm");
    rule.device_mac = Some("3C-22-FB-11-22-33".into());
    rule.device_ips = vec!["192.0.2.10".into(), "192.0.2.10".into()];
    rule.group = "   ".into();
    rule.destination = Some(" ANY ".into());
    rule.protocol = Some(" TCP ".into());
    rule.normalize();
    assert_eq!(rule.device_mac.as_deref(), Some("3c:22:fb:11:22:33"));
    assert_eq!(rule.device_ips, vec!["192.0.2.10"]);
    assert_eq!(rule.group, "Devices");
    assert_eq!(rule.destination, None);
    assert_eq!(rule.protocol.as_deref(), Some("tcp"));

    let mut invalid = device_rule("invalid-ip-normalize");
    invalid.device_ips = vec!["192.0.2.10".into(), "not-an-ip".into()];
    invalid.normalize();
    assert_eq!(
        invalid.device_ips,
        vec!["192.0.2.10", "not-an-ip"],
        "normalization must not silently drop malformed snapshot evidence"
    );
    assert!(invalid.validate().is_err());
}

#[test]
fn forwarded_device_shadow_detection_is_conservative_and_ordered() {
    let zones = vec![zone("lan", &["lan0"], true)];
    let broad = device_rule("broad");
    let mut narrow = device_rule("narrow");
    narrow.destination = Some("198.51.100.0/24".into());
    narrow.protocol = Some("tcp".into());
    narrow.remote_ports = vec![crate::PortRange::single(443)];
    assert_eq!(
        shadowed_forwarded_device_rule_ids(&[broad.clone(), narrow.clone()], &zones),
        vec!["narrow".to_string()]
    );

    // A rule below a narrower rule is not a deterministic shadow.
    assert!(
        shadowed_forwarded_device_rule_ids(&[narrow.clone(), broad.clone()], &zones).is_empty()
    );

    // An any-interface upper rule covers the exact interface, but a rule
    // pinned to a different interface does not.
    let mut any_interface = broad.clone();
    any_interface.interface = None;
    assert_eq!(
        shadowed_forwarded_device_rule_ids(&[any_interface, narrow.clone()], &zones),
        vec!["narrow".to_string()]
    );
    let mut wrong_interface = broad;
    wrong_interface.interface = Some("wan0".into());
    assert!(shadowed_forwarded_device_rule_ids(&[wrong_interface, narrow], &zones).is_empty());
}

#[test]
fn forwarding_config_rejects_duplicate_or_missing_device_rule_references() {
    let mut first = device_rule("one");
    first.zone_id = Some("lan".into());
    first.interface = None;
    let config = FirewallForwardingConfig {
        enabled: true,
        policy: ForwardingPolicy::Accept,
        zones: vec![zone("lan", &["lan0"], true)],
        device_rules: vec![first.clone()],
    };
    assert!(config.validate().is_ok());

    let mut duplicate = config.clone();
    duplicate.device_rules.push(first.clone());
    assert!(duplicate.validate().is_err());

    first.zone_id = Some("missing".into());
    let mut missing = config.clone();
    missing.device_rules = vec![first.clone()];
    assert!(missing.validate().is_err());

    first.zone_id = Some("lan".into());
    let mut disabled_zone = config.clone();
    disabled_zone.zones[0].enabled = false;
    disabled_zone.device_rules = vec![first];
    assert!(disabled_zone.validate().is_err());
}

#[test]
fn tls_config_validation_and_never_intercept_matching() {
    let mut config = TlsInspectionConfig::default();
    config.scope.push(TlsInspectionScopeEntry {
        id: "example".into(),
        enabled: true,
        value: "example.com".into(),
        ..Default::default()
    });
    assert!(config.validate().is_ok());
    config.scope[0].value = "not a domain/".into();
    assert!(config.validate().is_err());
    config.scope[0].value = "example.com".into();
    assert!(config.validate().is_ok());
    config.transparent_enabled = true;
    config.scope[0].ports = vec![crate::PortRange::single(443)];
    assert!(config.validate().is_ok());
    config.scope[0].ports = vec![crate::PortRange {
        start: 18000,
        end: 19000,
    }];
    assert!(config.validate().is_err());
    config.scope[0].ports = vec![crate::PortRange::single(443)];
    assert!(config.validate().is_ok());
    config.transparent_enabled = false;
    let never = config.effective_never_intercept();
    assert!(tls_never_intercept_matches("login.paypal.com", &never));
    assert!(!tls_never_intercept_matches("example.com", &never));
}
#[test]
fn transparent_tls_validation_accepts_explicitly_ported_application_scope() {
    let mut config = TlsInspectionConfig {
        transparent_enabled: true,
        proxy_port: 18080,
        ..Default::default()
    };
    config.scope.push(TlsInspectionScopeEntry {
        id: "app".into(),
        enabled: true,
        kind: crate::TlsInspectionScopeKind::Application,
        value: "/usr/bin/example".into(),
        ports: vec![crate::PortRange::single(443)],
        ..Default::default()
    });
    assert!(config.validate().is_ok());
    assert!(crate::tls_scope_covers_port(&config, 443));
    assert!(!crate::tls_scope_covers_port(&config, 444));

    config.scope[0].ports.clear();
    assert!(config.validate().is_err());
}

#[test]
fn forwarded_tls_devices_are_exact_ip_networks() {
    let v4 = crate::parse_tls_forwarded_device("192.0.2.10").unwrap();
    assert_eq!(v4.network().to_string(), "192.0.2.10");
    assert_eq!(v4.prefix_len(), 32);
    let v6 = crate::parse_tls_forwarded_device("2001:db8:2::/48").unwrap();
    assert_eq!(v6.network().to_string(), "2001:db8:2::");
    assert_eq!(v6.prefix_len(), 48);
    assert!(crate::parse_tls_forwarded_device("router.example").is_err());
    assert!(crate::parse_tls_forwarded_device("192.0.2.10/33").is_err());
    assert!(crate::parse_tls_forwarded_device("192.0.2.10/24").is_err());
    assert!(crate::parse_tls_forwarded_device("2001:db8::1/48").is_err());

    let mut config = TlsInspectionConfig {
        forwarded_devices: vec!["192.0.2.10".into(), "2001:db8:2::/48".into()],
        ..Default::default()
    };
    assert!(config.validate().is_ok());
    config.forwarded_devices.push("192.0.2.10/32".into());
    assert!(config.validate().is_err());
}

#[test]
fn forwarded_tls_device_entries_accept_interface_and_mac_pins() {
    let entry = crate::parse_tls_forwarded_device_entry(
        " 192.0.2.10 | if=lan0.10 | MAC=0E:4D:27:E7:09:6F ",
    )
    .unwrap();
    assert_eq!(entry.network.network().to_string(), "192.0.2.10");
    assert_eq!(entry.interface.as_deref(), Some("lan0.10"));
    assert_eq!(entry.mac, Some([0x0e, 0x4d, 0x27, 0xe7, 0x09, 0x6f]));
    assert_eq!(
        entry.canonical(),
        "192.0.2.10 | if=lan0.10 | mac=0e:4d:27:e7:09:6f"
    );
    assert_eq!(entry.mac_string().as_deref(), Some("0e:4d:27:e7:09:6f"));

    // Qualifiers are accepted in either order and with alias keys.
    let entry = crate::parse_tls_forwarded_device_entry(
        "2001:db8:2::/48|ether=02:00:00:00:00:10|interface=uplink",
    )
    .unwrap();
    assert_eq!(
        entry.canonical(),
        "2001:db8:2::/48 | if=uplink | mac=02:00:00:00:00:10"
    );

    let plain = crate::parse_tls_forwarded_device_entry("198.51.100.7").unwrap();
    assert_eq!(plain.canonical(), "198.51.100.7");
    assert!(plain.interface.is_none() && plain.mac.is_none());

    // Invalid forms fail validation explicitly.
    for bad in [
        "192.0.2.10 | if=",
        "192.0.2.10 | if=this-name-is-far-too-long",
        "192.0.2.10 | if=bad name",
        "192.0.2.10 | if=bad/name",
        "192.0.2.10 | mac=zz:00:00:00:00:10",
        "192.0.2.10 | mac=00:00:00:00:00:00",
        "192.0.2.10 | mac=01:00:00:00:00:10",
        "192.0.2.10 | mac=02:00:00:00:10",
        "192.0.2.10 | vlan=10",
        "192.0.2.10 | if=eth0 | if=eth1",
        "192.0.2.10 | mac=02:00:00:00:00:10 | ether=02:00:00:00:00:11",
        "192.0.2.10 | eth0",
        "192.0.2.10 |",
        "| if=eth0",
    ] {
        assert!(
            crate::parse_tls_forwarded_device_entry(bad).is_err(),
            "entry {bad:?} must be rejected"
        );
    }

    // The network-only helper still validates the full entry.
    assert_eq!(
        crate::parse_tls_forwarded_device("192.0.2.10 | if=lan0")
            .unwrap()
            .to_string(),
        "192.0.2.10/32"
    );
    assert!(crate::parse_tls_forwarded_device("192.0.2.10 | if=bad name").is_err());

    // The same network cannot be enrolled twice even with different pins;
    // the looser entry would silently shadow the stricter one.
    let mut config = TlsInspectionConfig {
        forwarded_devices: vec![
            "192.0.2.10 | if=lan0".into(),
            "192.0.2.0/24 | mac=02:00:00:00:00:10".into(),
            "2001:db8:2::/48".into(),
        ],
        ..Default::default()
    };
    assert!(config.validate().is_ok());
    config.forwarded_devices.push("192.0.2.10".into());
    assert!(config.validate().is_err());
}

#[test]
fn forwarded_tls_platform_boundaries_are_explicit_and_host_independent() {
    assert_eq!(
        crate::tls_forwarded_device_unenforced_reason(crate::TlsForwardedDevicePlatform::Linux),
        None
    );
    let windows =
        crate::tls_forwarded_device_unenforced_reason(crate::TlsForwardedDevicePlatform::Windows)
            .expect("Windows must explain the boundary");
    assert!(windows.contains("stored but not enforced"));
    assert!(windows.contains("kernel-mode WFP callout driver"));
    assert!(windows.contains("user-mode WFP filters cannot"));
    assert!(windows.contains("does not install a kernel driver"));

    let macos =
        crate::tls_forwarded_device_unenforced_reason(crate::TlsForwardedDevicePlatform::Macos)
            .expect("macOS must explain the boundary");
    assert!(macos.contains("stored but not enforced"));
    assert!(macos.contains("not `mac=` link-layer pins"));
    assert!(macos.contains("private kernel interface"));
    assert!(macos.contains("scraping `pfctl` state"));
    assert!(macos.contains("not a safe low-resource enforcement data path"));

    let other =
        crate::tls_forwarded_device_unenforced_reason(crate::TlsForwardedDevicePlatform::Other)
            .expect("other platforms need an explicit stored-unenforced reason");
    assert!(other.contains("stored but not enforced"));
}

#[test]
fn tls_scope_entry_matching_uses_domain_or_exact_application_identity() {
    let app = TlsInspectionScopeEntry {
        id: "app".into(),
        enabled: true,
        kind: crate::TlsInspectionScopeKind::Application,
        value: "/usr/bin/example".into(),
        ports: vec![crate::PortRange::single(443)],
        ..Default::default()
    };
    let identity = |path: &str| crate::TlsApplicationIdentity {
        executable_path: path.into(),
        ..Default::default()
    };
    assert!(crate::tls_scope_entry_matches(
        &app,
        "anything.example",
        443,
        Some(&identity("/usr/bin/example"))
    ));
    assert!(!crate::tls_scope_entry_matches(
        &app,
        "anything.example",
        443,
        Some(&identity("/usr/bin/other"))
    ));
    assert!(!crate::tls_scope_entry_matches(
        &app,
        "anything.example",
        443,
        None
    ));
    assert!(!crate::tls_scope_entry_matches(
        &app,
        "anything.example",
        444,
        Some(&identity("/usr/bin/example"))
    ));
}

#[test]
fn tls_application_scope_can_pin_interpreted_script_identity() {
    let entry = TlsInspectionScopeEntry {
        id: "script".into(),
        enabled: true,
        kind: crate::TlsInspectionScopeKind::Application,
        value: "/usr/bin/python3".into(),
        application_script: Some("/opt/app/main.py".into()),
        ports: vec![crate::PortRange::single(443)],
        ..Default::default()
    };
    let python = |script: Option<&str>| crate::TlsApplicationIdentity {
        executable_path: "/usr/bin/python3".into(),
        script_path: script.map(str::to_string),
        ..Default::default()
    };
    assert!(crate::tls_scope_entry_matches(
        &entry,
        "anything.example",
        443,
        Some(&python(Some("/opt/app/main.py")))
    ));
    assert!(!crate::tls_scope_entry_matches(
        &entry,
        "anything.example",
        443,
        Some(&python(Some("/opt/app/other.py")))
    ));
    assert!(!crate::tls_scope_entry_matches(
        &entry,
        "anything.example",
        443,
        Some(&python(None))
    ));
    let other = crate::TlsApplicationIdentity {
        executable_path: "/usr/bin/python2".into(),
        script_path: Some("/opt/app/main.py".into()),
        ..Default::default()
    };
    assert!(!crate::tls_scope_entry_matches(
        &entry,
        "anything.example",
        443,
        Some(&other)
    ));

    // Path-only entries keep matching interpreted processes so existing
    // configurations are not weakened by script-aware identity.
    let interpreter_only = TlsInspectionScopeEntry {
        id: "interpreter".into(),
        enabled: true,
        kind: crate::TlsInspectionScopeKind::Application,
        value: "/usr/bin/python3".into(),
        ports: vec![crate::PortRange::single(443)],
        ..Default::default()
    };
    assert!(crate::tls_scope_entry_matches(
        &interpreter_only,
        "anything.example",
        443,
        Some(&python(Some("/opt/app/other.py")))
    ));
}

#[test]
fn tls_application_scope_hash_pins_must_match_exactly() {
    let mut entry = TlsInspectionScopeEntry {
        id: "pinned".into(),
        enabled: true,
        kind: crate::TlsInspectionScopeKind::Application,
        value: "/usr/bin/python3".into(),
        application_script: Some("/opt/app/main.py".into()),
        application_script_sha256: Some("b".repeat(64)),
        application_sha256: Some("a".repeat(64)),
        ports: vec![crate::PortRange::single(443)],
        ..Default::default()
    };
    let identity = crate::TlsApplicationIdentity {
        executable_path: "/usr/bin/python3".into(),
        script_path: Some("/opt/app/main.py".into()),
        executable_sha256: Some("a".repeat(64)),
        script_sha256: Some("b".repeat(64)),
    };
    assert!(crate::tls_scope_entry_matches(
        &entry,
        "anything.example",
        443,
        Some(&identity)
    ));
    entry.application_script_sha256 = Some("B".repeat(64));
    assert!(crate::tls_scope_entry_matches(
        &entry,
        "anything.example",
        443,
        Some(&identity)
    ));
    let mut changed = identity.clone();
    changed.script_sha256 = Some("c".repeat(64));
    assert!(!crate::tls_scope_entry_matches(
        &entry,
        "anything.example",
        443,
        Some(&changed)
    ));
    let mut unhashed = identity.clone();
    unhashed.script_sha256 = None;
    entry.application_script_sha256 = Some("b".repeat(64));
    assert!(!crate::tls_scope_entry_matches(
        &entry,
        "anything.example",
        443,
        Some(&unhashed)
    ));
    let mut changed_exe = identity;
    changed_exe.executable_sha256 = Some("d".repeat(64));
    assert!(!crate::tls_scope_entry_matches(
        &entry,
        "anything.example",
        443,
        Some(&changed_exe)
    ));
}

#[test]
fn tls_application_identity_fields_are_validated() {
    let mut entry = TlsInspectionScopeEntry {
        id: "app".into(),
        enabled: true,
        kind: crate::TlsInspectionScopeKind::Application,
        value: "/usr/bin/example".into(),
        ..Default::default()
    };
    assert!(entry.validate().is_ok());
    entry.application_script = Some("/opt/app/main.py".into());
    assert!(entry.validate().is_ok());
    entry.application_script_sha256 = Some("f".repeat(64));
    assert!(entry.validate().is_ok());
    entry.application_sha256 = Some("e".repeat(64));
    assert!(entry.validate().is_ok());
    entry.application_script_sha256 = Some("not-a-hash".into());
    assert!(entry.validate().is_err());
    entry.application_script_sha256 = Some("f".repeat(64));
    entry.application_script = None;
    assert!(entry.validate().is_err());
    entry.application_script_sha256 = None;
    entry.application_script = Some(" ".into());
    assert!(entry.validate().is_err());
    let mut domain = TlsInspectionScopeEntry {
        id: "domain".into(),
        enabled: true,
        kind: crate::TlsInspectionScopeKind::Domain,
        value: "example.com".into(),
        application_script: Some("/opt/app/main.py".into()),
        ..Default::default()
    };
    assert!(domain.validate().is_err());
    domain.application_script = None;
    assert!(domain.validate().is_ok());
}
#[test]
fn threat_firewall_validation_and_canonicalization_are_bounded() {
    let config = crate::ThreatFirewallConfig {
        enabled: true,
        revision: 3,
        ips: vec!["192.0.2.1".into(), "2001:db8::1".into()],
        cidrs: vec!["198.51.100.0/24".into()],
        ipports: vec!["192.0.2.2:443".into(), "[2001:db8::2]:8443".into()],
        domains: vec!["evil.test".into()],
        domain_indicators: 2,
        forward_exceptions: Vec::new(),
    };
    assert_eq!(config.indicator_count(), 5);
    config.validate().unwrap();
    assert_eq!(
        crate::parse_threat_ipport("192.0.2.2:443").unwrap(),
        (std::net::IpAddr::from([192, 0, 2, 2]), 443)
    );
    assert_eq!(
        crate::parse_threat_ipport("[2001:db8::2]:8443").unwrap(),
        ("2001:db8::2".parse::<std::net::IpAddr>().unwrap(), 8443)
    );
    assert!(crate::parse_threat_ipport("2001:db8::2:8443").is_err());
    assert_eq!(
        crate::normalize_threat_cidr("192.0.2.129/24").unwrap(),
        "192.0.2.0/24"
    );
    assert_eq!(
        crate::normalize_threat_cidr("192.0.2.129/32").unwrap(),
        "192.0.2.129"
    );
    let canonical_host_cidr = crate::ThreatFirewallConfig {
        cidrs: vec!["192.0.2.129".into(), "2001:db8::129".into()],
        ..Default::default()
    };
    canonical_host_cidr.validate().unwrap();
    assert!(crate::normalize_threat_cidr("192.0.2.1/33").is_err());
    assert_eq!(
        crate::normalize_threat_domain("*.Example.TEST.").unwrap(),
        "example.test"
    );
    assert!(crate::normalize_threat_domain("localhost").is_err());
    let noncanonical_domain = crate::ThreatFirewallConfig {
        domains: vec!["Example.TEST".into()],
        ..Default::default()
    };
    assert!(noncanonical_domain.validate().is_err());

    let oversized = crate::ThreatFirewallConfig {
        enabled: true,
        ips: vec!["192.0.2.1".into(); crate::MAX_THREAT_FIREWALL_INDICATORS + 1],
        ..Default::default()
    };
    assert!(oversized.validate().is_err());
    let oversized_domains = crate::ThreatFirewallConfig {
        enabled: true,
        domains: vec!["evil.test".into(); crate::MAX_THREAT_FIREWALL_DOMAINS + 1],
        ..Default::default()
    };
    assert!(oversized_domains.validate().is_err());
    let long_domain = format!(
        "{}.example",
        (0..3).map(|_| "a".repeat(63)).collect::<Vec<_>>().join(".")
    );
    assert!(long_domain.len() <= 253);
    let byte_oversized_domains = crate::ThreatFirewallConfig {
        domains: vec![long_domain; 130_000],
        ..Default::default()
    };
    assert!(byte_oversized_domains.validate().is_err());
}

#[test]
fn install_path_insecure_status_fields_are_additive_and_serde_defaulted() {
    let mut value = serde_json::to_value(crate::FirewallDaemonStatus::default()).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .remove("install_path_insecure");
    let decoded: crate::FirewallDaemonStatus = serde_json::from_value(value).unwrap();
    assert!(!decoded.install_path_insecure);

    let mut forward_compatible =
        serde_json::to_value(crate::FirewallDaemonStatus::default()).unwrap();
    forward_compatible["future_additive_field"] = serde_json::Value::Bool(true);
    assert!(
        serde_json::from_value::<crate::FirewallDaemonStatus>(forward_compatible).is_ok(),
        "unknown additive status fields must remain ignorable"
    );

    let mut flagged = serde_json::to_value(crate::FirewallDaemonStatus::default()).unwrap();
    flagged["install_path_insecure"] = serde_json::Value::Bool(true);
    let decoded: crate::FirewallDaemonStatus = serde_json::from_value(flagged).unwrap();
    assert!(decoded.install_path_insecure);

    let mut daemon_status_without_field = serde_json::json!({
        "protocol_version": crate::IPC_PROTOCOL_VERSION,
        "daemon_version": "test",
        "started_unix_ms": 1,
        "uptime_seconds": 2,
        "protection": "Enabled",
        "dns": {"name": "dns", "state": "Enabled", "detail": ""},
        "firewall": {"name": "firewall", "state": "Enabled", "detail": ""},
        "pid": 123
    });
    let decoded: crate::DaemonStatus =
        serde_json::from_value(daemon_status_without_field.clone()).unwrap();
    assert!(!decoded.install_path_insecure);
    daemon_status_without_field["install_path_insecure"] = serde_json::Value::Bool(true);
    daemon_status_without_field["future_additive_field"] = serde_json::Value::Bool(true);
    let decoded: crate::DaemonStatus = serde_json::from_value(daemon_status_without_field).unwrap();
    assert!(decoded.install_path_insecure);
}

#[test]
fn pf_enforcement_status_is_additive_serde_defaulted_and_versioned() {
    let mut value = serde_json::to_value(crate::FirewallDaemonStatus::default()).unwrap();
    value.as_object_mut().unwrap().remove("pf_enforcement");
    let decoded: crate::FirewallDaemonStatus = serde_json::from_value(value).unwrap();
    assert_eq!(decoded.pf_enforcement, None);

    let mut forward_compatible =
        serde_json::to_value(crate::FirewallDaemonStatus::default()).unwrap();
    forward_compatible["pf_enforcement"] = serde_json::json!({
        "state": {"not_enforcing": "anchor_reference_missing"},
        "repair_exhausted": true,
        "future_additive_field": true
    });
    forward_compatible["future_additive_field"] = serde_json::Value::Bool(true);
    let decoded: crate::FirewallDaemonStatus = serde_json::from_value(forward_compatible).unwrap();
    assert_eq!(
        decoded.pf_enforcement,
        Some(crate::PfEnforcementStatus {
            state: crate::PfEnforcementState::NotEnforcing(
                crate::PfNotEnforcingReason::AnchorReferenceMissing
            ),
            repair_exhausted: true,
        })
    );

    let minimal_state = serde_json::json!({"state": "enforcing"});
    let decoded: crate::PfEnforcementStatus = serde_json::from_value(minimal_state).unwrap();
    assert_eq!(decoded.state, crate::PfEnforcementState::Enforcing);
    assert!(!decoded.repair_exhausted);
}

#[test]
fn threat_forward_exceptions_use_the_pinned_forwarded_source_grammar() {
    let entry =
        crate::parse_threat_forward_exception("192.0.2.0/24 | if=lan0 | mac=02:11:22:33:44:55")
            .unwrap();
    assert_eq!(entry.network.to_string(), "192.0.2.0/24");
    assert_eq!(entry.interface.as_deref(), Some("lan0"));
    assert_eq!(entry.mac_string().as_deref(), Some("02:11:22:33:44:55"));
    assert_eq!(
        entry.canonical(),
        "192.0.2.0/24 | if=lan0 | mac=02:11:22:33:44:55"
    );
    let host = crate::parse_threat_forward_exception("2001:db8::10").unwrap();
    assert_eq!(host.canonical(), "2001:db8::10");
    assert!(crate::parse_threat_forward_exception("192.0.2.10/24").is_err());
    assert!(crate::parse_threat_forward_exception("192.0.2.10 | zone=lan").is_err());
    assert!(crate::parse_threat_forward_exception("router.example").is_err());

    let config = crate::ThreatFirewallConfig {
        enabled: true,
        forward_exceptions: vec![
            "192.0.2.10".into(),
            "10.0.0.0/8 | if=lan0".into(),
            "2001:db8:2::/48 | mac=02:11:22:33:44:55".into(),
        ],
        ..Default::default()
    };
    config.validate().unwrap();

    let mut duplicated = config.clone();
    duplicated
        .forward_exceptions
        .push("192.0.2.10 | if=wan0".into());
    assert!(duplicated.validate().is_err());

    let oversized = crate::ThreatFirewallConfig {
        forward_exceptions: vec!["192.0.2.10".into(); crate::MAX_THREAT_FORWARD_EXCEPTIONS + 1],
        ..Default::default()
    };
    assert!(oversized.validate().is_err());
}

#[test]
fn lan_dns_validation_rejects_open_and_overlapping_configuration() {
    let valid = crate::LanDnsConfig {
        enabled: true,
        interface: "lan0".into(),
        listen_address: "192.0.2.1".into(),
        allowed_subnets: vec!["192.0.2.0/24".into()],
    };
    let networks = valid.validate().unwrap();
    assert_eq!(networks.len(), 1);
    let filter = valid.client_filter().unwrap();
    assert!(filter.allows("192.0.2.44".parse().unwrap()));
    assert!(!filter.allows("198.51.100.44".parse().unwrap()));
    assert!(!filter.allows("2001:db8::44".parse().unwrap()));

    for (field, value) in [
        ("interface", ""),
        ("listen_address", ""),
        ("allowed_subnets", ""),
    ] {
        let mut invalid = valid.clone();
        match field {
            "interface" => invalid.interface = value.into(),
            "listen_address" => invalid.listen_address = value.into(),
            _ => invalid.allowed_subnets.clear(),
        }
        assert!(invalid.validate().is_err(), "{field} must be explicit");
    }

    for bad_address in ["0.0.0.0", "127.0.0.1", "224.0.0.1", "fe80::1"] {
        let mut invalid = valid.clone();
        invalid.listen_address = bad_address.into();
        if bad_address == "fe80::1" {
            invalid.allowed_subnets = vec!["2001:db8::/64".into()];
        }
        assert!(
            invalid.validate().is_err(),
            "{bad_address} must be rejected"
        );
    }
    for bad_subnet in ["0.0.0.0/0", "192.0.2.10/24", "127.0.0.0/8", "2001:db8::/64"] {
        let mut invalid = valid.clone();
        invalid.allowed_subnets = vec![bad_subnet.into()];
        assert!(invalid.validate().is_err(), "{bad_subnet} must be rejected");
    }
    let mut overlap = valid.clone();
    overlap.allowed_subnets = vec!["192.0.2.0/25".into(), "192.0.2.64/26".into()];
    assert!(overlap.validate().is_err());
    let mut duplicate = valid.clone();
    duplicate.allowed_subnets.push("192.0.2.0/24".into());
    assert!(duplicate.validate().is_err());
    let mut bad_interface = valid.clone();
    bad_interface.interface = "bad name".into();
    assert!(bad_interface.validate().is_err());
}
