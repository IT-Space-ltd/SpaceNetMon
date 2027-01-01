use super::*;

fn unqualified(ipv4: &[&str], ipv6: &[&str]) -> Vec<ForwardedSourceGroup> {
    if ipv4.is_empty() && ipv6.is_empty() {
        return Vec::new();
    }
    vec![ForwardedSourceGroup {
        interface: None,
        mac: None,
        ipv4: ipv4.iter().map(|source| source.to_string()).collect(),
        ipv6: ipv6.iter().map(|source| source.to_string()).collect(),
    }]
}

#[test]
fn redirect_script_is_dual_stack_and_excludes_marked_upstream() {
    let script = render_linux_redirect_script(
        TLS_REDIRECT_TABLE,
        18080,
        0,
        &[
            PortRange::single(443),
            PortRange {
                start: 8443,
                end: 8444,
            },
        ],
        true,
        QuicRule::Disabled,
        &[],
    )
    .unwrap();
    assert!(script.contains("table inet spacenetmon_tls"));
    assert!(script.contains("meta nfproto ipv4 meta mark 0x534e544c accept"));
    assert!(script.contains("meta nfproto ipv6 meta mark 0x534e544c accept"));
    assert!(!script.contains("skuid"));
    assert!(script.contains("meta nfproto ipv4 tcp dport { 443, 8443-8444 } redirect to :18080"));
    assert!(script.contains("meta nfproto ipv6 tcp dport { 443, 8443-8444 } redirect to :18080"));
}

#[test]
fn quic_block_can_render_without_tcp_redirect() {
    let script = render_linux_redirect_script(
        TLS_REDIRECT_TABLE,
        0,
        0,
        &[],
        false,
        QuicRule::BroadBlock,
        &[],
    )
    .unwrap();
    assert!(script.contains("chain quic_output"));
    assert!(script.contains("meta nfproto ipv4 udp dport 443 counter reject"));
    assert!(script.contains("meta nfproto ipv6 udp dport 443 counter reject"));
    assert!(!script.contains("redirect to"));
}

#[test]
fn scoped_quic_classification_queues_only_long_headers() {
    let script = render_linux_redirect_script(
        TLS_REDIRECT_TABLE,
        0,
        0,
        &[],
        false,
        QuicRule::Classify {
            queue_num: 104,
            fail_open: false,
        },
        &unqualified(&["192.0.2.10"], &["2001:db8:2::/48"]),
    )
    .unwrap();
    assert!(
        script.contains(
            "meta nfproto ipv4 udp dport 443 @th,64,8 & 0xc0 == 0xc0 counter queue num 104"
        )
    );
    assert!(!script.contains("bypass"));
    assert!(script.contains(
            "meta nfproto ipv4 ip saddr { 192.0.2.10 } udp dport 443 @th,64,8 & 0xc0 == 0xc0 counter queue num 104"
        ));
    assert!(script.contains(
            "meta nfproto ipv6 ip6 saddr { 2001:db8:2::/48 } udp dport 443 @th,64,8 & 0xc0 == 0xc0 counter queue num 104"
        ));
    // Short-header packets of established flows must not be queued.
    assert!(!script.contains("udp dport 443 counter reject"));
    // Fail-open mode adds the kernel bypass flag.
    let script = render_linux_redirect_script(
        TLS_REDIRECT_TABLE,
        0,
        0,
        &[],
        false,
        QuicRule::Classify {
            queue_num: 104,
            fail_open: true,
        },
        &[],
    )
    .unwrap();
    assert!(script.contains("queue num 104 bypass"));
}

#[test]
fn lan_udp443_fallback_renders_only_exact_private_proxy_sources() {
    let mut config = TlsInspectionConfig::default();
    config.lan_proxy.enabled = true;
    config.lan_proxy.block_udp443_fallback = true;
    config.lan_proxy.exposure_acknowledged = true;
    config.lan_proxy.bindings = vec![
        snm_core::TlsLanProxyBinding {
            interface: "lan0".into(),
            address: "192.168.10.1".into(),
        },
        snm_core::TlsLanProxyBinding {
            interface: "lan0".into(),
            address: "fd00:ab::1".into(),
        },
    ];
    config.lan_proxy.allowed_sources = vec![
        "192.168.10.0/24".into(),
        "10.20.30.40".into(),
        "fd00:ab::/64".into(),
    ];
    config.validate().unwrap();
    let sources = lan_udp443_source_expressions(&config).unwrap();
    assert_eq!(
        sources,
        (
            vec!["10.20.30.40".to_string(), "192.168.10.0/24".to_string()],
            vec!["fd00:ab::/64".to_string()]
        )
    );
    let input_rules = lan_proxy_input_rules(&config).unwrap();
    let script = render_linux_redirect_script_with_lan_udp443(LinuxRedirectRenderRequest {
        table: TLS_REDIRECT_TABLE,
        proxy_port: 0,
        forwarded_proxy_port: 0,
        ranges: &[],
        redirect_tcp: false,
        quic: QuicRule::Disabled,
        forwarded_groups: &[],
        lan_input: &input_rules,
        lan_udp443_sources: &sources,
    })
    .unwrap();
    assert!(script.contains("chain lan_proxy_input"));
    assert!(script.contains(
            "meta nfproto ipv4 ip daddr { 192.168.10.1 } ip saddr != { 10.20.30.40, 192.168.10.0/24 } tcp dport 18081 counter drop"
        ));
    assert!(script.contains(
            "meta nfproto ipv6 ip6 daddr { fd00:ab::1 } ip6 saddr != { fd00:ab::/64 } tcp dport 18081 counter drop"
        ));
    assert!(script.contains("chain lan_udp443_forward"));
    assert!(script.contains("type filter hook forward priority 0"));
    assert!(script.contains(
        "meta nfproto ipv4 ip saddr { 10.20.30.40, 192.168.10.0/24 } udp dport 443 counter reject"
    ));
    assert!(
        script
            .contains("meta nfproto ipv6 ip6 saddr { fd00:ab::/64 } udp dport 443 counter reject")
    );
    assert!(!script.contains("meta nfproto ipv4 udp dport 443 counter reject"));
    assert!(!script.contains("0.0.0.0/0"));

    config.lan_proxy.block_udp443_fallback = false;
    assert_eq!(
        lan_udp443_source_expressions(&config).unwrap(),
        (Vec::new(), Vec::new())
    );
}

#[test]
fn forwarded_device_script_redirects_only_configured_sources() {
    let script = render_linux_redirect_script(
        TLS_REDIRECT_TABLE,
        18080,
        18081,
        &[PortRange::single(443)],
        true,
        QuicRule::BroadBlock,
        &unqualified(&["192.0.2.10", "198.51.100.0/24"], &["2001:db8:2::/48"]),
    )
    .unwrap();
    assert!(script.contains("type nat hook prerouting priority -100"));
    assert!(script.contains(
            "meta nfproto ipv4 ip saddr { 192.0.2.10, 198.51.100.0/24 } tcp dport { 443 } redirect to :18081"
        ));
    assert!(script.contains(
        "meta nfproto ipv6 ip6 saddr { 2001:db8:2::/48 } tcp dport { 443 } redirect to :18081"
    ));
    assert!(script.contains("type filter hook input priority 0"));
    assert!(script.contains(
        "meta nfproto ipv4 ip saddr { 192.0.2.10, 198.51.100.0/24 } tcp dport 18081 accept"
    ));
    assert!(script.contains("meta nfproto ipv4 tcp dport 18081 drop"));
    assert!(
        script.contains("meta nfproto ipv6 ip6 saddr { 2001:db8:2::/48 } tcp dport 18081 accept")
    );
    assert!(script.contains("meta nfproto ipv6 tcp dport 18081 drop"));
    assert!(script.contains("type filter hook forward priority 0"));
    assert!(script.contains(
        "meta nfproto ipv4 ip saddr { 192.0.2.10, 198.51.100.0/24 } udp dport 443 counter reject"
    ));
    assert!(
        script.contains(
            "meta nfproto ipv6 ip6 saddr { 2001:db8:2::/48 } udp dport 443 counter reject"
        )
    );
}

#[test]
fn transparent_redirect_rejects_unbounded_ports() {
    let mut config = TlsInspectionConfig::default();
    config.scope.push(snm_core::TlsInspectionScopeEntry {
        id: "all".into(),
        enabled: true,
        kind: snm_core::TlsInspectionScopeKind::Domain,
        value: "example.com".into(),
        ..Default::default()
    });
    assert!(port_ranges_for_redirect(&config).is_err());
}
#[test]
fn transparent_redirect_includes_explicitly_ported_application_scopes() {
    let mut config = TlsInspectionConfig::default();
    config.scope.push(snm_core::TlsInspectionScopeEntry {
        id: "app".into(),
        enabled: true,
        kind: snm_core::TlsInspectionScopeKind::Application,
        value: "/usr/bin/example".into(),
        ports: vec![PortRange::single(443)],
        ..Default::default()
    });
    assert_eq!(
        port_ranges_for_redirect(&config).unwrap(),
        vec![PortRange::single(443)]
    );
}

#[test]
fn forwarded_device_entries_group_by_identity_pins() {
    let config = TlsInspectionConfig {
        forwarded_devices: vec![
            "192.0.2.10 | if=lan0 | mac=02:00:00:00:00:10".into(),
            "192.0.2.11 | if=lan0 | mac=02:00:00:00:00:10".into(),
            "192.0.2.12 | mac=02:00:00:00:00:10".into(),
            "2001:db8:2::/48 | if=lan0".into(),
            "198.51.100.7".into(),
        ],
        ..Default::default()
    };
    let groups = forwarded_source_groups(&config).unwrap();
    assert_eq!(groups.len(), 4);
    let find = |interface: Option<&str>, mac: Option<&str>| {
        groups
            .iter()
            .find(|group| group.interface.as_deref() == interface && group.mac.as_deref() == mac)
            .expect("forwarded source group")
    };
    // Entries with identical qualifier pairs collapse into one set.
    let pinned = find(Some("lan0"), Some("02:00:00:00:00:10"));
    assert_eq!(pinned.ipv4, vec!["192.0.2.10", "192.0.2.11"]);
    assert!(pinned.ipv6.is_empty());
    assert_eq!(
        find(None, Some("02:00:00:00:00:10")).ipv4,
        vec!["192.0.2.12"]
    );
    assert_eq!(find(Some("lan0"), None).ipv6, vec!["2001:db8:2::/48"]);
    // Unqualified entries keep source-address-only matching.
    assert_eq!(find(None, None).ipv4, vec!["198.51.100.7"]);
}

#[test]
fn forwarded_device_script_enforces_interface_and_mac_pins() {
    let groups = [
        ForwardedSourceGroup {
            interface: Some("lan0".into()),
            mac: Some("02:00:00:00:00:10".into()),
            ipv4: vec!["192.0.2.10".into()],
            ipv6: vec![],
        },
        ForwardedSourceGroup {
            interface: Some("uplink".into()),
            mac: None,
            ipv4: vec![],
            ipv6: vec!["2001:db8:2::/48".into()],
        },
        ForwardedSourceGroup {
            interface: None,
            mac: None,
            ipv4: vec!["198.51.100.7".into()],
            ipv6: vec![],
        },
    ];
    let script = render_linux_redirect_script(
        TLS_REDIRECT_TABLE,
        18080,
        18081,
        &[PortRange::single(443)],
        true,
        QuicRule::Classify {
            queue_num: 104,
            fail_open: true,
        },
        &groups,
    )
    .unwrap();
    // NAT prerouting pins the interface and the on-link source MAC.
    assert!(script.contains(
            "meta nfproto ipv4 meta iifname \"lan0\" ether saddr 02:00:00:00:00:10 ip saddr { 192.0.2.10 } tcp dport { 443 } redirect to :18081"
        ));
    assert!(script.contains(
            "meta nfproto ipv6 meta iifname \"uplink\" ip6 saddr { 2001:db8:2::/48 } tcp dport { 443 } redirect to :18081"
        ));
    assert!(script.contains(
        "meta nfproto ipv4 ip saddr { 198.51.100.7 } tcp dport { 443 } redirect to :18081"
    ));
    // The wildcard-listener input guard uses the same pins before the
    // per-family drop, so a wrong-path source cannot reach the port.
    assert!(script.contains(
            "meta nfproto ipv4 meta iifname \"lan0\" ether saddr 02:00:00:00:00:10 ip saddr { 192.0.2.10 } tcp dport 18081 accept"
        ));
    assert!(script.contains("meta nfproto ipv4 tcp dport 18081 drop"));
    assert!(script.contains("meta nfproto ipv6 tcp dport 18081 drop"));
    // QUIC/HTTP3 forwarded gating honors the same pins.
    assert!(script.contains(
            "meta nfproto ipv4 meta iifname \"lan0\" ether saddr 02:00:00:00:00:10 ip saddr { 192.0.2.10 } udp dport 443 @th,64,8 & 0xc0 == 0xc0 counter queue num 104 bypass"
        ));
    assert!(script.contains(
            "meta nfproto ipv6 meta iifname \"uplink\" ip6 saddr { 2001:db8:2::/48 } udp dport 443 @th,64,8 & 0xc0 == 0xc0 counter queue num 104 bypass"
        ));
}

#[test]
fn redirect_port_ranges_deduplicate_sort_and_fail_closed_on_invalid_scope_shapes() {
    let mut config = TlsInspectionConfig::default();
    for (id, enabled, start, end) in [
        ("disabled", false, 1u16, 1u16),
        ("wide", true, 8443u16, 8444u16),
        ("https-a", true, 443u16, 443u16),
        ("https-b", true, 443u16, 443u16),
    ] {
        config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: id.into(),
            enabled,
            kind: snm_core::TlsInspectionScopeKind::Domain,
            action: snm_core::TlsInspectionAction::Inspect,
            value: format!("{id}.example"),
            ports: vec![snm_core::PortRange { start, end }],
            ..Default::default()
        });
    }
    assert_eq!(
        port_ranges_for_redirect(&config).unwrap(),
        vec![
            snm_core::PortRange::single(443),
            snm_core::PortRange {
                start: 8443,
                end: 8444
            },
        ]
    );
    config.scope[1].ports.clear();
    assert!(
        port_ranges_for_redirect(&config)
            .unwrap_err()
            .contains("requires explicit TCP port ranges")
    );
}

#[test]
fn lan_input_rule_rendering_rejects_non_ip_bindings_explicitly() {
    let mut config = TlsInspectionConfig::default();
    config.lan_proxy.enabled = true;
    config.lan_proxy.bindings = vec![snm_core::TlsLanProxyBinding {
        interface: "lan0".into(),
        address: "not-an-ip".into(),
    }];
    assert!(
        lan_proxy_input_rules(&config)
            .unwrap_err()
            .contains("invalid LAN explicit proxy binding address")
    );
}
