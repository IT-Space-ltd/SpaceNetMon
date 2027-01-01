use snm_core::{
    DaemonConfig, DnsBypassConfig, EncryptedDnsProtocol, FeatureState, FirewallInputPolicy,
    FirewallMode, FirewallPromptDecision, FirewallRule, ForwardedDeviceMatchBy,
    ForwardedDeviceRule, ForwardedDeviceRuleAction, ForwardedDeviceRuleDirection,
    ForwardedDeviceRuleExpiry, ForwardingPolicy, ForwardingZone, PortRange, PromptDuration,
    RuleAction, RulePriority, ThreatFirewallConfig, ThreatIndicatorIndex, TlsApplicationIdentity,
    TlsInspectionAction, TlsInspectionConfig, TlsInspectionScopeEntry, TlsInspectionScopeKind,
    TlsInspectionStatus, TlsLanProxyBinding, TlsLanProxyConfig,
    builtin_firewall_rule_group_definitions, builtin_firewall_rule_groups,
    builtin_group_catalog_entries, builtin_service_rule_seeds, cloudflare_encrypted_dns_servers,
    hex_lower, ordered_firewall_rules, parse_threat_ipport, parse_tls_lan_proxy_binding_text,
    parse_tls_lan_proxy_source, quad9_encrypted_dns_servers, shadowed_forwarded_device_rule_ids,
    tls_domain_matches, tls_lan_proxy_ip_is_private, tls_never_intercept_matches, tls_scope_action,
    tls_scope_covers_port, tls_scope_entry_matches,
};

const TEST_SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn small_domain_helpers_and_encrypted_dns_defaults_are_explicit() {
    assert_eq!(hex_lower([0x00, 0x5a, 0xff]), "005aff");
    assert_eq!(FeatureState::Disabled.label(), "disabled");
    assert_eq!(FeatureState::Enabled.label(), "enabled");
    assert_eq!(FeatureState::Degraded("detail".into()).label(), "degraded");
    assert_eq!(FeatureState::Failed("detail".into()).label(), "failed");
    assert_eq!(EncryptedDnsProtocol::Tls.as_str(), "tls");
    assert_eq!(EncryptedDnsProtocol::Https.as_str(), "https");

    let cloudflare = cloudflare_encrypted_dns_servers();
    assert_eq!(cloudflare.len(), 2);
    assert_eq!(cloudflare[0].server_name, "cloudflare-dns.com");
    assert_eq!(cloudflare[0].address.to_string(), "1.1.1.1:853");
    assert_eq!(cloudflare[0].path, "/dns-query");
    let quad9 = quad9_encrypted_dns_servers();
    assert_eq!(quad9.len(), 2);
    assert_eq!(quad9[0].server_name, "dns.quad9.net");
    assert_eq!(quad9[0].address.to_string(), "9.9.9.9:853");

    let config = snm_core::EncryptedDnsConfig::default();
    assert!(!config.enabled);
    assert_eq!(config.protocol, EncryptedDnsProtocol::Tls);
    assert_eq!(config.servers.len(), 2);
    assert_eq!(config.servers[0].server_name, "cloudflare-dns.com");
    assert_eq!(config.failover_timeout_ms, 1800);
    assert_eq!(
        config.exceptions,
        vec!["local", "lan", "home.arpa", "internal", "corp"]
    );
    assert!(!config.allow_plain_fallback);
}

#[test]
fn firewall_enums_prompt_decisions_and_compatibility_defaults_are_behavioral() {
    assert_eq!(FirewallInputPolicy::AllowAll.as_str(), "allow_all");
    assert_eq!(FirewallInputPolicy::Drop.as_str(), "drop");
    assert_eq!(FirewallInputPolicy::Reject.as_str(), "reject");
    assert_eq!(FirewallMode::Ask.as_str(), "ask");
    assert_eq!(FirewallMode::SilentAllow.as_str(), "silent_allow");
    assert_eq!(FirewallMode::SilentDeny.as_str(), "silent_deny");
    assert_eq!(FirewallMode::parse("prompt").unwrap(), FirewallMode::Ask);
    assert_eq!(
        FirewallMode::parse("silent_deny").unwrap(),
        FirewallMode::SilentDeny
    );
    assert!(FirewallMode::parse("observe").is_err());
    assert_eq!(ForwardingPolicy::Accept.as_str(), "accept");
    assert_eq!(ForwardingPolicy::Drop.as_str(), "drop");
    assert_eq!(ForwardingPolicy::Reject.as_str(), "reject");
    assert_eq!(
        ForwardingPolicy::parse("allow_all").unwrap(),
        ForwardingPolicy::Accept
    );
    assert!(ForwardingPolicy::parse("forward").is_err());

    assert_eq!(PromptDuration::FiveMinutes.seconds(), Some(300));
    assert_eq!(PromptDuration::OneHour.seconds(), Some(3600));
    assert_eq!(PromptDuration::Forever.seconds(), None);
    let decision = FirewallPromptDecision::once(true);
    assert!(decision.allow);
    assert_eq!(decision.duration, PromptDuration::Once);
    assert_eq!(decision.group, "User rules");
    let denied = FirewallPromptDecision::default();
    assert!(!denied.allow);
    assert_eq!(denied.group, "User rules");

    let status_json = serde_json::json!({
        "enabled": false,
        "active": false,
        "backend": "test",
        "input_policy": "allow_all",
        "rule_count": 0,
        "inbound_service_count": 0,
        "pending_confirmation": false,
        "pending_seconds_remaining": 0,
        "last_error": ""
    });
    let status: snm_core::FirewallDaemonStatus =
        serde_json::from_value(status_json).expect("old daemon status remains compatible");
    assert!(status.prompt_fail_open);
    assert_eq!(
        status.prompt_timeout_seconds,
        snm_core::default_prompt_timeout_seconds()
    );

    let blocked_json = serde_json::json!({
        "id": "blocked-1",
        "time_unix_ms": 1,
        "process_name": "client",
        "destination": "198.51.100.10",
        "protocol": "tcp",
        "reason": "rule",
        "decision_source": "test"
    });
    let blocked: snm_core::FirewallBlockedConnection =
        serde_json::from_value(blocked_json).expect("old blocked rows remain compatible");
    assert_eq!(blocked.count, 1);
    assert_eq!(blocked.direction, "outbound");

    let daemon_config = DaemonConfig::default();
    assert_eq!(daemon_config.schema_version, snm_core::DAEMON_CONFIG_SCHEMA);
    assert!(!daemon_config.protection_enabled);
    assert!(daemon_config.authorized_unix_uids.is_empty());
    assert!(daemon_config.authorized_windows_sids.is_empty());
}

#[test]
fn threat_ipport_errors_dns_bypass_validation_and_covering_index_are_exact() {
    assert_eq!(
        parse_threat_ipport("192.0.2.10:443").unwrap(),
        ("192.0.2.10".parse().unwrap(), 443)
    );
    assert_eq!(
        parse_threat_ipport("[2001:db8::10]:853").unwrap(),
        ("2001:db8::10".parse().unwrap(), 853)
    );
    for value in [
        "[2001:db8::10",
        "[not-an-ip]:443",
        "[2001:db8::10]:https",
        "192.0.2.10",
        "999.0.0.1:443",
        "192.0.2.10:https",
    ] {
        assert!(
            parse_threat_ipport(value).is_err(),
            "invalid indicator {value:?} must be rejected"
        );
    }
    assert!(parse_threat_ipport("2001:db8::10:443").is_err());

    let threat = ThreatFirewallConfig {
        ips: vec!["192.0.2.10".into(), "not-an-ip".into()],
        cidrs: vec!["192.0.2.0/24".into(), "2001:db8::/32".into()],
        ipports: vec!["192.0.2.10:443".into(), "[2001:db8::10]:853".into()],
        ..Default::default()
    };
    let index = ThreatIndicatorIndex::build(&threat);
    let v4 = index.covering("192.0.2.10".parse().unwrap(), 443);
    assert_eq!(
        v4,
        vec![
            ("ipport", "192.0.2.10:443".to_string()),
            ("ip", "192.0.2.10".to_string()),
            ("cidr", "192.0.2.0/24".to_string()),
        ]
    );
    let without_port = index.covering("192.0.2.10".parse().unwrap(), 0);
    assert_eq!(without_port[0].0, "ip");
    assert!(!without_port.iter().any(|(kind, _)| *kind == "ipport"));
    let v6 = index.covering("2001:db8::10".parse().unwrap(), 853);
    assert_eq!(v6[0], ("ipport", "[2001:db8::10]:853".to_string()));
    assert!(
        v6.iter()
            .any(|(kind, value)| *kind == "cidr" && value == "2001:db8::/32")
    );
    assert!(
        index
            .covering("198.51.100.10".parse().unwrap(), 443)
            .is_empty()
    );

    let mut bypass: DnsBypassConfig = serde_json::from_str("{}").unwrap();
    assert!(!bypass.enabled);
    assert!(bypass.block_public_doh);
    bypass.exceptions = vec!["192.0.2.1".into(), "192.0.2.0/24".into()];
    bypass.validate().unwrap();
    bypass.exceptions = vec!["192.0.2.1/24".into()];
    assert!(bypass.validate().unwrap_err().contains("not canonical"));
    bypass.exceptions = vec!["0.0.0.0/0".into()];
    assert!(bypass.validate().unwrap_err().contains("every destination"));
    bypass.exceptions = vec!["192.0.2.1".into(); snm_core::MAX_DNS_BYPASS_EXCEPTIONS + 1];
    assert!(bypass.validate().unwrap_err().contains("at most"));
}

fn forwarded_rule(id: &str) -> ForwardedDeviceRule {
    ForwardedDeviceRule {
        id: id.into(),
        device_ref: "device-1".into(),
        label: "Test device".into(),
        device_ips: vec!["10.10.0.20".into()],
        match_by: ForwardedDeviceMatchBy::Ip,
        direction: ForwardedDeviceRuleDirection::From,
        action: ForwardedDeviceRuleAction::Drop,
        group: "Devices".into(),
        enabled: true,
        ..Default::default()
    }
}

#[test]
fn forwarded_device_helpers_normalization_and_shadowing_are_deterministic() {
    assert_eq!(ForwardedDeviceMatchBy::Ip.as_str(), "ip");
    assert_eq!(ForwardedDeviceMatchBy::Mac.as_str(), "mac");
    assert_eq!(ForwardedDeviceRuleDirection::From.as_str(), "from");
    assert_eq!(ForwardedDeviceRuleDirection::To.as_str(), "to");
    assert_eq!(ForwardedDeviceRuleDirection::Both.as_str(), "both");
    assert!(ForwardedDeviceRuleDirection::From.includes_from());
    assert!(!ForwardedDeviceRuleDirection::From.includes_to());
    assert!(!ForwardedDeviceRuleDirection::To.includes_from());
    assert!(ForwardedDeviceRuleDirection::To.includes_to());
    assert!(ForwardedDeviceRuleDirection::Both.includes_from());
    assert!(ForwardedDeviceRuleDirection::Both.includes_to());
    assert_eq!(ForwardedDeviceRuleAction::Allow.as_str(), "allow");
    assert_eq!(ForwardedDeviceRuleAction::Drop.as_str(), "drop");
    assert_eq!(ForwardedDeviceRuleAction::Reject.as_str(), "reject");
    assert!(!ForwardedDeviceRuleExpiry::Never.expired(u64::MAX));
    assert!(!ForwardedDeviceRuleExpiry::UntilReboot.expired(u64::MAX));
    assert!(ForwardedDeviceRuleExpiry::At { unix_ms: 10 }.expired(10));
    assert!(!ForwardedDeviceRuleExpiry::At { unix_ms: 11 }.expired(10));

    let mut normalized = forwarded_rule("normalize-me");
    normalized.device_mac = Some("00-11-22-33-44-55".into());
    normalized.device_ips = vec![
        "2001:0db8:0000:0000:0000:0000:0000:0001".into(),
        "2001:db8::1".into(),
        "not-an-ip".into(),
        " ".into(),
    ];
    normalized.destination = Some(" ANY ".into());
    normalized.protocol = Some(" ANY ".into());
    normalized.interface = Some(" lan0 ".into());
    normalized.zone_id = None;
    normalized.group = " ".into();
    normalized.normalize();
    assert_eq!(normalized.device_mac.as_deref(), Some("00:11:22:33:44:55"));
    assert_eq!(normalized.device_ips, vec!["2001:db8::1", "not-an-ip"]);
    assert_eq!(normalized.destination, None);
    assert_eq!(normalized.protocol, None);
    assert_eq!(normalized.interface.as_deref(), Some("lan0"));
    assert_eq!(normalized.zone_id, None);
    assert_eq!(normalized.group, "Devices");
    assert!(
        normalized
            .validate()
            .unwrap_err()
            .contains("invalid device IP snapshot")
    );

    let mut zone_normalized = forwarded_rule("zone-normalize-me");
    zone_normalized.interface = None;
    zone_normalized.zone_id = Some(" lan-zone ".into());
    zone_normalized.normalize();
    assert_eq!(zone_normalized.zone_id.as_deref(), Some("lan-zone"));
    zone_normalized.validate().unwrap();

    let mut invalid_destination = forwarded_rule("bad-destination");
    invalid_destination.destination = Some("not-a-network".into());
    assert!(
        invalid_destination
            .validate()
            .unwrap_err()
            .contains("invalid destination")
    );

    let mut mac_rule = forwarded_rule("mac-rule");
    mac_rule.match_by = ForwardedDeviceMatchBy::Mac;
    mac_rule.direction = ForwardedDeviceRuleDirection::Both;
    assert!(mac_rule.is_mac_matched());
    assert!(mac_rule.needs_device_address_set());
    mac_rule.direction = ForwardedDeviceRuleDirection::From;
    assert!(!mac_rule.needs_device_address_set());
    mac_rule.match_by = ForwardedDeviceMatchBy::Ip;
    assert!(!mac_rule.is_mac_matched());

    let zones = vec![ForwardingZone {
        id: "home".into(),
        name: "Home LAN".into(),
        enabled: true,
        interfaces: vec!["lan0".into()],
        note: String::new(),
    }];
    let mut upper = forwarded_rule("upper");
    upper.direction = ForwardedDeviceRuleDirection::Both;
    upper.zone_id = Some("home".into());
    upper.interface = None;
    upper.destination = Some("198.51.100.0/24".into());
    upper.protocol = Some("tcp".into());
    upper.remote_ports = vec![PortRange {
        start: 1,
        end: 1024,
    }];
    let mut lower = forwarded_rule("lower");
    lower.direction = ForwardedDeviceRuleDirection::From;
    lower.zone_id = None;
    lower.interface = Some("lan0".into());
    lower.destination = Some("198.51.100.0/25".into());
    lower.protocol = Some("tcp".into());
    lower.remote_ports = vec![PortRange {
        start: 80,
        end: 443,
    }];
    assert_eq!(
        shadowed_forwarded_device_rule_ids(&[upper.clone(), lower.clone()], &zones),
        vec!["lower".to_string()]
    );

    let mut unshadowed = lower;
    unshadowed.remote_ports = vec![PortRange {
        start: 8080,
        end: 8080,
    }];
    assert!(shadowed_forwarded_device_rule_ids(&[upper, unshadowed], &zones).is_empty());
}

fn firewall_rule(id: &str) -> FirewallRule {
    FirewallRule {
        id: id.into(),
        enabled: true,
        ..Default::default()
    }
}

#[test]
fn builtin_groups_service_seeds_and_rule_ordering_match_the_documented_contract() {
    let definitions = builtin_firewall_rule_group_definitions();
    assert_eq!(definitions.len(), 4);
    assert_eq!(definitions[0].name, "Essentials");
    assert!(definitions[0].protected);
    assert!(
        definitions
            .iter()
            .all(|group| group.enabled && group.built_in)
    );
    let offered = builtin_firewall_rule_groups();
    assert!(offered.contains(&"Essentials"));
    assert!(offered.contains(&"User rules"));

    let linux_updates = builtin_service_rule_seeds("linux");
    assert!(!linux_updates.is_empty());
    assert!(linux_updates.iter().all(|seed| seed.os == "linux"));
    assert!(
        linux_updates
            .iter()
            .any(|seed| seed.domain == "*.security.ubuntu.com" && seed.ports == &[80, 443])
    );
    assert!(builtin_service_rule_seeds("plan9").is_empty());
    let catalog_entries = builtin_group_catalog_entries("linux", "System updates");
    assert!(catalog_entries.contains(&"ubuntu-package-updates"));
    assert!(catalog_entries.contains(&"debian-package-updates"));
    assert!(catalog_entries.contains(&"fedora-package-updates"));
    let mut deduplicated = catalog_entries.clone();
    deduplicated.dedup();
    assert_eq!(catalog_entries, deduplicated);

    let mut program_narrow = firewall_rule("program-narrow");
    program_narrow.priority = RulePriority::High;
    program_narrow.remote_host = Some("192.0.2.10".into());
    program_narrow.program = Some("/usr/bin/client".into());
    program_narrow.remote_ports = vec![PortRange {
        start: 80,
        end: 100,
    }];
    program_narrow.remote_port = Some(443);
    program_narrow.protocol = Some("tcp".into());
    program_narrow.action = RuleAction::Block;

    let mut exact_block = firewall_rule("exact-block");
    exact_block.priority = RulePriority::High;
    exact_block.remote_host = Some("192.0.2.10".into());
    exact_block.action = RuleAction::Block;

    let mut exact_allow = firewall_rule("exact-allow");
    exact_allow.priority = RulePriority::High;
    exact_allow.remote_host = Some("192.0.2.10".into());
    exact_allow.action = RuleAction::Allow;

    let mut cidr = firewall_rule("cidr");
    cidr.priority = RulePriority::High;
    cidr.remote_host = Some("192.0.2.0/24".into());
    cidr.action = RuleAction::Block;

    let mut any_destination = firewall_rule("any-destination");
    any_destination.priority = RulePriority::High;
    any_destination.action = RuleAction::Block;

    let rules = vec![
        any_destination,
        cidr,
        exact_allow,
        exact_block,
        program_narrow,
    ];
    let ordered = ordered_firewall_rules(&rules);
    assert_eq!(
        ordered
            .iter()
            .map(|rule| rule.id.as_str())
            .collect::<Vec<_>>(),
        vec![
            "program-narrow",
            "exact-block",
            "exact-allow",
            "cidr",
            "any-destination"
        ]
    );
}

#[test]
fn lan_dns_invalid_listen_address_is_a_validation_error_not_a_listener() {
    let mut config = snm_core::LanDnsConfig {
        enabled: true,
        interface: "lan0".into(),
        listen_address: "not-an-ip".into(),
        allowed_subnets: vec!["192.0.2.0/24".into()],
    };
    let error = config.validate().unwrap_err();
    assert!(error.contains("exact IPv4 or IPv6 address"));

    config.listen_address = "192.0.2.1".into();
    let networks = config.validate().unwrap();
    assert_eq!(networks.len(), 1);
    let filter = config.client_filter().unwrap();
    assert!(filter.allows("192.0.2.44".parse().unwrap()));
    assert!(!filter.allows("198.51.100.44".parse().unwrap()));
}

#[test]
fn tls_lan_proxy_sources_bindings_and_config_are_private_and_canonical() {
    assert!(tls_lan_proxy_ip_is_private("192.168.1.20".parse().unwrap()));
    assert!(tls_lan_proxy_ip_is_private("169.254.1.20".parse().unwrap()));
    assert!(tls_lan_proxy_ip_is_private("fd00::20".parse().unwrap()));
    assert!(!tls_lan_proxy_ip_is_private("192.0.2.20".parse().unwrap()));
    assert!(!tls_lan_proxy_ip_is_private("127.0.0.1".parse().unwrap()));

    assert_eq!(
        parse_tls_lan_proxy_source("192.168.2.0/24")
            .unwrap()
            .to_string(),
        "192.168.2.0/24"
    );
    assert_eq!(
        snm_core::canonical_tls_lan_proxy_source("192.168.2.34").unwrap(),
        "192.168.2.34"
    );
    assert_eq!(
        snm_core::canonical_tls_lan_proxy_source("192.168.2.0/24").unwrap(),
        "192.168.2.0/24"
    );
    assert!(parse_tls_lan_proxy_source("192.168.2.1/24").is_err());
    assert!(parse_tls_lan_proxy_source("192.0.2.0/24").is_err());
    assert!(parse_tls_lan_proxy_source("router.example").is_err());

    let binding = parse_tls_lan_proxy_binding_text(" lan0 = 192.168.2.2 ").unwrap();
    assert_eq!(binding.interface, "lan0");
    assert_eq!(binding.address, "192.168.2.2");
    assert!(parse_tls_lan_proxy_binding_text("missing-separator").is_err());
    assert!(parse_tls_lan_proxy_binding_text("lan0=not-an-ip").is_err());
    assert!(parse_tls_lan_proxy_binding_text("lan0=192.0.2.2").is_err());

    let mut config = TlsLanProxyConfig {
        enabled: true,
        bindings: vec![TlsLanProxyBinding {
            interface: " lan0 ".into(),
            address: " 192.168.2.2 ".into(),
        }],
        allowed_sources: vec![" 192.168.2.0/24 ".into()],
        exposure_acknowledged: true,
        ..Default::default()
    };
    config.canonicalize().unwrap();
    assert_eq!(config.bindings[0].interface, "lan0");
    assert_eq!(config.bindings[0].address, "192.168.2.2");
    assert_eq!(config.allowed_sources, vec!["192.168.2.0/24"]);
    config.validate().unwrap();

    let mut invalid = config.clone();
    invalid.bindings[0].address = "not-an-ip".into();
    assert!(
        invalid
            .canonicalize()
            .unwrap_err()
            .contains("exact IPv4/IPv6")
    );
    let mut unacknowledged = config;
    unacknowledged.exposure_acknowledged = false;
    assert!(unacknowledged.validate().is_err());
}

fn domain_scope(id: &str, action: TlsInspectionAction, domain: &str) -> TlsInspectionScopeEntry {
    TlsInspectionScopeEntry {
        id: id.into(),
        enabled: true,
        kind: TlsInspectionScopeKind::Domain,
        action,
        value: domain.into(),
        ports: vec![PortRange {
            start: 443,
            end: 443,
        }],
        ..Default::default()
    }
}

#[test]
fn tls_defaults_never_intercept_and_scope_resolution_have_exact_precedence() {
    let defaults = TlsInspectionConfig::default();
    assert!(!defaults.enabled);
    assert!(!defaults.fail_closed);
    assert_eq!(defaults.proxy_port, snm_core::default_tls_proxy_port());
    assert_eq!(
        defaults.lan_proxy.port,
        snm_core::default_tls_lan_proxy_port()
    );
    assert!(!defaults.lan_proxy.enabled);
    assert!(defaults.scope.is_empty());

    let mut config = TlsInspectionConfig {
        extra_never_intercept: vec!["*.Example.COM.".into()],
        ..Default::default()
    };
    let effective = config.effective_never_intercept();
    assert!(effective.contains(&"paypal.com".to_string()));
    assert!(effective.contains(&"example.com".to_string()));
    assert_eq!(
        effective
            .iter()
            .filter(|domain| *domain == "example.com")
            .count(),
        1
    );
    config.expert_never_intercept_override = true;
    config.removed_default_never_intercept = vec!["PayPal.COM.".into()];
    let overridden = config.effective_never_intercept();
    assert!(!overridden.contains(&"paypal.com".to_string()));

    assert!(tls_domain_matches("*.Example.COM.", "WWW.EXAMPLE.COM."));
    assert!(tls_domain_matches("example.com", "example.com"));
    assert!(!tls_domain_matches("example.com", "badexample.com"));
    assert!(tls_never_intercept_matches(
        "deep.example.com",
        &["example.com".to_string()]
    ));
    assert!(!tls_never_intercept_matches(
        "example.org",
        &["example.com".to_string()]
    ));

    let pass = domain_scope(
        "pass-example",
        TlsInspectionAction::PassThrough,
        "example.com",
    );
    let block = domain_scope(
        "block-example",
        TlsInspectionAction::Block,
        "blocked.example",
    );
    let app = TlsInspectionScopeEntry {
        id: "python-app".into(),
        enabled: true,
        kind: TlsInspectionScopeKind::Application,
        action: TlsInspectionAction::Inspect,
        value: "/usr/bin/python3".into(),
        application_script: Some("/opt/app.py".into()),
        application_script_sha256: Some(TEST_SHA256.into()),
        application_sha256: Some(TEST_SHA256.into()),
        ports: vec![PortRange {
            start: 443,
            end: 443,
        }],
        note: String::new(),
    };
    config.scope = vec![pass, block, app];
    config.validate().unwrap();
    assert!(tls_scope_covers_port(&config, 443));
    assert!(!tls_scope_covers_port(&config, 80));
    assert_eq!(
        tls_scope_action(&config, "blocked.example", 443, None),
        TlsInspectionAction::Block
    );
    assert_eq!(
        tls_scope_action(&config, "www.example.com", 443, None),
        TlsInspectionAction::PassThrough
    );
    assert_eq!(
        tls_scope_action(&config, "unscoped.example", 443, None),
        TlsInspectionAction::PassThrough
    );

    let identity = TlsApplicationIdentity {
        executable_path: "/usr/bin/python3".into(),
        script_path: Some("/opt/app.py".into()),
        executable_sha256: Some(TEST_SHA256.to_ascii_uppercase()),
        script_sha256: Some(TEST_SHA256.to_ascii_uppercase()),
    };
    let app_entry = config
        .scope
        .last()
        .expect("application scope is present")
        .clone();
    assert!(tls_scope_entry_matches(
        &app_entry,
        "unrelated.example",
        443,
        Some(&identity)
    ));
    assert!(!tls_scope_entry_matches(
        &app_entry,
        "unrelated.example",
        80,
        Some(&identity)
    ));
    assert_eq!(
        tls_scope_action(&config, "unrelated.example", 443, Some(&identity)),
        TlsInspectionAction::Inspect
    );
    let mut wrong_script = identity.clone();
    wrong_script.script_path = Some("/opt/other.py".into());
    assert!(!tls_scope_entry_matches(
        &app_entry,
        "unrelated.example",
        443,
        Some(&wrong_script)
    ));
    assert_eq!(
        tls_scope_action(&config, "anything.example", 443, Some(&wrong_script)),
        TlsInspectionAction::PassThrough
    );

    let status = TlsInspectionStatus::default();
    assert!(status.implementation_available);
    assert!(!status.enabled);
    assert!(!status.proxy_running);
    assert!(!status.config.enabled);
}
