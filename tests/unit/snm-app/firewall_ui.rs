use super::*;
use snm_app::security::ThreatIndicatorInfo;

#[test]
fn install_path_insecurity_uses_exact_keyed_warning_in_existing_diagnostic_area() {
    let mut status = snm_core::FirewallDaemonStatus {
        warnings: vec!["existing warning".into()],
        ..Default::default()
    };
    assert_eq!(firewall_diagnostic_text(&status), "existing warning");

    status.install_path_insecure = true;
    assert_eq!(
        firewall_diagnostic_text(&status),
        "The firewall service is installed in a folder that other users can change. · existing warning"
    );

    status.warnings.clear();
    assert_eq!(
        firewall_diagnostic_text(&status),
        "The firewall service is installed in a folder that other users can change."
    );

    status.warnings =
        vec!["The firewall service is installed in a folder that other users can change.".into()];
    assert_eq!(
        firewall_diagnostic_text(&status),
        "The firewall service is installed in a folder that other users can change."
    );

    status.last_error = "last error wins".into();
    assert_eq!(firewall_diagnostic_text(&status), "last error wins");
}

#[test]
fn pf_enforcement_states_use_exact_keyed_text_in_existing_diagnostic_area() {
    use snm_core::{PfEnforcementState, PfEnforcementStatus, PfNotEnforcingReason};

    let cases = [
        (
            PfEnforcementState::Enforcing,
            false,
            "Firewall rules are active.",
        ),
        (
            PfEnforcementState::NotEnforcing(PfNotEnforcingReason::AnchorReferenceMissing),
            false,
            "The firewall rules are not active. macOS removed the link to them, and the app is restoring it.",
        ),
        (
            PfEnforcementState::NotEnforcing(PfNotEnforcingReason::AnchorReferenceMissing),
            true,
            "The firewall rules are not active. The app could not restore the link to them.",
        ),
        (
            PfEnforcementState::NotEnforcing(PfNotEnforcingReason::PfDisabled),
            false,
            "The firewall rules are not active. The macOS packet filter is switched off.",
        ),
        (
            PfEnforcementState::NotEnforcing(PfNotEnforcingReason::AnchorEmpty),
            false,
            "The firewall rules are not active. The rule set loaded into macOS is empty.",
        ),
        (
            PfEnforcementState::Unknown,
            false,
            "The app could not check whether the firewall rules are active.",
        ),
    ];
    for (state, repair_exhausted, expected) in cases {
        let status = snm_core::FirewallDaemonStatus {
            pf_enforcement: Some(PfEnforcementStatus {
                state,
                repair_exhausted,
            }),
            ..Default::default()
        };
        assert_eq!(firewall_diagnostic_text(&status), expected);
    }

    let mut status = snm_core::FirewallDaemonStatus {
        pf_enforcement: Some(PfEnforcementStatus {
            state: PfEnforcementState::Enforcing,
            repair_exhausted: false,
        }),
        warnings: vec!["existing warning".into()],
        ..Default::default()
    };
    assert_eq!(
        firewall_diagnostic_text(&status),
        "Firewall rules are active. · existing warning"
    );
    status.last_error = "apply failed".into();
    assert_eq!(
        firewall_diagnostic_text(&status),
        "Firewall rules are active. · apply failed"
    );
}

/// CAT-08: built-in service groups expand to their catalog-covered
/// domains at display time; non-catalog groups stay empty.
#[test]
fn builtin_group_coverage_lists_catalog_domains() {
    let catalog = crate::catalog::Catalog::load();
    if catalog.status != "ready" {
        return;
    }
    let coverage = builtin_group_coverage_text(&catalog, "System updates");
    assert!(
        coverage.contains("*."),
        "System updates coverage lacks domain suffixes: {coverage}"
    );
    let time = builtin_group_coverage_text(&catalog, "Time sync");
    assert!(
        time.contains("ntp") || time.contains("time."),
        "Time sync coverage lacks a time-service domain: {time}"
    );
    assert!(builtin_group_coverage_text(&catalog, "Local network").is_empty());
    assert!(builtin_group_coverage_text(&catalog, "User rules").is_empty());
}

#[test]
fn firewall_port_ranges_and_custom_services_are_validated() {
    let ranges = parse_firewall_port_ranges("80, 8000-8010").unwrap();
    assert_eq!(ranges.len(), 2);
    assert_eq!(ranges[1].end, 8010);
    assert!(parse_firewall_port_ranges("9000-8000").is_err());
    assert!(parse_firewall_port_ranges("0").is_err());
    let service =
        custom_firewall_service("Game server", "27015", 1, 2, "192.168.1.0/24", "eno1").unwrap();
    assert_eq!(service.protocol, "udp");
    assert!(matches!(
        service.source,
        snm_core::InboundSource::Cidr { .. }
    ));
    assert!(service.id.starts_with("custom-"));
    let lan_default = custom_firewall_service("LAN service", "8080", 0, 0, "", "").unwrap();
    assert!(matches!(lan_default.source, snm_core::InboundSource::Lan));
    let anyone = custom_firewall_service("Public service", "8080", 0, 1, "", "").unwrap();
    assert!(matches!(anyone.source, snm_core::InboundSource::Anyone));
    assert!(anyone_exposure_needs_confirmation(1, false));
    assert!(!anyone_exposure_needs_confirmation(1, true));
    assert!(!anyone_exposure_needs_confirmation(0, false));
}

#[test]
fn listener_allow_enables_presets_or_creates_lan_scoped_custom_service() {
    let mut services = snm_core::inbound_service_presets();
    assert_eq!(
        enable_inbound_listener_service(&mut services, "tcp", 22),
        "ssh"
    );
    let ssh = services.iter().find(|service| service.id == "ssh").unwrap();
    assert!(ssh.enabled);
    assert_eq!(
        enable_inbound_listener_service(&mut services, "udp", 5354),
        "custom-listen-udp-5354"
    );
    let custom = services
        .iter()
        .find(|service| service.id == "custom-listen-udp-5354")
        .unwrap();
    assert!(custom.enabled);
    assert!(matches!(&custom.source, snm_core::InboundSource::Lan));
    assert_eq!(custom.ports, vec![snm_core::PortRange::single(5354)]);
}

#[test]
fn remote_session_cutoff_risk_requires_restrictive_policy_active_session_and_missing_service() {
    let mut services = snm_core::inbound_service_presets();
    assert!(firewall_ssh_cutoff_risk_for_detected_ports(
        true,
        "drop",
        &services,
        &[22]
    ));
    services
        .iter_mut()
        .find(|service| service.id == "ssh")
        .unwrap()
        .enabled = true;
    assert!(!firewall_ssh_cutoff_risk_for_detected_ports(
        true,
        "drop",
        &services,
        &[22]
    ));
    assert!(!firewall_ssh_cutoff_risk_for_detected_ports(
        true,
        "allow_all",
        &services,
        &[22]
    ));
    assert!(!firewall_ssh_cutoff_risk_for_detected_ports(
        false,
        "drop",
        &services,
        &[22]
    ));
    assert!(!firewall_ssh_cutoff_risk_for_detected_ports(
        true,
        "drop",
        &services,
        &[]
    ));
}

fn import_group_fixture() -> FirewallGroupImport {
    FirewallGroupImport::new(
        snm_core::FirewallRuleGroup {
            name: "Lab rules".into(),
            enabled: true,
            built_in: false,
            protected: false,
            note: String::new(),
        },
        vec![snm_core::FirewallRule {
            id: "rule".into(),
            enabled: true,
            action: snm_core::RuleAction::Block,
            direction: snm_core::RuleDirection::Outbound,
            group: "Lab rules".into(),
            ..Default::default()
        }],
    )
}

#[test]
fn firewall_group_export_is_versioned_and_import_rejects_malformed_input() {
    let export = import_group_fixture();
    let encoded = serde_json::to_string_pretty(&export).unwrap();
    let decoded = parse_firewall_group_import(&encoded).unwrap();
    assert_eq!(decoded.format, "spacenetmon-firewall-group");
    assert_eq!(decoded.version, 1);
    assert_eq!(decoded.rules.len(), 1);
    assert!(parse_firewall_group_import("not json").is_err());
    assert!(parse_firewall_group_import("{\"format\":\"other\",\"version\":1}").is_err());
    let mut wrong_version = serde_json::to_value(&export).unwrap();
    wrong_version["version"] = serde_json::json!(2);
    assert!(parse_firewall_group_import(&wrong_version.to_string()).is_err());
    let mut empty = serde_json::to_value(&export).unwrap();
    empty["rules"] = serde_json::json!([]);
    assert!(parse_firewall_group_import(&empty.to_string()).is_err());
}

#[test]
fn imported_rules_start_disabled_in_the_new_group_without_hit_metadata() {
    let mut import = import_group_fixture();
    import.rules[0].hit_count = 99;
    import.rules[0].last_hit_unix_ms = 12345;
    let prepared = prepare_imported_rules(import.rules, "Lab rules imported", 777);
    assert_eq!(prepared.len(), 1);
    assert!(!prepared[0].enabled);
    assert_eq!(prepared[0].group, "Lab rules imported");
    assert_eq!(prepared[0].hit_count, 0);
    assert_eq!(prepared[0].last_hit_unix_ms, 0);
    assert_ne!(prepared[0].id, "rule");
    assert_eq!(prepared[0].created_unix_ms, 777);
}

#[test]
fn import_group_names_never_overwrite_same_name_and_stay_bounded() {
    let group = |name: &str| snm_core::FirewallRuleGroup {
        name: name.into(),
        enabled: true,
        built_in: false,
        protected: false,
        note: String::new(),
    };
    let existing = vec![group("Lab rules imported"), group("Lab rules imported 2")];
    assert_eq!(
        unique_import_group_name("Lab rules", &existing),
        "Lab rules imported 3"
    );
    assert_eq!(
        unique_import_group_name("Lab rules", &[]),
        "Lab rules imported"
    );
    let long = unique_import_group_name(&"é".repeat(120), &[]);
    assert!(long.len() <= 96, "{} bytes", long.len());
    assert!(long.ends_with(" imported"));
}
#[test]
fn threat_snapshot_extraction_canonicalizes_numeric_entries_and_counts_domains() {
    let entry = |kind: &str, value: &str| crate::models::BlacklistEntry {
        id: 1,
        kind: kind.into(),
        value: value.into(),
        source: "test".into(),
        enabled: true,
        usage_count: 0,
        last_used: 0,
    };
    let mut ips = std::collections::BTreeSet::new();
    let mut cidrs = std::collections::BTreeSet::new();
    let mut ipports = std::collections::BTreeSet::new();
    let mut domains = std::collections::BTreeSet::new();
    for entry in [
        entry("domain", "Example.COM"),
        entry("ip", "192.0.2.1"),
        entry("cidr", "192.0.2.129/24"),
        entry("ipport", "[2001:db8::1]:443"),
    ] {
        add_threat_firewall_entry(&entry, &mut ips, &mut cidrs, &mut ipports, &mut domains)
            .unwrap();
    }
    assert_eq!(domains.len(), 1);
    assert!(domains.contains("example.com"));
    assert!(ips.contains("192.0.2.1"));
    assert!(cidrs.contains("192.0.2.0/24"));
    assert!(ipports.contains("[2001:db8::1]:443"));
    assert!(
        add_threat_firewall_entry(
            &entry("ipport", "2001:db8::1:443"),
            &mut ips,
            &mut cidrs,
            &mut ipports,
            &mut domains,
        )
        .is_err()
    );
}

#[test]
fn firewall_rule_destinations_and_optional_ports_are_validated() {
    assert_eq!(firewall_rule_destination("any").unwrap(), None);
    assert_eq!(
        firewall_rule_destination("192.0.2.10").unwrap(),
        Some("192.0.2.10".to_string())
    );
    assert!(firewall_rule_destination("192.0.2.0/24").is_ok());
    assert!(firewall_rule_destination("192.0.2.0/33").is_err());
    assert_eq!(
        firewall_rule_destination("example.com").unwrap(),
        Some("example.com".into())
    );
    assert_eq!(
        firewall_rule_destination("*.example.com").unwrap(),
        Some("*.example.com".into())
    );
    assert!(firewall_rule_destination("bad host").is_err());
    assert!(parse_optional_firewall_port_ranges("").unwrap().is_empty());
    assert_eq!(
        parse_optional_firewall_port_ranges("443,8000-8010")
            .unwrap()
            .len(),
        2
    );
    assert!(parse_optional_firewall_port_ranges("9000-8000").is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn rendered_ruleset_includes_external_inventory_and_flowtable_warning() {
    let status = snm_core::FirewallDaemonStatus {
        input_policy: "allow_all".into(),
        mode: "silent_allow".into(),
        external_firewall: snm_core::ExternalFirewallReport {
            objects: vec![snm_core::ExternalFirewallObject {
                implementation: "libvirt".into(),
                kind: "forwarding chain".into(),
                object: "inet libvirt chain LIBVIRT_FWD".into(),
                detail: "forward hook; iifname \"virbr0\" counter accept".into(),
            }],
            flowtables: vec![snm_core::NftFlowtableOffload {
                family: "inet".into(),
                table: "offload".into(),
                name: "fastpath".into(),
                devices: vec!["eth0".into()],
                forward_chains: vec!["inet offload chain forward".into()],
            }],
            truncated: false,
        },
        ..Default::default()
    };
    let text = rendered_ruleset_text(&status);
    assert!(text.contains("Detected external forwarding/NAT inventory"));
    assert!(text.contains("A drop in any of these tables remains final"));
    assert!(text.contains("libvirt · forwarding chain"));
    assert!(text.contains("virbr0"));
    assert!(text.contains("WARNING: flowtable inet offload fastpath"));
    assert!(text.contains("Detected read-only; not disabled"));
}

#[test]
fn forwarding_traffic_detail_reports_tracking_and_scan_time() {
    let status = snm_core::FirewallDaemonStatus {
        forwarding_traffic: snm_core::FirewallForwardingTrafficStatus {
            available: true,
            detail: "kernel counters".into(),
            scanned_unix_ms: 1_700_000_000_000,
            tracked_devices: 3,
            top_talker_limit: 16,
            ..Default::default()
        },
        ..Default::default()
    };
    let detail = forwarding_traffic_detail_text(&status);
    assert!(detail.contains("Tracking 3 forwarded-device address(es)"));
    assert!(detail.contains("showing at most 16"));
    assert!(detail.contains("Last kernel read at"));
}

#[test]
fn macos_ruleset_preview_renders_pf_anchor() {
    let status = snm_core::FirewallDaemonStatus {
        input_policy: "allow_all".into(),
        mode: "silent_allow".into(),
        essential_dns_upstreams: vec![snm_core::EssentialDnsUpstream {
            address: "192.0.2.53:853".parse().unwrap(),
            protocol: "tcp".into(),
        }],
        ..Default::default()
    };
    let text = rendered_macos_ruleset_text(&status);
    assert!(text.contains("pass out quick proto tcp from self to 192.0.2.53 port 853"));
    assert!(text.contains("project-owned pf anchor"));
}

#[test]
fn windows_ruleset_preview_is_not_reported_as_unimplemented() {
    let status = snm_core::FirewallDaemonStatus {
        backend: "windows-wfp".into(),
        input_policy: "drop".into(),
        mode: "silent_deny".into(),
        ..Default::default()
    };
    let text = rendered_windows_ruleset_text(&status);
    assert!(text.contains("Windows WFP policy projection"));
    assert!(!text.contains("not implemented on this platform"));
}

#[cfg(target_os = "linux")]
#[test]
fn rendered_ruleset_includes_essential_dns_upstreams() {
    let status = snm_core::FirewallDaemonStatus {
        input_policy: "allow_all".into(),
        mode: "silent_allow".into(),
        essential_dns_upstreams: vec![snm_core::EssentialDnsUpstream {
            address: "192.0.2.53:853".parse().unwrap(),
            protocol: "tcp".into(),
        }],
        ..Default::default()
    };
    let text = rendered_ruleset_text(&status);
    assert!(text.contains("ip daddr 192.0.2.53 tcp dport 853"));
}

#[test]
fn tls_ca_expiry_status_is_explicit() {
    assert_eq!(tls_ca_status_text(false, 0), "no local CA");
    assert!(tls_ca_status_text(true, -1).contains("CA expired"));
    assert!(tls_ca_status_text(true, 7).contains("rotate soon"));
    assert_eq!(
        tls_ca_status_text(true, 90),
        "CA present · expires in 90 day(s)"
    );
}

#[test]
fn firewall_user_names_are_validated() {
    assert!(firewall_user_name_valid("root"));
    assert!(firewall_user_name_valid("1000"));
    assert!(firewall_user_name_valid("service-account_1"));
    assert!(!firewall_user_name_valid(""));
    assert!(!firewall_user_name_valid("two words"));
    assert!(!firewall_user_name_valid("domain\\user"));
    assert!(!firewall_user_name_valid(&"x".repeat(65)));
}
#[test]
fn tls_ui_application_scope_round_trips_ui_owned_entries_only() {
    let path = "/usr/bin/example";
    let mut config = snm_core::TlsInspectionConfig::default();
    config.scope.push(snm_core::TlsInspectionScopeEntry {
        id: tls_application_scope_id(path, None),
        enabled: true,
        kind: snm_core::TlsInspectionScopeKind::Application,
        action: snm_core::TlsInspectionAction::Inspect,
        value: path.into(),
        ports: vec![snm_core::PortRange::single(443)],
        note: String::new(),
        ..Default::default()
    });
    config.scope.push(snm_core::TlsInspectionScopeEntry {
        id: tls_application_scope_id("/usr/bin/python3", Some("/opt/tool/main.py")),
        enabled: true,
        kind: snm_core::TlsInspectionScopeKind::Application,
        action: snm_core::TlsInspectionAction::Inspect,
        value: "/usr/bin/python3".into(),
        application_script: Some("/opt/tool/main.py".into()),
        ports: vec![snm_core::PortRange::single(443)],
        note: String::new(),
        ..Default::default()
    });
    config.scope.push(snm_core::TlsInspectionScopeEntry {
        id: "expert-app".into(),
        enabled: true,
        kind: snm_core::TlsInspectionScopeKind::Application,
        action: snm_core::TlsInspectionAction::Inspect,
        value: "/usr/bin/expert".into(),
        ports: vec![snm_core::PortRange::single(443)],
        note: String::new(),
        ..Default::default()
    });
    assert_eq!(
        tls_ui_app_scope_text(&config),
        "/usr/bin/example, /usr/bin/python3 | /opt/tool/main.py"
    );
    assert!(tls_application_scope_id(path, None).len() <= 96);
    assert_ne!(
        tls_application_scope_id("/usr/bin/python3", None),
        tls_application_scope_id("/usr/bin/python3", Some("/opt/tool/main.py"))
    );
}

fn fw07_test_rule(id: &str, action: snm_core::RuleAction, group: &str) -> snm_core::FirewallRule {
    snm_core::FirewallRule {
        id: id.into(),
        enabled: true,
        action,
        direction: snm_core::RuleDirection::Outbound,
        program: None,
        program_sha256: None,
        program_script: None,
        program_script_sha256: None,
        remote_host: Some("192.0.2.10".into()),
        remote_port: None,
        remote_ports: vec![snm_core::PortRange::single(443)],
        protocol: Some("tcp".into()),
        user: None,
        interface: None,
        lifetime: snm_core::RuleLifetime::Permanent,
        priority: snm_core::RulePriority::Normal,
        group: group.into(),
        note: String::new(),
        created_unix_ms: 0,
        hit_count: 0,
        lifetime_hit_baseline: 0,
        last_hit_unix_ms: 0,
    }
}

fn fw07_blocked_event(
    kind: &str,
    subject: &str,
    rule_id: Option<String>,
) -> snm_core::FirewallBlockedConnection {
    snm_core::FirewallBlockedConnection {
        id: "event".into(),
        time_unix_ms: 1,
        process_name: "example".into(),
        pid: Some(10),
        process_path: Some("/usr/bin/example".into()),
        source: "192.0.2.1".into(),
        source_port: Some(40000),
        destination: "192.0.2.10".into(),
        destination_port: Some(443),
        protocol: "tcp".into(),
        direction: "outbound".into(),
        rule_id,
        reason: "blocked".into(),
        decision_source: "test evidence".into(),
        decision_kind: kind.into(),
        decision_subject: subject.into(),
        decision_rule_action: String::new(),
        decision_rule_group: String::new(),
        count: 1,
    }
}

#[test]
fn fw02_blocked_decision_uses_exact_rule_group_mode_policy_fallback_and_unknown() {
    let mut status = snm_core::FirewallDaemonStatus::default();
    status.rules.push(fw07_test_rule(
        "rule-a",
        snm_core::RuleAction::Reject,
        "User rules",
    ));
    let sources = ThreatIndicatorSourceMap::new();
    let mut rule_event = fw07_blocked_event("rule", "rule-a", Some("rule-a".into()));
    rule_event.decision_rule_action = "reject".into();
    rule_event.decision_rule_group = "User rules".into();
    assert_eq!(
        blocked_decision_explanation(&status, &rule_event, &sources),
        "reject rule \"rule-a\" in group \"User rules\""
    );
    let legacy_event = fw07_blocked_event("rule", "rule-a", Some("rule-a".into()));
    assert!(
        blocked_decision_explanation(&status, &legacy_event, &sources)
            .contains("decision-time action and group are unavailable")
    );
    let mut historical_event = fw07_blocked_event("rule", "rule-a", Some("rule-a".into()));
    historical_event.decision_rule_action = "reject".into();
    historical_event.decision_rule_group = "Original group".into();
    assert_eq!(
        blocked_decision_explanation(&status, &historical_event, &sources),
        "reject rule \"rule-a\" in group \"Original group\""
    );

    let mode_event = fw07_blocked_event("mode_default", "silent_deny", None);
    assert_eq!(
        blocked_decision_explanation(&status, &mode_event, &sources),
        "the silent-deny outbound mode default"
    );
    let input_event = fw07_blocked_event("input_policy", "drop", None);
    assert_eq!(
        blocked_decision_explanation(&status, &input_event, &sources),
        "the inbound input policy Drop"
    );
    let timeout_event = fw07_blocked_event("ask_timeout_fallback", "30", None);
    assert!(
        blocked_decision_explanation(&status, &timeout_event, &sources)
            .contains("timeout fallback after 30 seconds")
    );
    let unknown_event = fw07_blocked_event("", "", None);
    let unknown = blocked_decision_explanation(&status, &unknown_event, &sources);
    assert!(unknown.contains("unknown or legacy"));
    assert!(!unknown.contains("rule-a"));

    status.blocked.push(rule_event.clone());
    let conn = crate::models::Connection {
        app: "example".into(),
        exe: "/usr/bin/example".into(),
        pid: 10,
        proto: "TCP".into(),
        local_ip: "192.0.2.1".into(),
        local_port: 40000,
        remote_ip: "192.0.2.10".into(),
        remote_port: 443,
        ..Default::default()
    };
    assert!(exact_blocked_event_for_connection(&status, &conn).is_some());
    let mut other_tuple = conn.clone();
    other_tuple.local_port = 40001;
    assert!(exact_blocked_event_for_connection(&status, &other_tuple).is_none());
    let mut incomplete_event = status.blocked[0].clone();
    incomplete_event.source.clear();
    status.blocked[0] = incomplete_event;
    assert!(exact_blocked_event_for_connection(&status, &conn).is_none());

    status.blocked[0] = rule_event.clone();
    let mut conflicting = rule_event.clone();
    conflicting.id = "other".into();
    conflicting.decision_kind = "mode_default".into();
    conflicting.decision_subject = "silent_deny".into();
    status.blocked.push(conflicting);
    assert!(exact_blocked_event_for_connection(&status, &conn).is_none());
}

#[test]
fn fw02_protected_essentials_are_exact_or_withheld_when_bypass_makes_them_ambiguous() {
    let mut status = snm_core::FirewallDaemonStatus::default();
    status
        .essential_dns_upstreams
        .push(snm_core::EssentialDnsUpstream {
            address: std::net::SocketAddr::from(([192, 0, 2, 53], 53)),
            protocol: "udp".into(),
        });
    let mut conn = crate::models::Connection {
        proto: "udp".into(),
        local_port: 68,
        remote_ip: "255.255.255.255".into(),
        remote_port: 67,
        ..Default::default()
    };
    assert_eq!(
        protected_essential_decision(&status, &conn).as_deref(),
        Some("the protected Essentials DHCP accept rule")
    );
    conn.remote_port = 68;
    assert!(protected_essential_decision(&status, &conn).is_none());
    conn.remote_port = 67;

    conn.state = "Established".into();
    assert!(
        protected_essential_decision(&status, &conn)
            .unwrap()
            .contains("original new-connection evidence is unavailable")
    );

    conn.state = String::new();
    conn.local_port = 40000;
    conn.remote_ip = "192.0.2.53".into();
    conn.remote_port = 53;
    assert!(
        protected_essential_decision(&status, &conn)
            .unwrap()
            .contains("DNS-upstream")
    );
    status.dns_bypass_active = true;
    assert!(protected_essential_decision(&status, &conn).is_none());
}

#[test]
fn fw02_threat_decision_names_exact_synchronized_lists_or_unavailable() {
    let status = snm_core::FirewallDaemonStatus::default();
    let mut sources = ThreatIndicatorSourceMap::new();
    sources.insert(
        ("ip".into(), "192.0.2.10".into()),
        ThreatIndicatorInfo {
            sources: vec!["https://example.test/threat.txt".into()],
            ..ThreatIndicatorInfo::default()
        },
    );
    let event = fw07_blocked_event("threat_indicator", "ip:192.0.2.10", None);
    let text = blocked_decision_explanation(&status, &event, &sources);
    assert!(text.contains("ip:192.0.2.10"));
    assert!(text.contains("https://example.test/threat.txt"));
    let missing = fw07_blocked_event("threat_indicator", "ip:198.51.100.7", None);
    assert!(
        blocked_decision_explanation(&status, &missing, &sources).contains("exact list unknown")
    );
}

fn fw07_activity(key: &str, ip: &str, port: u16) -> crate::models::StoredConnectionActivity {
    crate::models::StoredConnectionActivity {
        first_seen: 1,
        last_seen: 2,
        conn: crate::models::Connection {
            key: key.into(),
            app: "example".into(),
            exe: String::new(),
            pid: 0,
            proto: "tcp".into(),
            local_ip: "192.0.2.1".into(),
            local_port: 40000,
            remote_ip: ip.into(),
            remote_port: port,
            remote_host: "-".into(),
            state: "ESTABLISHED".into(),
            is_local: false,
            service: String::new(),
            service_category: String::new(),
        },
    }
}

#[test]
fn fw25_ask_offers_are_bounded_destination_only_when_identity_unreliable_and_not_preselected() {
    let activity = (0..20)
        .map(|index| fw07_activity(&format!("k{index}"), &format!("192.0.2.{index}"), 443))
        .collect::<Vec<_>>();
    let enabled = HashSet::from(["User rules".to_string()]);
    let offers = build_ask_mode_offers(activity, &[], &enabled, ASK_MODE_OFFER_LIMIT);
    assert_eq!(offers.len(), ASK_MODE_OFFER_LIMIT);
    assert!(offers.iter().all(|offer| offer.identity.is_none()));
    let rows = ask_offer_rows(&offers, &HashSet::new());
    assert!(rows.iter().all(|row| !row.selected));
    assert!(
        rows.iter()
            .all(|row| row.scope.contains("destination-only"))
    );
}

#[test]
fn fw25_ask_offers_deduplicate_existing_covering_allows_and_create_only_narrow_rules() {
    let mut covering = fw07_test_rule("existing", snm_core::RuleAction::Allow, "User rules");
    covering.remote_host = Some("192.0.2.0/24".into());
    let enabled = HashSet::from(["User rules".to_string()]);
    let activity = vec![
        fw07_activity("a", "192.0.2.10", 443),
        fw07_activity("duplicate", "192.0.2.10", 443),
    ];
    assert!(build_ask_mode_offers(activity.clone(), &[covering], &enabled, 8).is_empty());

    let offers = build_ask_mode_offers(activity, &[], &enabled, 8);
    assert_eq!(offers.len(), 1);
    let mut status = snm_core::FirewallDaemonStatus::default();
    status.rule_groups.push(snm_core::FirewallRuleGroup {
        name: "User rules".into(),
        enabled: true,
        built_in: false,
        protected: false,
        note: String::new(),
    });
    let selected = HashSet::from([offers[0].key.clone()]);
    assert_eq!(
        create_selected_ask_offer_rules(&mut status, &offers, &selected),
        AskOfferCreationOutcome {
            created: 1,
            skipped_stale_identity: 0,
        }
    );
    let rule = &status.rules[0];
    assert!(matches!(rule.action, snm_core::RuleAction::Allow));
    assert_eq!(rule.remote_host.as_deref(), Some("192.0.2.10"));
    assert_eq!(rule.remote_ports, vec![snm_core::PortRange::single(443)]);
    assert_eq!(rule.protocol.as_deref(), Some("tcp"));
    assert!(rule.program.is_none());
    assert!(rule.note.contains("destination-scoped"));
    // A second attempt deduplicates instead of adding another allow.
    assert_eq!(
        create_selected_ask_offer_rules(&mut status, &offers, &selected),
        AskOfferCreationOutcome::default()
    );
    assert_eq!(status.rules.len(), 1);

    let mut pinned_cover = fw07_test_rule("pinned", snm_core::RuleAction::Allow, "User rules");
    pinned_cover.remote_host = Some("192.0.2.10".into());
    pinned_cover.program = Some("/usr/bin/example".into());
    pinned_cover.program_sha256 = Some("matching".into());
    let mut app_offer = offers[0].clone();
    app_offer.identity = Some(AskProgramIdentity {
        program: "/usr/bin/example".into(),
        program_sha256: Some("matching".into()),
        script: None,
        script_sha256: None,
    });
    assert!(enabled_allow_rule_covers_offer(
        &pinned_cover,
        &app_offer,
        &enabled
    ));
    pinned_cover.program_sha256 = Some("different".into());
    assert!(!enabled_allow_rule_covers_offer(
        &pinned_cover,
        &app_offer,
        &enabled
    ));
    pinned_cover.program_sha256 = None;
    app_offer.identity.as_mut().unwrap().script = Some("/opt/example/tool.py".into());
    assert!(!enabled_allow_rule_covers_offer(
        &pinned_cover,
        &app_offer,
        &enabled
    ));
    // Unselected offers never create rules.
    let mut empty_status = status.clone();
    empty_status.rules.clear();
    assert_eq!(
        create_selected_ask_offer_rules(&mut empty_status, &offers, &HashSet::new()),
        AskOfferCreationOutcome::default()
    );
    assert!(empty_status.rules.is_empty());
}

#[test]
fn fw25_disabled_user_rules_group_rejects_offer_apply_without_mode_change() {
    let mut status = snm_core::FirewallDaemonStatus::default();
    assert!(user_rules_group_accepts_ask_offers(&status));
    status.rule_groups.push(snm_core::FirewallRuleGroup {
        name: "User rules".into(),
        enabled: false,
        built_in: false,
        protected: false,
        note: String::new(),
    });
    assert!(!user_rules_group_accepts_ask_offers(&status));
}

#[test]
fn fw25_cancelled_review_preserves_prior_mode_without_starting_safe_apply() {
    let status = ask_mode_cancelled_status("Silent deny");
    assert!(status.contains("not enabled"));
    assert!(status.contains("no allow rules were created"));
    assert!(status.contains("no safe-apply change was started"));
    assert!(status.contains("'Silent deny' remains unchanged"));
}
#[test]
fn fd05_randomized_or_shared_mac_creation_falls_back_to_ip_identity() {
    let stable_mac = "3c:22:fb:44:55:66";
    let randomized_mac = "3e:22:fb:44:55:66";
    assert!(forwarded_device_creation_prefers_mac(
        true, stable_mac, false
    ));
    assert!(!forwarded_device_creation_prefers_mac(
        true,
        randomized_mac,
        false
    ));
    assert!(!forwarded_device_creation_prefers_mac(
        true, stable_mac, true
    ));
    assert!(!forwarded_device_creation_prefers_mac(
        false, stable_mac, false
    ));
    assert!(!forwarded_device_creation_prefers_mac(true, "", false));
}

#[test]
fn firewall_connection_error_is_explained_without_raw_ipc_text() {
    let text = firewall_error_message_for_display(
        "cannot connect to spacenetmond: No such file or directory (os error 2)",
    );
    assert!(text.contains("optional protection service is unavailable"));
    assert!(text.contains("normal network access is not affected"));
    assert!(text.contains("Install service"));
    assert!(!text.contains("cannot connect to spacenetmond"));
    assert!(!text.contains("os error"));
}

#[test]
fn firewall_non_connection_errors_remain_specific() {
    let text = firewall_error_message_for_display("rule validation failed: port range is invalid");
    assert_eq!(text, "rule validation failed: port range is invalid");
}

#[test]
fn pf09_repeated_identical_daemon_errors_are_not_ui_events() {
    let mut last_error = None;
    let first: Result<(), String> = Err("unavailable".into());
    assert!(should_forward_daemon_result(&first, &mut last_error));
    assert!(!should_forward_daemon_result(&first, &mut last_error));

    let changed: Result<(), String> = Err("permission denied".into());
    assert!(should_forward_daemon_result(&changed, &mut last_error));
    let recovered: Result<(), String> = Ok(());
    assert!(should_forward_daemon_result(&recovered, &mut last_error));
    assert_eq!(last_error, None);
    assert!(should_forward_daemon_result(&first, &mut last_error));
}

#[test]
fn pf09_only_repeated_empty_prompt_lists_are_collapsed() {
    let mut last_empty = false;
    assert!(should_forward_prompts(true, &mut last_empty));
    assert!(!should_forward_prompts(true, &mut last_empty));
    assert!(should_forward_prompts(false, &mut last_empty));
    assert!(
        should_forward_prompts(false, &mut last_empty),
        "live prompts keep their countdown refreshes"
    );
    assert!(should_forward_prompts(true, &mut last_empty));
    assert!(!should_forward_prompts(true, &mut last_empty));
}

#[test]
fn pf09_status_worker_uses_visible_fast_and_hidden_slow_waits() {
    assert_eq!(firewall_status_wait(false, false), Duration::from_secs(2));
    assert_eq!(firewall_status_wait(true, false), Duration::from_secs(10));
    assert_eq!(
        firewall_status_wait(true, true),
        Duration::from_secs(2),
        "Ask-mode prompts can expire before a ten-second hidden poll"
    );
}

#[test]
fn pf09_sync_worker_prefers_retry_deadline_then_hidden_backoff() {
    assert_eq!(
        sync_wait_interval(false, Some(Duration::from_millis(250))),
        Duration::from_millis(250)
    );
    assert_eq!(sync_wait_interval(false, None), Duration::from_secs(30));
    assert_eq!(sync_wait_interval(true, None), Duration::from_secs(120));
}

#[test]
fn cov05_firewall_parser_and_row_edge_matrix() {
    assert!(parse_firewall_port_ranges("not-a-port").is_err());
    assert!(parse_firewall_port_ranges("80-not-a-port").is_err());
    assert!(firewall_rule_destination("not-an-ip/24").is_err());
    assert!(firewall_rule_destination("192.0.2.1/not-bits").is_err());
    assert_eq!(
        firewall_system_account_name(),
        if cfg!(target_os = "windows") {
            "SYSTEM"
        } else {
            "root"
        }
    );

    let sparse_rule = snm_core::FirewallRule::default();
    let row = firewall_rule_row(&sparse_rule);
    assert_eq!(row.destination.as_str(), "any");
    assert_eq!(row.protocol.as_str(), "any");
    assert_eq!(row.interface.as_str(), "all interfaces");
    assert_eq!(row.ports.as_str(), "any");

    let service = crate::catalog::CatalogServiceEntry {
        name: "cov05-service".into(),
        display_name: "COV05 service".into(),
        category: "web".into(),
        summary: "coverage summary".into(),
        icon: String::new(),
        domains: vec![
            ("cov05.example".into(), false),
            ("sub.cov05.example".into(), true),
            ("a.cov05.example".into(), false),
            ("b.cov05.example".into(), false),
            ("c.cov05.example".into(), false),
        ],
    };
    let expansion = catalog_service_expansion_text(&service);
    assert!(expansion.contains("*.sub.cov05.example"));
    assert!(expansion.contains("+1 more"));

    assert_eq!(
        parse_forwarding_interfaces("eth0, eth1, eth0,,eth2"),
        vec!["eth0", "eth1", "eth2"]
    );
    assert_eq!(
        parse_lan_dns_subnets("192.0.2.0/24, 198.51.100.0/24;192.0.2.0/24"),
        vec!["192.0.2.0/24", "198.51.100.0/24"]
    );
    assert_eq!(
        parse_forwarded_device_ips("192.0.2.1 192.0.2.1,2001:db8::1").unwrap(),
        vec!["192.0.2.1", "2001:db8::1"]
    );
    assert!(parse_forwarded_device_ips("not-an-ip").is_err());
    assert!(forwarded_device_form_scope("not-a-network").is_err());
    assert!(forwarded_device_form_scope("0.0.0.0/0").is_err());
    assert_eq!(
        forwarded_device_form_scope("192.0.2.1/24").unwrap(),
        Some("192.0.2.0/24".into())
    );
    assert_eq!(forwarded_device_form_scope("any").unwrap(), None);
}

#[test]
fn cov05_firewall_forwarded_rule_and_identity_edges() {
    let mut rule = snm_core::ForwardedDeviceRule {
        id: "cov05-forwarded".into(),
        device_ref: "cov05-device".into(),
        label: "COV05 forwarded".into(),
        device_ips: vec!["192.0.2.10".into()],
        action: snm_core::ForwardedDeviceRuleAction::Drop,
        protocol: Some("tcp".into()),
        remote_ports: vec![snm_core::PortRange { start: 22, end: 22 }],
        enabled: true,
        ..Default::default()
    };
    let mut status = snm_core::FirewallDaemonStatus {
        enabled: true,
        active: true,
        backend: "linux-nftables".into(),
        forwarding_detected: true,
        ..Default::default()
    };
    status.forwarding.enabled = true;
    let warnings = forwarded_device_rule_warnings(&rule, &status);
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("management ports"))
    );
    rule.remote_ports.clear();
    rule.protocol = None;
    assert!(
        forwarded_device_rule_warnings(&rule, &status)
            .iter()
            .any(|warning| warning.contains("broad deny"))
    );
    let _ = forwarded_device_rule_preview(&rule, &status);

    let mut event = fw07_blocked_event("rule", "subject", None);
    event.source = "192.168.99.10".into();
    event.destination = "192.0.2.53".into();
    assert_eq!(
        forwarded_flow_device_address(&event),
        Some("192.168.99.10".into())
    );
    event.source = "invalid".into();
    assert_eq!(
        forwarded_flow_device_address(&event),
        Some("192.0.2.53".into())
    );
    event.destination = "invalid".into();
    assert!(forwarded_flow_device_address(&event).is_none());

    assert_eq!(
        tls_domain_scope_id("Example.COM bad-chars!"),
        "ui-domain-example-com-bad-chars-"
    );
    for index in 0..=4 {
        let _ = forwarded_device_form_expiry(index);
    }
}

#[test]
fn cov05_firewall_identity_offer_and_async_edges() {
    #[cfg(target_os = "linux")]
    for args in [
        vec![],
        vec!["python3".to_string()],
        vec![
            "python3".to_string(),
            "-c".to_string(),
            "print(1)".to_string(),
        ],
        vec![
            "python3".to_string(),
            "-I".to_string(),
            "script.py".to_string(),
        ],
    ] {
        let _ = interpreter_script_argument(&args);
    }
    #[cfg(target_os = "linux")]
    {
        let tempdir = tempfile::tempdir().expect("cov05 temporary executable fixture");
        let file = tempdir.path().join("cov05-bin");
        std::fs::write(&file, b"cov05").expect("cov05 executable fixture writes");
        assert!(path_sha256(file.to_str().expect("utf8 path")).is_some());
        assert!(path_sha256("/definitely/missing/cov05").is_none());
    }

    let mut conn = crate::models::Connection {
        key: "cov05-offer".into(),
        app: "cov05-browser".into(),
        exe: "/usr/bin/cov05-browser".into(),
        pid: std::process::id(),
        proto: "tcp".into(),
        remote_ip: "192.0.2.53".into(),
        remote_port: 443,
        remote_host: "cov05.example".into(),
        ..Default::default()
    };
    let _ = reliable_ask_offer_identity(&conn);
    if let Ok(exe) = std::fs::read_link("/proc/self/exe") {
        let expected = exe.to_string_lossy().into_owned();
        assert!(live_process_path_matches(std::process::id(), &expected));
    }
    assert!(!live_process_path_matches(0, "cov05"));

    let identity = AskProgramIdentity {
        program: "/usr/bin/cov05-browser".into(),
        program_sha256: Some("ABCDEF".into()),
        script: Some("/opt/cov05/script.py".into()),
        script_sha256: Some("123456".into()),
    };
    conn.exe = identity.program.clone();
    let offer = AskModeOffer {
        key: "cov05-offer-key".into(),
        conn,
        last_seen: 1,
        identity: Some(identity),
    };
    let mut rule = snm_core::FirewallRule {
        enabled: true,
        action: snm_core::RuleAction::Allow,
        direction: snm_core::RuleDirection::Outbound,
        program: Some("/usr/bin/cov05-browser".into()),
        program_sha256: Some("abcdef".into()),
        program_script: Some("/opt/cov05/script.py".into()),
        program_script_sha256: Some("123456".into()),
        remote_host: Some("192.0.2.0/24".into()),
        remote_ports: vec![snm_core::PortRange {
            start: 80,
            end: 443,
        }],
        protocol: Some("tcp".into()),
        group: "User rules".into(),
        ..Default::default()
    };
    let groups = HashSet::from(["User rules".to_string()]);
    assert!(enabled_allow_rule_covers_offer(&rule, &offer, &groups));
    rule.program_script_sha256 = Some("mismatch".into());
    assert!(!enabled_allow_rule_covers_offer(&rule, &offer, &groups));
    let generated = ask_offer_rule(&offer, &HashSet::from(["ask-offer-2a".to_string()]), 42);
    assert!(generated.id.starts_with("ask-offer-2a"));
    assert!(generated.program.is_some());

    let (tx, rx) = crossbeam_channel::unbounded();
    firewall_group_action_async(
        tx.clone(),
        || Ok::<snm_core::FirewallDaemonStatus, String>(Default::default()),
        "cov05 success".into(),
    );
    firewall_group_action_async(
        tx,
        || Err::<snm_core::FirewallDaemonStatus, String>("cov05 failure".into()),
        "unused".into(),
    );
    for _ in 0..4 {
        let _ = rx.recv_timeout(Duration::from_secs(2));
    }
}
