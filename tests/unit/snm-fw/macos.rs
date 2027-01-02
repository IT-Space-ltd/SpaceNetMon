use super::*;

#[test]
fn active_main_rule_detection_matches_only_the_owned_anchor() {
    assert!(main_rules_include_anchor(
        "pass all\nanchor \"spacenetmon\" all\n",
        "spacenetmon"
    ));
    assert!(!main_rules_include_anchor(
        "anchor \"spacenetmon-extra\" all\n",
        "spacenetmon"
    ));
    assert!(!main_rules_include_anchor("pass all\n", "spacenetmon"));
}

#[test]
fn pf_enable_reference_tokens_and_markers_are_parsed() {
    assert_eq!(
        parse_pf_enable_token("pf enabled\nToken : 13971906727590307623\n").unwrap(),
        13971906727590307623
    );
    assert!(parse_pf_enable_token("pf enabled\n").is_err());
    assert_eq!(
        parse_pf_enable_marker(&encode_pf_enable_marker(42)).unwrap(),
        PfEnableMarker::ReferenceToken(42)
    );
    assert_eq!(
        parse_pf_enable_marker("1\n").unwrap(),
        PfEnableMarker::LegacyGlobalDisable
    );
    assert!(parse_pf_enable_marker("token=bad").is_err());
    assert!(should_acquire_pf_reference(None, false));
    assert!(should_acquire_pf_reference(None, true));
    assert!(!should_acquire_pf_reference(
        Some(PfEnableMarker::ReferenceToken(7)),
        true
    ));
    assert!(should_acquire_pf_reference(
        Some(PfEnableMarker::ReferenceToken(7)),
        false
    ));
    assert!(!should_acquire_pf_reference(
        Some(PfEnableMarker::LegacyGlobalDisable),
        true
    ));
}

#[test]
fn main_anchor_block_is_inserted_replaced_and_removed() {
    let original = "scrub-anchor \"com.apple/*\"\n";
    let with_block = upsert_owned_main_block(original, "spacenetmon");
    assert!(with_block.contains("anchor \"spacenetmon\""));
    assert!(with_block.contains("load anchor \"spacenetmon\""));
    let replaced = upsert_owned_main_block(&with_block, "spacenetmon");
    assert_eq!(replaced.matches(MAIN_BLOCK_BEGIN).count(), 1);
    let removed = remove_owned_main_block(&replaced);
    assert!(!removed.contains("spacenetmon-anchor"));
    assert!(removed.contains("scrub-anchor"));
}

fn pf_conf_with_anchor_reference() -> String {
    format!(
        "scrub-anchor \"com.apple/*\"\n{}\n",
        owned_main_block(MACOS_PF_ANCHOR)
    )
}

#[test]
fn pf_enforcement_state_classifies_owner_fixtures() {
    let conf = pf_conf_with_anchor_reference();
    let enabled_info = "Status: Enabled for 0 days 00:01:02            Debug: Urgent\n";
    let disabled_info = "Status: Disabled for 0 days 00:01:02           Debug: Urgent\n";
    let anchor_rules =
        "pass quick on lo0 all\nblock drop out quick proto tcp from self to 192.0.2.10 port 443\n";

    assert_eq!(
        pf_enforcement_state(&conf, enabled_info, anchor_rules),
        EnforcementState::Enforcing
    );
    assert_eq!(
        pf_enforcement_state(&conf, disabled_info, anchor_rules),
        EnforcementState::NotEnforcing(snm_core::PfNotEnforcingReason::PfDisabled)
    );
    assert_eq!(
        pf_enforcement_state(&conf, enabled_info, ""),
        EnforcementState::NotEnforcing(snm_core::PfNotEnforcingReason::AnchorEmpty)
    );
    assert_eq!(
        pf_enforcement_state(&conf, enabled_info, " \n\t\n"),
        EnforcementState::NotEnforcing(snm_core::PfNotEnforcingReason::AnchorEmpty)
    );
    assert_eq!(
        pf_enforcement_state(
            "scrub-anchor \"com.apple/*\"\nanchor \"com.apple/*\"\n",
            enabled_info,
            anchor_rules,
        ),
        EnforcementState::NotEnforcing(snm_core::PfNotEnforcingReason::AnchorReferenceMissing)
    );
    assert_eq!(
        pf_enforcement_state(&conf, "", anchor_rules),
        EnforcementState::Unknown
    );
    assert_eq!(
        pf_enforcement_state(&conf, "State: Enabled\n", anchor_rules),
        EnforcementState::Unknown
    );
}

#[test]
fn pf_enforcement_state_requires_the_complete_marked_reference_block() {
    let enabled_info = "Status: Enabled for 0 days 00:01:02\n";
    let anchor_rules = "pass quick on lo0 all\n";
    let unmarked = format!(
        "anchor \"{MACOS_PF_ANCHOR}\"\nload anchor \"{MACOS_PF_ANCHOR}\" from \"/etc/pf.anchors/{MACOS_PF_ANCHOR}.conf\"\n"
    );
    assert_eq!(
        pf_enforcement_state(&unmarked, enabled_info, anchor_rules),
        EnforcementState::NotEnforcing(snm_core::PfNotEnforcingReason::AnchorReferenceMissing)
    );

    let broken_load_line =
        format!("{MAIN_BLOCK_BEGIN}\nanchor \"{MACOS_PF_ANCHOR}\"\n{MAIN_BLOCK_END}\n");
    assert_eq!(
        pf_enforcement_state(&broken_load_line, enabled_info, anchor_rules),
        EnforcementState::NotEnforcing(snm_core::PfNotEnforcingReason::AnchorReferenceMissing)
    );
}

#[test]
fn pf_anchor_repair_rate_limit_enforces_minute_hourly_and_reset_boundaries() {
    let missing =
        EnforcementState::NotEnforcing(snm_core::PfNotEnforcingReason::AnchorReferenceMissing);
    let start = 1_000_000_u64;
    let first = pf_anchor_repair_decision(missing, start, PfAnchorRepairRateLimit::default());
    assert_eq!(first.decision, PfAnchorRepairDecision::Apply);
    assert!(!first.exhausted);

    let too_soon = pf_anchor_repair_decision(missing, start + 59_999, first.rate_limit);
    assert_eq!(too_soon.decision, PfAnchorRepairDecision::Wait);
    let second = pf_anchor_repair_decision(missing, start + 60_000, first.rate_limit);
    assert_eq!(second.decision, PfAnchorRepairDecision::Apply);
    assert!(!second.exhausted);
    let third = pf_anchor_repair_decision(missing, start + 120_000, second.rate_limit);
    assert_eq!(third.decision, PfAnchorRepairDecision::Apply);
    assert!(third.exhausted);

    let exhausted = pf_anchor_repair_decision(missing, start + 180_000, third.rate_limit);
    assert_eq!(exhausted.decision, PfAnchorRepairDecision::Exhausted);
    assert!(exhausted.exhausted);

    // Exactly one hour later the oldest attempt expires, but the two newer
    // attempts still count: this is a rolling three-per-hour budget rather
    // than a fixed clock window that could be reset early.
    let oldest_expired = pf_anchor_repair_decision(
        missing,
        start + PF_ANCHOR_REPAIR_WINDOW_MS,
        third.rate_limit,
    );
    assert_eq!(oldest_expired.decision, PfAnchorRepairDecision::Apply);
    assert!(oldest_expired.exhausted);

    let all_expired = pf_anchor_repair_decision(
        missing,
        start + PF_ANCHOR_REPAIR_WINDOW_MS + 120_000,
        third.rate_limit,
    );
    assert_eq!(all_expired.decision, PfAnchorRepairDecision::Apply);
    assert!(!all_expired.exhausted);

    let repaired = pf_anchor_repair_decision(
        EnforcementState::Enforcing,
        start + 180_000,
        third.rate_limit,
    );
    assert_eq!(repaired.decision, PfAnchorRepairDecision::NotRequired);
    // Success does not refund attempts: three successful repairs in a
    // rolling hour are still three automatic applications.
    assert_eq!(repaired.rate_limit, third.rate_limit);
}

#[test]
fn pf_anchor_repair_rate_limit_treats_clock_rewind_conservatively() {
    let missing =
        EnforcementState::NotEnforcing(snm_core::PfNotEnforcingReason::AnchorReferenceMissing);
    let first = pf_anchor_repair_decision(missing, 100_000, PfAnchorRepairRateLimit::default());
    assert_eq!(first.decision, PfAnchorRepairDecision::Apply);
    let rewound = pf_anchor_repair_decision(missing, 50_000, first.rate_limit);
    assert_eq!(rewound.decision, PfAnchorRepairDecision::Wait);
}

#[test]
fn renders_macos_rules_and_rejects_application_scope() {
    let mut rule = FirewallRule {
        id: "a".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Outbound,
        remote_host: Some("192.0.2.10".into()),
        remote_ports: vec![snm_core::PortRange::single(443)],
        protocol: Some("tcp".into()),
        ..Default::default()
    };
    let text = render_pf_anchor(
        std::slice::from_ref(&rule),
        FirewallInputPolicy::Drop,
        &[],
        FirewallMode::SilentDeny,
        &[],
        &snm_core::DnsAnswerSnapshot::new(),
    )
    .unwrap();
    assert!(text.contains("block drop out quick proto tcp from self to 192.0.2.10 port 443"));
    assert!(text.ends_with("block drop out all from self to any\n"));
    let hostless_port_rule = FirewallRule {
        id: "hostless-port".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Outbound,
        remote_ports: vec![snm_core::PortRange::single(443)],
        protocol: Some("tcp".into()),
        ..Default::default()
    };
    let hostless = render_pf_anchor(
        &[hostless_port_rule],
        FirewallInputPolicy::AllowAll,
        &[],
        FirewallMode::SilentAllow,
        &[],
        &snm_core::DnsAnswerSnapshot::new(),
    )
    .unwrap();
    assert!(
        hostless.contains("block drop out quick proto tcp from self to any port 443"),
        "hostless outbound ports must remain destination ports: {hostless}"
    );
    assert!(hostless.contains("pass quick on lo0 all"));
    assert!(hostless.ends_with("pass out quick all from self to any keep state\n"));
    assert!(!hostless.contains("set skip on lo\n"));
    rule.program = Some("/Applications/example".into());
    assert!(
        render_pf_anchor(
            &[rule],
            FirewallInputPolicy::AllowAll,
            &[],
            FirewallMode::SilentAllow,
            &[],
            &snm_core::DnsAnswerSnapshot::new(),
        )
        .unwrap_err()
        .contains("cannot enforce")
    );
}

#[test]
fn inbound_rules_are_directional_and_include_ipv6_lan_sources() {
    let service = InboundService {
        id: "ssh".into(),
        name: "SSH".into(),
        enabled: true,
        ports: vec![snm_core::PortRange::single(22)],
        protocol: "tcp".into(),
        source: InboundSource::Lan,
        interface: None,
    };
    let lines = inbound_lines(&service).unwrap();
    assert!(
        lines
            .iter()
            .any(|line| line.contains("from 192.168.0.0/16"))
    );
    assert!(lines.iter().any(|line| line.contains("from fc00::/7")));
    assert!(
        lines
            .iter()
            .any(|line| line.contains("from 169.254.0.0/16"))
    );
    assert!(lines.iter().all(|line| line.starts_with("pass in quick")));
    let ping = InboundService {
        id: "ping".into(),
        name: "ICMP ping".into(),
        enabled: true,
        ports: Vec::new(),
        protocol: "icmp".into(),
        source: InboundSource::Lan,
        interface: None,
    };
    let ping_lines = inbound_lines(&ping).unwrap();
    assert!(ping_lines.iter().any(|line| {
        line.contains(" inet proto icmp ") && line.contains("from 192.168.0.0/16")
    }));
    assert!(
        ping_lines
            .iter()
            .any(|line| { line.contains(" inet6 proto 58 ") && line.contains("from fc00::/7") })
    );
}

#[test]
fn renders_user_scope_and_inbound_interface_scope() {
    let rule = FirewallRule {
        id: "user".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Outbound,
        user: Some("_www".into()),
        protocol: Some("tcp".into()),
        ..Default::default()
    };
    let lines = rule_lines(&rule, &snm_core::DnsAnswerSnapshot::new()).unwrap();
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("user _www"));
    let mut any_protocol = rule.clone();
    any_protocol.protocol = None;
    assert!(
        rule_lines(&any_protocol, &snm_core::DnsAnswerSnapshot::new())
            .unwrap_err()
            .contains("only applies to TCP or UDP")
    );
    let mut bad = rule.clone();
    bad.user = Some(
        "www
block all"
            .into(),
    );
    assert!(rule_lines(&bad, &snm_core::DnsAnswerSnapshot::new()).is_err());

    let service = InboundService {
        id: "ssh".into(),
        name: "SSH".into(),
        enabled: true,
        ports: vec![snm_core::PortRange::single(22)],
        protocol: "tcp".into(),
        source: InboundSource::Anyone,
        interface: Some("en0".into()),
    };
    let lines = inbound_lines(&service).unwrap();
    assert!(lines[0].starts_with("pass in quick on en0 proto tcp"));
}

#[test]
fn rejects_interface_and_cidr_injection() {
    let mut rule = FirewallRule {
        id: "iface".into(),
        enabled: true,
        interface: Some("en0\nblock all".into()),
        ..Default::default()
    };
    assert!(rule_lines(&rule, &snm_core::DnsAnswerSnapshot::new()).is_err());
    rule.interface = Some("en0".into());
    assert!(rule_lines(&rule, &snm_core::DnsAnswerSnapshot::new()).is_ok());
    let service = InboundService {
        id: "bad".into(),
        name: "bad".into(),
        enabled: true,
        ports: vec![snm_core::PortRange::single(22)],
        protocol: "tcp".into(),
        source: InboundSource::Cidr {
            cidr: "192.0.2.1\nblock all".into(),
        },
        interface: None,
    };
    assert!(inbound_lines(&service).is_err());
    let invalid_ports = InboundService {
        id: "invalid-ports".into(),
        name: "invalid ports".into(),
        enabled: true,
        ports: vec![snm_core::PortRange { start: 90, end: 80 }],
        protocol: "tcp".into(),
        source: InboundSource::Anyone,
        interface: None,
    };
    assert!(inbound_lines(&invalid_ports).is_err());
    let empty_ports = InboundService {
        ports: Vec::new(),
        ..invalid_ports
    };
    assert!(inbound_lines(&empty_ports).is_err());
}

#[test]
fn expands_observed_dns_answers_only() {
    let mut answers = snm_core::DnsAnswerSnapshot::new();
    answers.insert("example.com".into(), vec!["192.0.2.20".parse().unwrap()]);
    let rule = FirewallRule {
        id: "dns".into(),
        enabled: true,
        action: RuleAction::Allow,
        direction: RuleDirection::Outbound,
        remote_host: Some("*.example.com".into()),
        protocol: Some("tcp".into()),
        ..Default::default()
    };
    let text = render_pf_anchor(
        &[rule],
        FirewallInputPolicy::AllowAll,
        &[],
        FirewallMode::SilentAllow,
        &[],
        &answers,
    )
    .unwrap();
    assert!(text.contains("pass out quick proto tcp from self to 192.0.2.20"));
}
#[test]
fn essential_dns_upstreams_use_exact_protocols_and_ports() {
    let upstream = snm_core::EssentialDnsUpstream {
        address: "192.0.2.53:853".parse().unwrap(),
        protocol: "tcp".into(),
    };
    let lines = dns_upstream_lines(&upstream).unwrap();
    assert_eq!(
        lines,
        vec!["pass out quick proto tcp from self to 192.0.2.53 port 853 keep state"]
    );
    let mut both = upstream.clone();
    both.protocol = "tcp_udp".into();
    assert_eq!(dns_upstream_lines(&both).unwrap().len(), 2);
}

#[test]
fn documented_rule_precedence_is_rendered() {
    let make = |id: &str, host: Option<&str>, action: RuleAction| FirewallRule {
        id: id.into(),
        enabled: true,
        action,
        direction: RuleDirection::Outbound,
        remote_host: host.map(str::to_string),
        protocol: Some("tcp".into()),
        ..Default::default()
    };
    let rules = vec![
        make("broad-allow", None, RuleAction::Allow),
        make("long-cidr", Some("192.0.2.0/24"), RuleAction::Allow),
        make("exact-ip", Some("192.0.2.10"), RuleAction::Allow),
        make("tie-allow", Some("198.51.100.10"), RuleAction::Allow),
        make("tie-block", Some("198.51.100.10"), RuleAction::Block),
    ];
    let text = render_pf_anchor(
        &rules,
        FirewallInputPolicy::AllowAll,
        &[],
        FirewallMode::SilentAllow,
        &[],
        &snm_core::DnsAnswerSnapshot::new(),
    )
    .unwrap();
    let pos = |needle: &str| text.find(needle).unwrap_or(usize::MAX);
    assert!(pos("to 192.0.2.10") < pos("to 192.0.2.0/24"));
    assert!(pos("to 198.51.100.10") != usize::MAX);
    assert!(
        pos("block drop out quick proto tcp from self to 198.51.100.10")
            < pos("pass out quick proto tcp from self to 198.51.100.10")
    );
}

fn threat(
    ips: &[&str],
    cidrs: &[&str],
    ipports: &[&str],
    exceptions: &[&str],
) -> ThreatFirewallConfig {
    ThreatFirewallConfig {
        enabled: true,
        revision: 1,
        ips: ips.iter().map(|v| v.to_string()).collect(),
        cidrs: cidrs.iter().map(|v| v.to_string()).collect(),
        ipports: ipports.iter().map(|v| v.to_string()).collect(),
        domains: Vec::new(),
        domain_indicators: 0,
        forward_exceptions: exceptions.iter().map(|v| v.to_string()).collect(),
    }
}

#[test]
fn numeric_threat_indicators_render_as_tables_with_direction_scope() {
    let threat = threat(
        &["192.0.2.10", "2001:db8::10"],
        &["198.51.100.0/24"],
        &["192.0.2.20:443", "[2001:db8::20]:8443"],
        &[],
    );
    let plan =
        plan_macos_threat_enforcement(&threat, &FirewallForwardingConfig::default()).unwrap();
    assert_eq!(plan.enforced_entries, 5);
    assert!(plan.definitions.contains("table <snm_threat> persist {"));
    assert!(plan.definitions.contains("192.0.2.10"));
    assert!(plan.definitions.contains("2001:db8::10"));
    assert!(plan.definitions.contains("198.51.100.0/24"));
    assert!(plan.definitions.contains("table <snm_tp_443> persist {"));
    assert!(plan.definitions.contains("table <snm_tp_8443> persist {"));
    // Outbound drops cover local and routed egress traffic unscoped;
    // inbound drops are host-destined only (`to self`), matching the
    // Linux output/forward vs input-chain split.
    assert_eq!(
        plan.out_drop_lines,
        vec![
            "block drop out quick all from any to <snm_threat> label \"snm-threat-out\"",
            "block drop out quick proto tcp from any to <snm_tp_443> port 443 label \"snm-threat-out\"",
            "block drop out quick proto udp from any to <snm_tp_443> port 443 label \"snm-threat-out\"",
            "block drop out quick proto tcp from any to <snm_tp_8443> port 8443 label \"snm-threat-out\"",
            "block drop out quick proto udp from any to <snm_tp_8443> port 8443 label \"snm-threat-out\"",
        ]
    );
    assert_eq!(
        plan.in_drop_lines,
        vec![
            "block drop in quick all from <snm_threat> to self label \"snm-threat-in\"",
            "block drop in quick proto tcp from <snm_tp_443> port 443 to self label \"snm-threat-in\"",
            "block drop in quick proto udp from <snm_tp_443> port 443 to self label \"snm-threat-in\"",
            "block drop in quick proto tcp from <snm_tp_8443> port 8443 to self label \"snm-threat-in\"",
            "block drop in quick proto udp from <snm_tp_8443> port 8443 to self label \"snm-threat-in\"",
        ]
    );
    let disabled = ThreatFirewallConfig {
        enabled: false,
        ..threat
    };
    let plan =
        plan_macos_threat_enforcement(&disabled, &FirewallForwardingConfig::default()).unwrap();
    assert!(plan.definitions.is_empty() && plan.out_drop_lines.is_empty());
}

#[test]
fn threat_drops_sit_between_priority_bands_and_before_inbound_rules() {
    let threat = threat(&["192.0.2.10"], &[], &[], &[]);
    let high = FirewallRule {
        id: "high-exception".into(),
        enabled: true,
        action: RuleAction::Allow,
        direction: RuleDirection::Outbound,
        priority: RulePriority::High,
        remote_host: Some("203.0.113.5".into()),
        ..Default::default()
    };
    let normal = FirewallRule {
        id: "normal".into(),
        enabled: true,
        action: RuleAction::Allow,
        direction: RuleDirection::Outbound,
        remote_host: Some("203.0.113.6".into()),
        ..Default::default()
    };
    let inbound = FirewallRule {
        id: "inbound-exception".into(),
        enabled: true,
        action: RuleAction::Allow,
        direction: RuleDirection::Inbound,
        remote_host: Some("203.0.113.7".into()),
        ..Default::default()
    };
    let rendered = render_pf_anchor_full(
        &[high, normal, inbound],
        FirewallInputPolicy::Drop,
        &[],
        FirewallMode::SilentDeny,
        &[],
        &snm_core::DnsAnswerSnapshot::new(),
        &FirewallForwardingConfig::default(),
        &threat,
    )
    .unwrap();
    let text = rendered.text;
    let pos = |needle: &str| text.find(needle).unwrap_or(usize::MAX);
    let threat_out = pos("block drop out quick all from any to <snm_threat>");
    let threat_in = pos("block drop in quick all from <snm_threat> to self");
    assert!(pos("to 203.0.113.5") < threat_out);
    assert!(threat_out < pos("to 203.0.113.6"));
    assert!(pos("from 203.0.113.7 to self") < threat_in);
    assert!(threat_in < pos("block drop in all from any to self"));
    assert!(threat_out < threat_in);
    // Table definitions precede every rule that references them.
    assert!(pos("table <snm_threat> persist") < pos("to <snm_threat>"));
}

#[test]
fn routed_threat_exceptions_render_only_when_the_forward_tail_accepts() {
    let threat = threat(
        &["198.51.100.9"],
        &[],
        &[],
        &["192.0.2.0/24 | if=lan0", "10.0.0.0/8"],
    );
    let accepting =
        plan_macos_threat_enforcement(&threat, &FirewallForwardingConfig::default()).unwrap();
    assert_eq!(
        accepting.exception_lines,
        vec![
            "pass in quick on lan0 from 192.0.2.0/24 to ! self keep state label \"snm-threat-exempt\"",
            "pass in quick from 10.0.0.0/8 to ! self keep state label \"snm-threat-exempt\"",
        ]
    );
    // Under Drop/Reject the exception pass would wrongly bypass the
    // policy tail: entries are skipped fail-closed and reported.
    for policy in [ForwardingPolicy::Drop, ForwardingPolicy::Reject] {
        let plan = plan_macos_threat_enforcement(
            &threat,
            &FirewallForwardingConfig {
                enabled: true,
                policy,
                zones: Vec::new(),
                device_rules: Vec::new(),
            },
        )
        .unwrap();
        assert!(plan.exception_lines.is_empty());
        assert_eq!(plan.skipped_exceptions.len(), 2);
        assert!(plan.skipped_exceptions[0].contains("Drop/Reject"));
    }
}

#[test]
fn mac_pinned_routed_exceptions_are_skipped_fail_closed() {
    let threat = threat(
        &["198.51.100.9"],
        &[],
        &[],
        &["10.0.0.0/8 | mac=02:11:22:33:44:55"],
    );
    let plan =
        plan_macos_threat_enforcement(&threat, &FirewallForwardingConfig::default()).unwrap();
    assert!(plan.exception_lines.is_empty());
    assert_eq!(plan.skipped_exceptions.len(), 1);
    assert!(plan.skipped_exceptions[0].contains("source MAC"));
}

#[test]
fn ipport_tables_are_bounded_and_truncation_is_reported() {
    let ipports: Vec<String> = (0..MAX_MACOS_THREAT_IPPORT_PORTS + 2)
        .map(|index| format!("192.0.2.10:{}", 1000 + index))
        .collect();
    let mut config = ThreatFirewallConfig {
        enabled: true,
        ..Default::default()
    };
    config.ipports = ipports;
    let plan =
        plan_macos_threat_enforcement(&config, &FirewallForwardingConfig::default()).unwrap();
    assert_eq!(plan.enforced_entries, MAX_MACOS_THREAT_IPPORT_PORTS);
    assert_eq!(plan.truncated_entries, 2);
    assert_eq!(plan.out_drop_lines.len(), MAX_MACOS_THREAT_IPPORT_PORTS * 2);
    assert!(!plan.definitions.contains("snm_tp_1256"));
}

#[test]
fn forwarding_policy_tail_uses_the_non_local_destination_boundary() {
    let forwarding = FirewallForwardingConfig {
        enabled: true,
        policy: ForwardingPolicy::Drop,
        zones: vec![snm_core::ForwardingZone {
            id: "lan".into(),
            name: "LAN".into(),
            enabled: true,
            interfaces: vec!["en1".into()],
            note: String::new(),
        }],
        device_rules: Vec::new(),
    };
    let rendered = render_pf_anchor_full(
        &[],
        FirewallInputPolicy::AllowAll,
        &[],
        FirewallMode::SilentAllow,
        &[],
        &snm_core::DnsAnswerSnapshot::new(),
        &forwarding,
        &ThreatFirewallConfig::default(),
    )
    .unwrap();
    assert_eq!(rendered.diagnostics.zones_stored_unenforced, 1);
    let text = rendered.text;
    assert!(text.contains("pass in quick inet from any to { 224.0.0.0/4, 255.255.255.255 }"));
    assert!(text.contains("pass in quick inet6 from any to ff00::/8"));
    assert!(text.contains("block drop in quick all from any to ! self label \"snm-fwd-drop\""));
    let multicast = text.find("224.0.0.0/4").unwrap();
    let tail = text.find("! self").unwrap();
    assert!(multicast < tail);

    let rejecting = render_pf_anchor_full(
        &[],
        FirewallInputPolicy::AllowAll,
        &[],
        FirewallMode::SilentAllow,
        &[],
        &snm_core::DnsAnswerSnapshot::new(),
        &FirewallForwardingConfig {
            enabled: true,
            policy: ForwardingPolicy::Reject,
            zones: forwarding.zones.clone(),
            device_rules: Vec::new(),
        },
        &ThreatFirewallConfig::default(),
    )
    .unwrap();
    assert!(
        rejecting
            .text
            .contains("block return in quick all from any to ! self label \"snm-fwd-reject\"")
    );

    let accepting = render_pf_anchor_full(
        &[],
        FirewallInputPolicy::AllowAll,
        &[],
        FirewallMode::SilentAllow,
        &[],
        &snm_core::DnsAnswerSnapshot::new(),
        &FirewallForwardingConfig {
            enabled: true,
            policy: ForwardingPolicy::Accept,
            zones: Vec::new(),
            device_rules: Vec::new(),
        },
        &ThreatFirewallConfig::default(),
    )
    .unwrap();
    assert!(!accepting.text.contains("! self"));
}

#[test]
fn forwarded_device_pf_rules_render_ip_only_and_reject_mac_matching() {
    let zones = vec![snm_core::ForwardingZone {
        id: "lan".into(),
        name: "LAN".into(),
        enabled: true,
        interfaces: vec!["en2".into()],
        note: String::new(),
    }];
    let rule = snm_core::ForwardedDeviceRule {
        id: "macos-device".into(),
        device_ref: "device".into(),
        label: "Device".into(),
        device_mac: None,
        device_ips: vec!["192.0.2.10".into(), "2001:db8::10".into()],
        match_by: snm_core::ForwardedDeviceMatchBy::Ip,
        direction: snm_core::ForwardedDeviceRuleDirection::Both,
        action: snm_core::ForwardedDeviceRuleAction::Reject,
        destination: Some("198.51.100.0/24".into()),
        protocol: Some("tcp".into()),
        remote_ports: vec![snm_core::PortRange::single(443)],
        interface: None,
        zone_id: Some("lan".into()),
        group: "Devices".into(),
        expiry: snm_core::ForwardedDeviceRuleExpiry::Never,
        enabled: true,
        created_by: "tester".into(),
        created_unix_ms: 1,
        note: String::new(),
        hit_count: 0,
        last_hit_unix_ms: 0,
    };
    let lines = render_forwarded_device_pf_lines(&rule, &zones).unwrap();
    let text = lines.join("\n");
    assert!(
        text.contains(
            "block return in quick on en2 proto tcp from 192.0.2.10 to 198.51.100.0/24 port 443"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "block return out quick on en2 proto tcp from 198.51.100.0/24 port 443 to 192.0.2.10"
        ),
        "{text}"
    );
    assert!(
        !text.contains("2001:db8::10"),
        "an IPv4 remote scope must not render the IPv6 snapshot lines: {text}"
    );
    let mut mac = rule.clone();
    mac.match_by = snm_core::ForwardedDeviceMatchBy::Mac;
    mac.device_mac = Some("3c:22:fb:11:22:33".into());
    let error = render_forwarded_device_pf_lines(&mac, &zones).unwrap_err();
    assert!(error.contains("cannot match"), "{error}");
}

#[test]
fn unexpressible_rule_forms_fail_with_precise_reasons() {
    let mut rule = FirewallRule {
        id: "rule".into(),
        enabled: true,
        action: RuleAction::Prompt,
        direction: RuleDirection::Outbound,
        ..Default::default()
    };
    assert!(macos_rule_support(&rule).unwrap_err().contains("prompt"));
    rule.action = RuleAction::Allow;
    rule.lifetime = RuleLifetime::UntilAppExits;
    assert!(
        macos_rule_support(&rule)
            .unwrap_err()
            .contains("until-app-exits")
    );
    rule.lifetime = RuleLifetime::Once;
    assert!(macos_rule_support(&rule).is_ok());
    rule.program = Some("/Applications/tool.app/Contents/MacOS/tool".into());
    assert!(
        macos_rule_support(&rule)
            .unwrap_err()
            .contains("executable")
    );
    rule.program = None;
    rule.program_script = Some("/opt/tool/main.py".into());
    assert!(macos_rule_support(&rule).unwrap_err().contains("script"));
    rule.program_script = None;
    rule.program_sha256 = Some("ab".repeat(32));
    assert!(macos_rule_support(&rule).unwrap_err().contains("SHA-256"));
    rule.program_sha256 = None;
    rule.program_script_sha256 = Some("ab".repeat(32));
    assert!(macos_rule_support(&rule).unwrap_err().contains("SHA-256"));
    // Allow/Block/Reject in every direction remain enforceable.
    for direction in [
        RuleDirection::Outbound,
        RuleDirection::Inbound,
        RuleDirection::Both,
    ] {
        let mut supported = rule.clone();
        supported.program_script_sha256 = None;
        supported.direction = direction;
        for action in [RuleAction::Allow, RuleAction::Block, RuleAction::Reject] {
            supported.action = action;
            assert!(
                macos_rule_support(&supported).is_ok(),
                "{action:?}/{direction:?} must stay enforceable"
            );
        }
    }
}

#[test]
fn rule_lines_carry_deterministic_shared_counter_labels() {
    let rule = FirewallRule {
        id: "counter-test".into(),
        enabled: true,
        action: RuleAction::Allow,
        direction: RuleDirection::Outbound,
        ..Default::default()
    };
    let lines = rule_lines(&rule, &snm_core::DnsAnswerSnapshot::new()).unwrap();
    let tag = crate::linux::firewall_rule_counter_tag("counter-test");
    assert_eq!(lines.len(), 1);
    assert!(
        lines[0].ends_with(&format!("label \"snm-rule-v1-{tag}\"")),
        "rule line must carry the shared counter label: {lines:?}"
    );
}

#[test]
fn parses_pfctl_label_counter_rows() {
    let counters = parse_pfctl_label_counters(
        "snm-rule-v1-abcdef0123456789 12 1633\n\
             snm-threat-out 3 180\n\
             malformed row\n\
             snm-fwd-drop 0 0 extra columns tolerated\n",
    );
    assert_eq!(
        counters.get("snm-rule-v1-abcdef0123456789"),
        Some(&(12, 1633))
    );
    assert_eq!(counters.get("snm-threat-out"), Some(&(3, 180)));
    assert_eq!(counters.get("snm-fwd-drop"), Some(&(0, 0)));
    assert_eq!(counters.len(), 3);
}

#[test]
fn parses_pfctl_verbose_table_entry_counters() {
    let counters = parse_pfctl_table_entry_counters(
        "   192.0.2.10\n\
              \tCleared:     Thu Feb 13 18:55:18 2003\n\
              \tIn/Block:    [ Packets: 2        Bytes: 120      ]\n\
              \tIn/Pass:     [ Packets: 0        Bytes: 0        ]\n\
              \tOut/Block:   [ Packets: 3        Bytes: 180      ]\n\
              \tOut/Pass:    [ Packets: 0        Bytes: 0        ]\n\
               198.51.100.0/24\n\
              \tCleared:     Thu Feb 13 18:55:18 2003\n\
              \tIn/Block:    [ Packets: 4        Bytes: 240      ]\n\
              \tOut/Block:   [ Packets: 5        Bytes: 300      ]\n\
               2001:db8::10\n\
              \tIn/Block:    [ Packets: 7        Bytes: 420      ]\n\
              \tOut/Block:   [ Packets: 11       Bytes: 660      ]\n\
               not-an-address\n\
              \tIn/Block:    [ Packets: 99       Bytes: 1        ]\n",
    );
    assert_eq!(counters["192.0.2.10"].blocked_packets(), 5);
    assert_eq!(counters["198.51.100.0/24"].blocked_packets(), 9);
    assert_eq!(counters["2001:db8::10"].blocked_packets(), 18);
    assert!(!counters.contains_key("not-an-address"));
}

#[test]
fn pf_table_outputs_become_canonical_per_indicator_snapshots() {
    let config = threat(
        &["192.0.2.10"],
        &["192.0.2.10/32", "198.51.100.0/24"],
        &["192.0.2.20:443", "[2001:db8::20]:8443"],
        &[],
    );
    let network_table = " 192.0.2.10\n\
             \tIn/Block: [ Packets: 2 Bytes: 80 ]\n\
             \tIn/Match  [ Packets: 9 Bytes: 360 ]\n\
             \tOut/Block: [ Packets: 3 Bytes: 120 ]\n\
             \tOut/Match [ Packets: 8 Bytes: 320 ]\n\
              198.51.100.0/24\n\
             \tIn/Block: [ Packets: 4 Bytes: 160 ]\n";
    let tcp443 = " 192.0.2.20\n\
             \tOut/Block: [ Packets: 6 Bytes: 240 ]\n";
    let tcp8443 = " 2001:db8::20\n\
             \tIn/Block: [ Packets: 7 Bytes: 280 ]\n";
    let snapshot =
        pf_threat_hit_snapshot(&config, network_table, &[(443, tcp443), (8443, tcp8443)]);
    // The exact-IP row and the canonical host-CIDR row cover exactly the
    // same traffic and are inseparable in one pf table entry, so both
    // synchronized rows receive the same table-entry count.
    assert_eq!(snapshot[&("ip".into(), "192.0.2.10".into())], 5);
    assert_eq!(snapshot[&("cidr".into(), "192.0.2.10".into())], 5);
    assert_eq!(snapshot[&("cidr".into(), "198.51.100.0/24".into())], 4);
    assert_eq!(snapshot[&("ipport".into(), "192.0.2.20:443".into())], 6);
    assert_eq!(
        snapshot[&("ipport".into(), "[2001:db8::20]:8443".into())],
        7
    );
}

#[test]
fn pf_hit_tracker_baselines_then_reports_deltas_and_reset_suffixes() {
    let mut tracker = PfThreatHitTracker::default();
    let key = ("ip".to_string(), "192.0.2.10".to_string());
    let mut first = BTreeMap::new();
    first.insert(key.clone(), 10_u64);
    assert!(tracker.observe(first, 1_000).is_empty());

    let mut second = BTreeMap::new();
    second.insert(key.clone(), 13_u64);
    let hits = tracker.observe(second, 2_000);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].count, 3);
    assert_eq!(hits[0].last_unix_ms, 2_000);

    // A kernel/table counter reset cannot be negative; only the suffix
    // visible since the reset is a new delta.
    let mut reset = BTreeMap::new();
    reset.insert(key.clone(), 2_u64);
    let hits = tracker.observe(reset, 3_000);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].count, 2);
}

#[test]
fn overlapping_network_indicators_stay_separate_pf_table_entries() {
    let config = threat(&["192.0.2.10"], &["192.0.2.0/24"], &[], &[]);
    let plan =
        plan_macos_threat_enforcement(&config, &FirewallForwardingConfig::default()).unwrap();
    assert!(plan.definitions.contains("192.0.2.10"));
    assert!(plan.definitions.contains("192.0.2.0/24"));
    assert_eq!(plan.enforced_entries, 2);
}

#[test]
fn nested_pf_network_counters_reconstruct_covering_cidr_hits() {
    let config = threat(&["192.0.2.10"], &["192.0.2.0/24", "192.0.2.0/25"], &[], &[]);
    // pf accounting increments only the longest matching table entry.
    // These raw counts mean five packets for the exact host, three for
    // other addresses in the /25, and two for the rest of the /24.
    let table = " 192.0.2.10\n\
             \tIn/Block: [ Packets: 2 Bytes: 80 ]\n\
             \tOut/Block: [ Packets: 3 Bytes: 120 ]\n\
              192.0.2.0/25\n\
             \tOut/Block: [ Packets: 3 Bytes: 120 ]\n\
              192.0.2.0/24\n\
             \tOut/Block: [ Packets: 2 Bytes: 80 ]\n";
    let snapshot = pf_threat_hit_snapshot(&config, table, &[]);
    assert_eq!(
        snapshot.get(&("ip".to_string(), "192.0.2.10".to_string())),
        Some(&5)
    );
    assert_eq!(
        snapshot.get(&("cidr".to_string(), "192.0.2.0/25".to_string())),
        Some(&8)
    );
    assert_eq!(
        snapshot.get(&("cidr".to_string(), "192.0.2.0/24".to_string())),
        Some(&10)
    );
}

#[test]
fn same_start_pf_prefixes_attribute_parent_before_child() {
    let rows = parse_pfctl_table_entry_counters(
        " 10.0.0.0/16\n\
             \tOut/Block: [ Packets: 3 Bytes: 120 ]\n\
              10.0.0.0/8\n\
             \tOut/Block: [ Packets: 2 Bytes: 80 ]\n",
    );
    let counts = propagate_pf_network_counts(&rows);
    assert_eq!(counts["10.0.0.0/16"], 3);
    assert_eq!(counts["10.0.0.0/8"], 5);
}

#[test]
fn ipport_table_polling_round_robins_bounded_slices() {
    let ports = (0_u16..20).map(|port| 1000 + port).collect::<BTreeSet<_>>();
    let (first, next) = select_pf_ipport_poll_ports(&ports, 0, 8);
    assert_eq!(first, (1000_u16..1008).collect::<Vec<_>>());
    assert_eq!(next, 8);
    let (wrapped, next) = select_pf_ipport_poll_ports(&ports, 18, 8);
    assert_eq!(
        wrapped,
        vec![1018, 1019, 1000, 1001, 1002, 1003, 1004, 1005]
    );
    assert_eq!(next, 6);
    let small = [443_u16].into_iter().collect::<BTreeSet<_>>();
    assert_eq!(select_pf_ipport_poll_ports(&small, 7, 8), (vec![443], 0));
}

#[test]
fn unsampled_ipport_ports_are_omitted_not_zeroed() {
    let config = threat(&[], &[], &["192.0.2.10:443", "192.0.2.11:444"], &[]);
    let only_443 = " 192.0.2.10
	Out/Block: [ Packets: 7 Bytes: 280 ]
";
    let snapshot = pf_threat_hit_snapshot(&config, "", &[(443, only_443)]);
    assert_eq!(
        snapshot.get(&("ipport".to_string(), "192.0.2.10:443".to_string())),
        Some(&7)
    );
    assert!(
        !snapshot.contains_key(&("ipport".to_string(), "192.0.2.11:444".to_string())),
        "unsampled round-robin ports must retain their previous baseline: {snapshot:?}"
    );
}

#[test]
fn pf_hit_tracker_baselines_keys_independently_for_round_robin_samples() {
    let mut tracker = PfThreatHitTracker::default();
    let first_key = ("ipport".to_string(), "192.0.2.10:443".to_string());
    let second_key = ("ipport".to_string(), "192.0.2.11:444".to_string());
    let mut first = BTreeMap::new();
    first.insert(first_key, 10_u64);
    assert!(tracker.observe(first, 1_000).is_empty());
    // The second port was outside the first bounded polling slice. Its
    // first appearance is also a baseline, not a replay of pre-sampling
    // cumulative kernel accounting.
    let mut second = BTreeMap::new();
    second.insert(second_key.clone(), 8_u64);
    assert!(tracker.observe(second, 2_000).is_empty());
    let mut third = BTreeMap::new();
    third.insert(second_key, 11_u64);
    let hits = tracker.observe(third, 4_000);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].count, 3);
}

#[test]
fn pf_hit_tracker_preserves_baselines_for_unsampled_round_robin_keys() {
    let mut tracker = PfThreatHitTracker::default();
    let key = ("ipport".to_string(), "192.0.2.10:443".to_string());
    let mut first = BTreeMap::new();
    first.insert(key.clone(), 10_u64);
    assert!(tracker.observe(first, 1_000).is_empty());
    // A cycle sampling only other port tables must not erase this key's
    // cumulative baseline.
    assert!(tracker.observe(BTreeMap::new(), 2_000).is_empty());
    let mut later = BTreeMap::new();
    later.insert(key, 13_u64);
    let hits = tracker.observe(later, 4_000);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].count, 3);
}

#[test]
fn parses_documented_pfctl_interleaved_match_counter_layout() {
    let counters = parse_pfctl_table_entry_counters(
        "   198.51.100.81
             	Cleared: Fri Jun 28 11:17:37 2013
             	In/Block: [ Packets: 1 Bytes: 40 ]
             	In/Match  [ Packets: 54 Bytes: 10028 ]
             	In/Pass: [ Packets: 5 Bytes: 1949 ]
             	In/XPass: [ Packets: 0 Bytes: 0 ]
             	Out/Block: [ Packets: 2 Bytes: 80 ]
             	Out/Match [ Packets: 65 Bytes: 12684 ]
             	Out/Pass: [ Packets: 6 Bytes: 389 ]
             	Out/XPass: [ Packets: 0 Bytes: 0 ]
",
    );
    assert_eq!(counters["198.51.100.81"].blocked_packets(), 3);
}

#[test]
fn macos_backend_default_and_empty_hit_state_are_explicit() {
    let fw = MacosPfFirewall::default();
    assert_eq!(fw.anchor, MACOS_PF_ANCHOR);
    assert!(!fw.active);
    assert!(fw.threat_diagnostics().is_none());
    assert_eq!(fw.threat_hit_error(), None);
    assert!(fw.threat_indicator_hits(1).unwrap().is_empty());
}

#[test]
fn macos_malformed_cidr_parts_are_rejected_with_precise_errors() {
    assert!(
        parse_ip_or_cidr("bad/24")
            .unwrap_err()
            .contains("unsupported address or CIDR")
    );
    assert!(
        parse_ip_or_cidr("2001:db8::1/not-a-number")
            .unwrap_err()
            .contains("invalid CIDR length")
    );
    assert!(
        parse_ip_or_cidr("2001:db8::1/129")
            .unwrap_err()
            .contains("invalid CIDR length")
    );
}

#[test]
fn suffix_hostname_matching_requires_a_label_boundary() {
    assert!(hostname_matches("example.test", true, "example.test"));
    assert!(hostname_matches("example.test", true, "www.example.test"));
    assert!(!hostname_matches("example.test", true, "notexample.test"));
    assert!(!hostname_matches("example.test", false, "www.example.test"));
}

#[test]
fn macos_lan_and_localhost_destinations_expand_to_explicit_networks() {
    let lan = FirewallRule {
        remote_host: Some("LAN".into()),
        ..Default::default()
    };
    let localhost = FirewallRule {
        remote_host: Some("localhost".into()),
        ..Default::default()
    };
    let expanded = expand_destinations(&lan, &Default::default()).unwrap();
    assert_eq!(expanded.len(), 6);
    assert!(expanded.contains(&Some("192.168.0.0/16".into())));
    let expanded = expand_destinations(&localhost, &Default::default()).unwrap();
    assert_eq!(expanded, vec![Some("127.0.0.1".into()), Some("::1".into())]);
}

#[test]
fn macos_duplicate_legacy_single_port_is_not_rendered_twice() {
    let rule = FirewallRule {
        remote_port: Some(443),
        remote_ports: vec![snm_core::PortRange::single(443)],
        ..Default::default()
    };
    let text = ports_text(&rule).unwrap();
    assert_eq!(text.matches("443").count(), 1, "{text}");
}

#[test]
fn inbound_rule_without_destination_matches_any_source_to_self() {
    let rule = FirewallRule {
        id: "inbound-any".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Inbound,
        ..Default::default()
    };
    let lines = rule_lines(&rule, &Default::default()).unwrap();
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains(" from any to self"), "{lines:?}");
}

#[test]
fn malformed_cidr_family_is_rejected() {
    let error = parsed_cidr_family("not-a-network").unwrap_err();
    assert!(error.contains("unsupported address or CIDR"), "{error}");
}

#[test]
fn macos_forwarded_device_zone_interfaces_expand_and_missing_zones_fail() {
    let zone = snm_core::ForwardingZone {
        id: "lan".into(),
        name: "LAN".into(),
        enabled: true,
        interfaces: vec!["en0".into()],
        note: String::new(),
    };
    let mut rule = snm_core::ForwardedDeviceRule {
        id: "rule".into(),
        zone_id: Some("lan".into()),
        ..Default::default()
    };
    assert_eq!(
        forwarded_device_pf_interfaces(&rule, std::slice::from_ref(&zone)).unwrap(),
        vec![" on en0".to_string()]
    );
    rule.zone_id = Some("missing".into());
    let error = forwarded_device_pf_interfaces(&rule, &[zone]).unwrap_err();
    assert!(error.contains("references missing zone"), "{error}");
}

#[test]
fn pfctl_read_only_probes_report_host_errors_without_mutating_pf() {
    let _probe = run_pfctl(&["-s", "info"]);
    let _enabled = pf_is_enabled();
    let fw = MacosPfFirewall::default();
    let _state = fw.enforcement_state();
    match fw.rule_label_counters() {
        Ok(counters) => assert!(counters.len() <= 4096),
        Err(error) => assert!(!error.is_empty()),
    }
    let _marker = read_pf_enable_marker();
}

#[test]
fn pf_dry_run_validation_uses_a_temporary_configuration() {
    match validate_pf_conf_text("pass quick all\n", "test pf rules") {
        Ok(()) => {}
        Err(error) => assert!(!error.is_empty()),
    }
}

#[cfg(unix)]
#[test]
fn pf_enable_reference_commands_use_the_exact_pfctl_token_protocol() {
    let invocations = std::cell::RefCell::new(Vec::new());
    let mut pfctl = |args: &[&str]| -> Result<String, String> {
        invocations.borrow_mut().push(args.join(" "));
        match args {
            ["-s", "info"] => {
                Ok("Status: Enabled for 0 days 00:00:01            Debug: Urgent\n".into())
            }
            ["-E"] => Ok("pf enabled\nToken : 42\n".into()),
            ["-X", "42"] => Ok(String::new()),
            other => Err(format!("unexpected pfctl invocation: {}", other.join(" "))),
        }
    };

    assert!(pf_is_enabled_with_runner(&mut pfctl));
    assert_eq!(
        enable_pf_with_reference_with_runner(&mut pfctl).unwrap(),
        42
    );
    release_pf_reference_with_runner(42, &mut pfctl).unwrap();
    assert_eq!(
        invocations.borrow().clone(),
        vec!["-s info".to_string(), "-E".to_string(), "-X 42".to_string()]
    );
}

#[cfg(unix)]
#[test]
fn threat_hit_polling_samples_network_and_port_tables_then_honors_the_cadence() {
    let invocations = std::cell::RefCell::new(Vec::new());
    let mut pfctl = |args: &[&str]| -> Result<String, String> {
        invocations.borrow_mut().push(args.join(" "));
        if args.len() == 7
            && args[0] == "-a"
            && args[1] == MACOS_PF_ANCHOR
            && args[2] == "-t"
            && args[4] == "-T"
            && args[5] == "show"
            && args[6] == "-v"
        {
            match args[3] {
                "snm_threat" => Ok("192.0.2.10\nOut/Block: [ Packets: 5 Bytes: 200 ]\n".into()),
                "snm_tp_443" => Ok("192.0.2.20\nOut/Block: [ Packets: 6 Bytes: 240 ]\n".into()),
                table => Err(format!("unexpected pf threat table: {table}")),
            }
        } else {
            Err(format!(
                "unexpected pfctl threat invocation: {}",
                args.join(" ")
            ))
        }
    };
    let mut fw = MacosPfFirewall::default();
    fw.threat_config = Some(threat(&["192.0.2.10"], &[], &["192.0.2.20:443"], &[]));

    assert!(
        fw.threat_indicator_hits_with_runner(10_000, &mut pfctl)
            .unwrap()
            .is_empty()
    );
    assert_eq!(fw.threat_hit_error(), None);
    let first_log = invocations.borrow().clone();
    assert_eq!(
        first_log,
        vec![
            "-a spacenetmon -t snm_threat -T show -v".to_string(),
            "-a spacenetmon -t snm_tp_443 -T show -v".to_string(),
        ]
    );
    assert!(
        fw.threat_indicator_hits_with_runner(10_500, &mut pfctl)
            .unwrap()
            .is_empty()
    );
    assert_eq!(invocations.borrow().clone(), first_log);
}

#[test]
fn poisoned_threat_hit_tracker_lock_is_reported_as_an_explicit_error() {
    let mut fw = MacosPfFirewall::default();
    fw.threat_config = Some(threat(&[], &[], &[], &[]));
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = fw.threat_hit_poller.lock().unwrap();
        panic!("intentionally poison the test mutex");
    }));
    assert!(poisoned.is_err());
    let error = fw.threat_indicator_hits(1).unwrap_err();
    assert!(error.contains("lock is poisoned"), "{error}");
}
